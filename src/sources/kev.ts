/**
 * CISA Known Exploited Vulnerabilities (KEV) catalog source.
 * In-memory index, periodic refresh with conditional requests, stale-on-failure.
 */
import type { TtlLruCache } from '../cache.js';
import { fetchAllowlisted, FetchError, KEV_MAX_BYTES } from '../fetch.js';
import { logger } from '../utils/logger.js';

export const KEV_PRIMARY_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const KEV_MIRROR_URL =
  'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json';

export interface KevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
  forensicTriage?: string;
  notes?: string;
  cwes?: string[];
}

export interface KevCatalog {
  title?: string;
  catalogVersion?: string;
  dateReleased?: string;
  count?: number;
  vulnerabilities: KevEntry[];
}

export interface KevIndex {
  byCve: Map<string, KevEntry>;
  entries: KevEntry[];
  catalogVersion?: string;
  dateReleased?: string;
  count: number;
  lastFetched: string;
  lastModified?: string;
  etag?: string;
  sourceUrl: string;
  staleSince?: string;
}

export interface KevCheckResult {
  cveId: string;
  inKev: boolean;
  dateAdded?: string;
  dueDate?: string;
  overdue?: boolean;
  knownRansomwareCampaignUse?: string;
  requiredAction?: string;
}

export interface KevSearchParams {
  query?: string;
  vendor?: string;
  product?: string;
  cwe?: string;
  addedAfter?: string;
  addedBefore?: string;
  dueBefore?: string;
  overdue?: boolean;
  ransomwareOnly?: boolean;
  limit: number;
  cursor?: string;
}

type FetchImpl = typeof fetchAllowlisted;

let fetchImpl: FetchImpl = fetchAllowlisted;
let nowFn: () => Date = () => new Date();

/** Test hooks — restore after use. */
export function __setKevTestHooks(hooks: { fetch?: FetchImpl; now?: () => Date }): void {
  if (hooks.fetch) fetchImpl = hooks.fetch;
  if (hooks.now) nowFn = hooks.now;
}

export function __resetKevTestHooks(): void {
  fetchImpl = fetchAllowlisted;
  nowFn = () => new Date();
}

let index: KevIndex | null = null;
let refreshPromise: Promise<void> | null = null;
let refreshTimer: ReturnType<typeof setInterval> | null = null;
let refreshFailures = 0;
let refreshSuccesses = 0;

function utcToday(): string {
  return nowFn().toISOString().slice(0, 10);
}

export function isOverdue(dueDate: string, today = utcToday()): boolean {
  return dueDate < today;
}

/** Normalize `79` → `CWE-79`; exact id match only (no substring). */
export function normalizeCweId(input: string): string {
  const trimmed = input.trim().toUpperCase();
  if (/^\d+$/.test(trimmed)) return `CWE-${trimmed}`;
  return trimmed;
}

function buildIndex(catalog: KevCatalog, meta: Omit<KevIndex, 'byCve' | 'entries' | 'count'>): KevIndex {
  const byCve = new Map<string, KevEntry>();
  const entries: KevEntry[] = [];
  for (const raw of catalog.vulnerabilities ?? []) {
    if (!raw?.cveID) continue;
    const entry: KevEntry = {
      cveID: String(raw.cveID).toUpperCase(),
      vendorProject: String(raw.vendorProject ?? ''),
      product: String(raw.product ?? ''),
      vulnerabilityName: String(raw.vulnerabilityName ?? ''),
      dateAdded: String(raw.dateAdded ?? ''),
      shortDescription: String(raw.shortDescription ?? ''),
      requiredAction: String(raw.requiredAction ?? ''),
      dueDate: String(raw.dueDate ?? ''),
      knownRansomwareCampaignUse: String(raw.knownRansomwareCampaignUse ?? ''),
      forensicTriage: raw.forensicTriage != null ? String(raw.forensicTriage) : undefined,
      notes: raw.notes != null ? String(raw.notes) : undefined,
      cwes: Array.isArray(raw.cwes) ? raw.cwes.map(String) : undefined,
    };
    byCve.set(entry.cveID, entry);
    entries.push(entry);
  }
  entries.sort((a, b) => (a.dateAdded < b.dateAdded ? 1 : a.dateAdded > b.dateAdded ? -1 : 0));
  return {
    ...meta,
    byCve,
    entries,
    count: entries.length,
  };
}

async function downloadCatalog(url: string, etag?: string, lastModified?: string): Promise<{
  catalog?: KevCatalog;
  etag?: string;
  lastModified?: string;
  notModified: boolean;
}> {
  const result = await fetchImpl(url, {
    maxBytes: KEV_MAX_BYTES,
    etag,
    lastModified,
  });
  if (result.notModified) {
    return { etag: result.etag ?? etag, lastModified: result.lastModified ?? lastModified, notModified: true };
  }
  const catalog = JSON.parse(result.body.toString('utf8')) as KevCatalog;
  if (!Array.isArray(catalog.vulnerabilities)) {
    throw new FetchError('KEV payload missing vulnerabilities array', result.status, 'http');
  }
  return {
    catalog,
    etag: result.etag,
    lastModified: result.lastModified,
    notModified: false,
  };
}

function isOlderCatalog(candidate: KevCatalog, current: KevIndex): boolean {
  const candDate = candidate.dateReleased ? Date.parse(candidate.dateReleased) : Number.NaN;
  const currDate = current.dateReleased ? Date.parse(current.dateReleased) : Number.NaN;
  if (Number.isFinite(candDate) && Number.isFinite(currDate)) {
    return candDate < currDate;
  }
  if (candidate.catalogVersion && current.catalogVersion) {
    return candidate.catalogVersion < current.catalogVersion;
  }
  return false;
}

async function loadFromNetwork(preferConditional: boolean): Promise<void> {
  const urls = [KEV_PRIMARY_URL, KEV_MIRROR_URL];
  let lastError: unknown;
  for (const url of urls) {
    try {
      const conditional = preferConditional && index?.sourceUrl === url;
      const downloaded = await downloadCatalog(
        url,
        conditional ? index?.etag : undefined,
        conditional ? index?.lastModified : undefined
      );
      if (downloaded.notModified && index) {
        index = {
          ...index,
          lastFetched: nowFn().toISOString(),
          etag: downloaded.etag ?? index.etag,
          lastModified: downloaded.lastModified ?? index.lastModified,
          staleSince: undefined,
        };
        refreshSuccesses += 1;
        return;
      }
      if (!downloaded.catalog) throw new FetchError('Empty KEV catalog', undefined, 'http');
      if (url === KEV_MIRROR_URL && index && isOlderCatalog(downloaded.catalog, index)) {
        logger.warn('KEV mirror catalog is older than installed catalog; retaining newer catalog', {
          mirrorVersion: downloaded.catalog.catalogVersion,
          mirrorDateReleased: downloaded.catalog.dateReleased,
          currentVersion: index.catalogVersion,
          currentDateReleased: index.dateReleased,
        });
        throw new FetchError('KEV mirror catalog is older than installed catalog', undefined, 'http');
      }
      index = buildIndex(downloaded.catalog, {
        catalogVersion: downloaded.catalog.catalogVersion,
        dateReleased: downloaded.catalog.dateReleased,
        lastFetched: nowFn().toISOString(),
        lastModified: downloaded.lastModified,
        etag: downloaded.etag,
        sourceUrl: url,
        staleSince: undefined,
      });
      refreshSuccesses += 1;
      logger.info('KEV catalog loaded', { count: index.count, catalogVersion: index.catalogVersion, sourceUrl: url });
      return;
    } catch (error) {
      lastError = error;
      logger.warn('KEV fetch failed', {
        url,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }
  refreshFailures += 1;
  if (index) {
    index = { ...index, staleSince: index.staleSince ?? nowFn().toISOString() };
    logger.warn('KEV refresh failed; serving stale catalog', {
      staleSince: index.staleSince,
      error: lastError instanceof Error ? lastError.message : String(lastError),
    });
    return;
  }
  throw lastError instanceof Error ? lastError : new Error(String(lastError));
}

/** Single-flight refresh. Safe to call concurrently. */
export function refreshKev(options: { force?: boolean } = {}): Promise<void> {
  if (refreshPromise) return refreshPromise;
  refreshPromise = (async () => {
    try {
      await loadFromNetwork(!options.force);
    } finally {
      refreshPromise = null;
    }
  })();
  return refreshPromise;
}

export function getRefreshMinutes(): number {
  const raw = Number(process.env.CISA_KEV_REFRESH_MINUTES ?? '60');
  if (!Number.isFinite(raw) || raw < 1) return 60;
  return Math.min(raw, 24 * 60);
}

/** Start background load + interval. Does not block. */
export function startKevBackgroundRefresh(): void {
  void refreshKev({ force: true }).catch((error) => {
    logger.error('Initial KEV load failed', { error: error instanceof Error ? error.message : String(error) });
  });
  if (refreshTimer) clearInterval(refreshTimer);
  const ms = getRefreshMinutes() * 60_000;
  refreshTimer = setInterval(() => {
    void refreshKev().catch((error) => {
      logger.warn('Scheduled KEV refresh failed', {
        error: error instanceof Error ? error.message : String(error),
      });
    });
  }, ms);
  // unref so Vitest / short-lived processes can exit
  if (typeof refreshTimer === 'object' && 'unref' in refreshTimer) {
    refreshTimer.unref();
  }
}

export function stopKevBackgroundRefresh(): void {
  if (refreshTimer) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
}

/** Inject a catalog (tests). */
export function loadKevFromCatalog(catalog: KevCatalog, meta: Partial<KevIndex> = {}): void {
  index = buildIndex(catalog, {
    catalogVersion: catalog.catalogVersion,
    dateReleased: catalog.dateReleased,
    lastFetched: meta.lastFetched ?? nowFn().toISOString(),
    lastModified: meta.lastModified,
    etag: meta.etag,
    sourceUrl: meta.sourceUrl ?? 'fixture://kev.json',
    staleSince: meta.staleSince,
  });
}

export function getKevIndex(): KevIndex | null {
  return index;
}

export async function ensureKevLoaded(): Promise<KevIndex> {
  if (index) return index;
  await refreshKev({ force: true });
  if (!index) throw new Error('KEV catalog is unavailable');
  return index;
}

export function checkCves(cveIds: string[]): { results: KevCheckResult[]; notInKev: string[] } {
  const idx = index;
  const today = utcToday();
  const results: KevCheckResult[] = [];
  const notInKev: string[] = [];
  for (const raw of cveIds) {
    const cveId = raw.toUpperCase();
    const entry = idx?.byCve.get(cveId);
    if (!entry) {
      results.push({ cveId, inKev: false });
      notInKev.push(cveId);
      continue;
    }
    results.push({
      cveId,
      inKev: true,
      dateAdded: entry.dateAdded,
      dueDate: entry.dueDate,
      overdue: isOverdue(entry.dueDate, today),
      knownRansomwareCampaignUse: entry.knownRansomwareCampaignUse,
      requiredAction: entry.requiredAction,
    });
  }
  return { results, notInKev };
}

export function getKevEntry(cveId: string): KevEntry | undefined {
  return index?.byCve.get(cveId.toUpperCase());
}

function decodeCursor(cursor: string | undefined): number {
  if (!cursor) return 0;
  try {
    const parsed = Number(Buffer.from(cursor, 'base64url').toString('utf8'));
    return Number.isInteger(parsed) && parsed >= 0 ? parsed : 0;
  } catch {
    return 0;
  }
}

function encodeCursor(offset: number): string {
  return Buffer.from(String(offset), 'utf8').toString('base64url');
}

export function searchKev(params: KevSearchParams): {
  items: KevEntry[];
  nextCursor?: string;
  totalMatched: number;
} {
  const today = utcToday();
  const q = params.query?.toLowerCase();
  const vendor = params.vendor?.toLowerCase();
  const product = params.product?.toLowerCase();
  const cwe = params.cwe ? normalizeCweId(params.cwe) : undefined;

  const matched = (index?.entries ?? []).filter((entry) => {
    if (vendor && !entry.vendorProject.toLowerCase().includes(vendor)) return false;
    if (product && !entry.product.toLowerCase().includes(product)) return false;
    if (cwe && !(entry.cwes ?? []).some((c) => c.toUpperCase() === cwe)) {
      return false;
    }
    if (params.addedAfter && entry.dateAdded < params.addedAfter) return false;
    if (params.addedBefore && entry.dateAdded > params.addedBefore) return false;
    if (params.dueBefore && entry.dueDate > params.dueBefore) return false;
    if (params.overdue === true && !isOverdue(entry.dueDate, today)) return false;
    if (params.overdue === false && isOverdue(entry.dueDate, today)) return false;
    if (params.ransomwareOnly && entry.knownRansomwareCampaignUse.toLowerCase() !== 'known') return false;
    if (q) {
      const hay = [
        entry.cveID,
        entry.vendorProject,
        entry.product,
        entry.vulnerabilityName,
        entry.shortDescription,
        ...(entry.cwes ?? []),
      ]
        .join(' ')
        .toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const offset = decodeCursor(params.cursor);
  const slice = matched.slice(offset, offset + params.limit);
  const nextOffset = offset + slice.length;
  return {
    items: slice,
    totalMatched: matched.length,
    nextCursor: nextOffset < matched.length ? encodeCursor(nextOffset) : undefined,
  };
}

export function recentKev(days: number, limit: number): KevEntry[] {
  const cutoffDate = new Date(nowFn());
  cutoffDate.setUTCDate(cutoffDate.getUTCDate() - days);
  const cutoff = cutoffDate.toISOString().slice(0, 10);
  return (index?.entries ?? []).filter((e) => e.dateAdded >= cutoff).slice(0, limit);
}

export function kevStats(
  groupBy: 'vendor' | 'product' | 'cwe' | 'month',
  top: number,
  since?: string
): Array<{ key: string; count: number }> {
  const counts = new Map<string, number>();
  for (const entry of index?.entries ?? []) {
    if (since && entry.dateAdded < since) continue;
    const keys: string[] = [];
    switch (groupBy) {
      case 'vendor':
        keys.push(entry.vendorProject || '(unknown)');
        break;
      case 'product':
        keys.push(entry.product || '(unknown)');
        break;
      case 'cwe':
        if (entry.cwes && entry.cwes.length > 0) keys.push(...entry.cwes);
        else keys.push('(none)');
        break;
      case 'month':
        keys.push(entry.dateAdded.slice(0, 7) || '(unknown)');
        break;
      default: {
        const _exhaustive: never = groupBy;
        throw new Error(`Unsupported groupBy: ${String(_exhaustive)}`);
      }
    }
    for (const key of keys) counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return [...counts.entries()]
    .map(([key, count]) => ({ key, count }))
    .sort((a, b) => b.count - a.count || a.key.localeCompare(b.key))
    .slice(0, top);
}

export function kevFeedStatus(docCacheStats?: {
  vulnrichment: ReturnType<TtlLruCache<unknown>['stats']>;
  csaf: ReturnType<TtlLruCache<unknown>['stats']>;
  rss: ReturnType<TtlLruCache<unknown>['stats']>;
}) {
  return {
    catalogVersion: index?.catalogVersion ?? null,
    dateReleased: index?.dateReleased ?? null,
    entryCount: index?.count ?? 0,
    lastFetched: index?.lastFetched ?? null,
    lastModified: index?.lastModified ?? null,
    sourceUrl: index?.sourceUrl ?? null,
    staleSince: index?.staleSince ?? null,
    refreshSuccesses,
    refreshFailures,
    refreshInFlight: refreshPromise != null,
    documentCaches: docCacheStats ?? null,
  };
}
