/**
 * CISA Vulnrichment (SSVC) documents from cisagov/vulnrichment on GitHub raw.
 */
import { createConcurrencyLimiter, TtlLruCache } from '../cache.js';
import { fetchAllowlisted, FetchError } from '../fetch.js';

const BASE =
  'https://raw.githubusercontent.com/cisagov/vulnrichment/develop';

export type SsvcOutcome = 'ssvc' | 'not_found' | 'no_ssvc' | 'fetch_failed';

export interface SsvcDecisionPoints {
  exploitation?: string;
  automatable?: string;
  technicalImpact?: string;
  version?: string;
  timestamp?: string;
  role?: string;
}

export interface SsvcResult {
  cveId: string;
  outcome: SsvcOutcome;
  ssvc?: SsvcDecisionPoints;
  error?: string;
}

type FetchImpl = typeof fetchAllowlisted;

const cache = new TtlLruCache<unknown>(500, 24 * 60 * 60_000, 60 * 60_000);
const runLimited = createConcurrencyLimiter(8);

let fetchImpl: FetchImpl = fetchAllowlisted;

export function __setVulnrichmentTestHooks(hooks: { fetch?: FetchImpl }): void {
  if (hooks.fetch) fetchImpl = hooks.fetch;
}

export function __resetVulnrichmentTestHooks(): void {
  fetchImpl = fetchAllowlisted;
}

export function clearVulnrichmentCache(): void {
  cache.clear();
}

export function vulnrichmentCacheStats() {
  return cache.stats();
}

/** Bucket path segment: CVE-2024-21412 → 21xxx */
export function vulnrichmentBucket(cveId: string): { year: string; bucket: string; path: string } {
  const match = /^CVE-(\d{4})-(\d{4,})$/i.exec(cveId.trim());
  if (!match) throw new Error(`Invalid CVE id: ${cveId}`);
  const year = match[1];
  const n = Number(match[2]);
  const bucket = `${Math.floor(n / 1000)}xxx`;
  const id = `CVE-${year}-${match[2]}`;
  return { year, bucket, path: `${year}/${bucket}/${id}.json` };
}

function extractSsvc(doc: unknown): SsvcDecisionPoints | undefined {
  if (!doc || typeof doc !== 'object') return undefined;
  const containers = (doc as { containers?: { adp?: unknown[] } }).containers;
  const adps = containers?.adp;
  if (!Array.isArray(adps)) return undefined;

  for (const adp of adps) {
    if (!adp || typeof adp !== 'object') continue;
    const title = String((adp as { title?: string }).title ?? '');
    if (title !== 'CISA ADP Vulnrichment') continue;
    const metrics = (adp as { metrics?: unknown[] }).metrics;
    if (!Array.isArray(metrics)) continue;
    for (const metric of metrics) {
      if (!metric || typeof metric !== 'object') continue;
      const other = (metric as { other?: { type?: string; content?: unknown } }).other;
      if (!other || other.type !== 'ssvc') continue;
      const content = (other.content ?? {}) as {
        options?: Array<Record<string, string>>;
        version?: string;
        timestamp?: string;
        role?: string;
      };
      const points: SsvcDecisionPoints = {
        version: content.version,
        timestamp: content.timestamp,
        role: content.role,
      };
      for (const opt of content.options ?? []) {
        if (!opt || typeof opt !== 'object') continue;
        if ('Exploitation' in opt) points.exploitation = String(opt.Exploitation);
        if ('Automatable' in opt) points.automatable = String(opt.Automatable);
        if ('Technical Impact' in opt) points.technicalImpact = String(opt['Technical Impact']);
      }
      return points;
    }
  }
  return undefined;
}

async function fetchOne(cveId: string): Promise<SsvcResult> {
  const id = cveId.toUpperCase();
  const cached = cache.get(id);
  if (cached.hit) {
    if (cached.negative) return { cveId: id, outcome: 'not_found' };
    const ssvc = extractSsvc(cached.value);
    if (!ssvc) return { cveId: id, outcome: 'no_ssvc' };
    return { cveId: id, outcome: 'ssvc', ssvc };
  }

  let path: string;
  try {
    path = vulnrichmentBucket(id).path;
  } catch (error) {
    return { cveId: id, outcome: 'fetch_failed', error: error instanceof Error ? error.message : String(error) };
  }

  const url = `${BASE}/${path}`;
  try {
    const result = await fetchImpl(url);
    const doc = JSON.parse(result.body.toString('utf8')) as unknown;
    cache.set(id, doc);
    const ssvc = extractSsvc(doc);
    if (!ssvc) return { cveId: id, outcome: 'no_ssvc' };
    return { cveId: id, outcome: 'ssvc', ssvc };
  } catch (error) {
    if (error instanceof FetchError && error.status === 404) {
      cache.setNegative(id);
      return { cveId: id, outcome: 'not_found' };
    }
    return {
      cveId: id,
      outcome: 'fetch_failed',
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

export async function getSsvcForCves(cveIds: string[]): Promise<SsvcResult[]> {
  return Promise.all(cveIds.map((cveId) => runLimited(() => fetchOne(cveId))));
}

/** Seed cache from a fixture document (tests). */
export function seedVulnrichmentCache(cveId: string, doc: unknown): void {
  cache.set(cveId.toUpperCase(), doc);
}

export function seedVulnrichmentNegative(cveId: string): void {
  cache.setNegative(cveId.toUpperCase());
}
