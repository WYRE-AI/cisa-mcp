/**
 * CISA ICS CSAF advisories from cisagov/CSAF on GitHub raw.
 */
import { TtlLruCache } from '../cache.js';
import { fetchAllowlisted, FetchError } from '../fetch.js';

const BASE = 'https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white';

export interface FlattenedIcsAdvisory {
  advisoryId: string;
  title: string;
  initialReleaseDate?: string;
  currentReleaseDate?: string;
  status?: string;
  version?: string;
  affected: Array<{
    vendor?: string;
    product?: string;
    productId?: string;
    versions?: string[];
  }>;
  cves: Array<{
    cve?: string;
    cvss?: {
      version?: string;
      baseScore?: number;
      baseSeverity?: string;
      vectorString?: string;
    };
    cwes?: Array<{ id?: string; name?: string }>;
  }>;
  remediations: Array<{
    category?: string;
    details?: string;
    url?: string;
    date?: string;
    /** CVE this remediation is attached to in the CSAF document (when present). */
    cve?: string;
    /** CSAF product_ids this remediation applies to. */
    productIds?: string[];
  }>;
  sectors: string[];
  revisionHistory: Array<{
    date?: string;
    number?: string;
    summary?: string;
  }>;
}

type FetchImpl = typeof fetchAllowlisted;
const cache = new TtlLruCache<unknown>(500, 24 * 60 * 60_000, 60 * 60_000);
let fetchImpl: FetchImpl = fetchAllowlisted;

export function __setCsafTestHooks(hooks: { fetch?: FetchImpl }): void {
  if (hooks.fetch) fetchImpl = hooks.fetch;
}

export function __resetCsafTestHooks(): void {
  fetchImpl = fetchAllowlisted;
}

export function clearCsafCache(): void {
  cache.clear();
}

export function csafCacheStats() {
  return cache.stats();
}

/** ICSA-24-191-01 → 2024/icsa-24-191-01.json */
export function csafPathForAdvisoryId(advisoryId: string): string {
  const match = /^(ICS(?:A|MA))-(\d{2})-(\d{3})-(\d{2})$/i.exec(advisoryId.trim());
  if (!match) throw new Error(`Invalid ICS advisory id: ${advisoryId}`);
  const kind = match[1].toLowerCase();
  const yy = match[2];
  const year = Number(yy) >= 70 ? `19${yy}` : `20${yy}`;
  const file = `${kind}-${yy}-${match[3]}-${match[4]}.json`;
  return `${year}/${file}`;
}

function walkProducts(
  branch: unknown,
  trail: { vendor?: string; product?: string; productId?: string },
  out: FlattenedIcsAdvisory['affected']
): void {
  if (!branch || typeof branch !== 'object') return;
  const b = branch as {
    category?: string;
    name?: string;
    branches?: unknown[];
    product?: { name?: string; product_id?: string };
  };
  const next = { ...trail };
  const productId = b.product?.product_id;
  if (b.category === 'vendor') next.vendor = b.name;
  if (b.category === 'product_name') next.product = b.name;
  if (
    (b.category === 'product_version' || b.category === 'product_version_range') &&
    next.product
  ) {
    const existing = out.find(
      (a) => a.vendor === next.vendor && a.product === next.product && a.productId === productId
    );
    if (existing) {
      existing.versions = [...(existing.versions ?? []), String(b.name ?? '')];
      existing.productId = productId;
    } else {
      out.push({
        vendor: next.vendor,
        product: next.product,
        productId,
        versions: [String(b.name ?? '')],
      });
    }
  }
  for (const child of b.branches ?? []) walkProducts(child, next, out);
  if (b.product?.name && next.product == null) {
    out.push({ vendor: next.vendor, product: b.product.name, productId });
  }
}

export function flattenCsaf(doc: unknown, advisoryId: string): FlattenedIcsAdvisory {
  const root = (doc ?? {}) as {
    document?: {
      title?: string;
      tracking?: {
        id?: string;
        initial_release_date?: string;
        current_release_date?: string;
        status?: string;
        version?: string;
        revision_history?: Array<{ date?: string; number?: string; summary?: string }>;
      };
      notes?: Array<{ category?: string; title?: string; text?: string }>;
    };
    product_tree?: { branches?: unknown[] };
    vulnerabilities?: Array<{
      cve?: string;
      cwe?: { id?: string; name?: string };
      cwes?: Array<{ id?: string; name?: string }>;
      scores?: Array<{
        cvss_v3?: {
          version?: string;
          baseScore?: number;
          baseSeverity?: string;
          vectorString?: string;
        };
        cvss_v2?: {
          version?: string;
          baseScore?: number;
          baseSeverity?: string;
          vectorString?: string;
        };
      }>;
      remediations?: Array<{
        category?: string;
        details?: string;
        url?: string;
        date?: string;
        product_ids?: string[];
      }>;
    }>;
  };

  const affected: FlattenedIcsAdvisory['affected'] = [];
  for (const branch of root.product_tree?.branches ?? []) walkProducts(branch, {}, affected);

  const cves: FlattenedIcsAdvisory['cves'] = [];
  const remediations: FlattenedIcsAdvisory['remediations'] = [];
  for (const vuln of root.vulnerabilities ?? []) {
    const score = vuln.scores?.[0];
    const cvss = score?.cvss_v3 ?? score?.cvss_v2;
    const cwes = vuln.cwes ?? (vuln.cwe ? [vuln.cwe] : undefined);
    cves.push({
      cve: vuln.cve,
      cvss: cvss
        ? {
            version: cvss.version,
            baseScore: cvss.baseScore,
            baseSeverity: cvss.baseSeverity,
            vectorString: cvss.vectorString,
          }
        : undefined,
      cwes,
    });
    for (const rem of vuln.remediations ?? []) {
      remediations.push({
        category: rem.category,
        details: rem.details,
        url: rem.url,
        date: rem.date,
        cve: vuln.cve,
        productIds: rem.product_ids,
      });
    }
  }

  const sectors: string[] = [];
  for (const note of root.document?.notes ?? []) {
    // CISA CSAF puts the label in note.title (e.g. "Critical infrastructure sectors")
    // and the sector names in note.text.
    if (note.category === 'other' && note.title && /sector/i.test(note.title) && note.text) {
      sectors.push(note.text);
    }
  }

  return {
    advisoryId: root.document?.tracking?.id ?? advisoryId.toUpperCase(),
    title: root.document?.title ?? '',
    initialReleaseDate: root.document?.tracking?.initial_release_date,
    currentReleaseDate: root.document?.tracking?.current_release_date,
    status: root.document?.tracking?.status,
    version: root.document?.tracking?.version,
    affected,
    cves,
    remediations,
    sectors,
    revisionHistory: root.document?.tracking?.revision_history ?? [],
  };
}

export async function getIcsAdvisory(advisoryId: string): Promise<FlattenedIcsAdvisory> {
  const id = advisoryId.toUpperCase();
  const cached = cache.get(id);
  if (cached.hit) {
    if (cached.negative) throw new FetchError(`ICS advisory not found: ${id}`, 404, 'http');
    return flattenCsaf(cached.value, id);
  }

  const path = csafPathForAdvisoryId(id);
  const url = `${BASE}/${path}`;
  try {
    const result = await fetchImpl(url);
    const doc = JSON.parse(result.body.toString('utf8')) as unknown;
    cache.set(id, doc);
    return flattenCsaf(doc, id);
  } catch (error) {
    if (error instanceof FetchError && error.status === 404) {
      cache.setNegative(id);
    }
    throw error;
  }
}

export function seedCsafCache(advisoryId: string, doc: unknown): void {
  cache.set(advisoryId.toUpperCase(), doc);
}
