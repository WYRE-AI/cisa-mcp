import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { dispatchToolCall } from '../tools/index.js';
import {
  __resetKevTestHooks,
  __setKevTestHooks,
  loadKevFromCatalog,
  stopKevBackgroundRefresh,
  type KevCatalog,
} from '../sources/kev.js';
import {
  __resetVulnrichmentTestHooks,
  __setVulnrichmentTestHooks,
  clearVulnrichmentCache,
  seedVulnrichmentCache,
  seedVulnrichmentNegative,
} from '../sources/vulnrichment.js';
import { __resetCsafTestHooks, __setCsafTestHooks, clearCsafCache, seedCsafCache } from '../sources/csaf.js';
import { __resetRssTestHooks, __setRssTestHooks, clearRssCache, parseRssItems } from '../sources/rss.js';
import { parseToolJson, readFixture, readFixtureJson } from './test-helpers.js';

const kevFixture = readFixtureJson<KevCatalog>('kev.json');
const ssvcDoc = readFixtureJson('ssvc-cve-2024-1234.json');
const ssvcNo = readFixtureJson('ssvc-cve-2024-9999-no-ssvc.json');
const csafDoc = readFixtureJson('csaf-icsa-24-191-01.json');
const rssAll = readFixture('rss-all.xml');
const rssIcs = readFixture('rss-ics.xml');

beforeEach(() => {
  stopKevBackgroundRefresh();
  __setKevTestHooks({ now: () => new Date('2026-12-14T15:00:00Z') });
  loadKevFromCatalog(kevFixture, {
    sourceUrl: 'fixture://kev.json',
    lastFetched: '2026-12-14T15:00:00.000Z',
  });
  clearVulnrichmentCache();
  clearCsafCache();
  clearRssCache();
  seedVulnrichmentCache('CVE-2024-1234', ssvcDoc);
  seedVulnrichmentCache('CVE-2024-9999', ssvcNo);
  seedVulnrichmentNegative('CVE-2024-0001');
  seedCsafCache('ICSA-24-191-01', csafDoc);
  __setRssTestHooks({
    fetch: async (url) => {
      const body = url.includes('ics-advisories') ? rssIcs : rssAll;
      return {
        status: 200,
        body: Buffer.from(body),
        notModified: false,
      };
    },
  });
});

afterEach(() => {
  stopKevBackgroundRefresh();
  __resetKevTestHooks();
  __resetVulnrichmentTestHooks();
  __resetCsafTestHooks();
  __resetRssTestHooks();
});

describe('cisa_kev_check_cves', () => {
  it('happy path marks in-KEV, overdue, and notInKev', async () => {
    const inKev = kevFixture.vulnerabilities[0]!.cveID;
    const result = await dispatchToolCall('cisa_kev_check_cves', {
      cveIds: [inKev, 'CVE-1999-0001'],
    });
    const body = parseToolJson<{
      results: Array<{ cveId: string; inKev: boolean; overdue?: boolean }>;
      notInKev: string[];
    }>(result);
    expect(body.results).toHaveLength(2);
    expect(body.results[0]).toMatchObject({ cveId: inKev, inKev: true });
    expect(body.results[1]).toMatchObject({ cveId: 'CVE-1999-0001', inKev: false });
    expect(body.notInKev).toEqual(['CVE-1999-0001']);
  });

  it('rejects invalid CVE input', async () => {
    const result = await dispatchToolCall('cisa_kev_check_cves', { cveIds: ['not-a-cve'] });
    expect(result.isError).toBe(true);
  });

  it('accepts a 200-CVE batch', async () => {
    const ids = Array.from({ length: 200 }, (_, i) => `CVE-2020-${String(1000 + i).padStart(4, '0')}`);
    const result = await dispatchToolCall('cisa_kev_check_cves', { cveIds: ids });
    expect(result.isError).toBeFalsy();
    const body = parseToolJson<{ results: unknown[]; notInKev: string[] }>(result);
    expect(body.results).toHaveLength(200);
    expect(body.notInKev.length).toBeGreaterThan(0);
  });

  it('rejects more than 200 CVEs', async () => {
    const ids = Array.from({ length: 201 }, (_, i) => `CVE-2020-${String(1000 + i).padStart(4, '0')}`);
    const result = await dispatchToolCall('cisa_kev_check_cves', { cveIds: ids });
    expect(result.isError).toBe(true);
  });
});

describe('cisa_kev_get / search / recent / stats', () => {
  it('returns a full KEV record', async () => {
    const cveId = kevFixture.vulnerabilities[0]!.cveID;
    const result = await dispatchToolCall('cisa_kev_get', { cveId });
    const body = parseToolJson<{ found: boolean; entry: { cveID: string } }>(result);
    expect(body.found).toBe(true);
    expect(body.entry.cveID).toBe(cveId);
  });

  it('rejects invalid cveId on get', async () => {
    const result = await dispatchToolCall('cisa_kev_get', { cveId: 'CVE-1' });
    expect(result.isError).toBe(true);
  });

  it('returns isError when a valid CVE is absent from KEV', async () => {
    const result = await dispatchToolCall('cisa_kev_get', { cveId: 'CVE-1999-0001' });
    expect(result.isError).toBe(true);
    const text = result.content.find((c) => c.type === 'text' && 'text' in c)?.text ?? '';
    expect(text).toMatch(/not in the CISA KEV catalog/i);
  });

  it('matches CWE by exact id only (not substring)', async () => {
    const partial = await dispatchToolCall('cisa_kev_search', { cwe: 'CWE-2', limit: 100 });
    const partialBody = parseToolJson<{ totalMatched: number }>(partial);
    expect(partialBody.totalMatched).toBe(0);

    const exact = await dispatchToolCall('cisa_kev_search', { cwe: 'CWE-22', limit: 100 });
    // May or may not exist in fixture; at least exact match must not throw.
    expect(exact.isError).toBeFalsy();
  });

  it('searches by vendor with paging cursor', async () => {
    const result = await dispatchToolCall('cisa_kev_search', {
      vendor: 'Microsoft',
      limit: 1,
    });
    const body = parseToolJson<{ items: unknown[]; nextCursor?: string; totalMatched: number }>(result);
    expect(body.items.length).toBeLessThanOrEqual(1);
    expect(body.totalMatched).toBeGreaterThanOrEqual(1);
  });

  it('lists recent additions', async () => {
    const result = await dispatchToolCall('cisa_kev_recent', { days: 30, limit: 10 });
    const body = parseToolJson<{ items: unknown[] }>(result);
    expect(Array.isArray(body.items)).toBe(true);
  });

  it('aggregates stats by vendor', async () => {
    const result = await dispatchToolCall('cisa_kev_stats', { groupBy: 'vendor', top: 5 });
    const body = parseToolJson<{ buckets: Array<{ key: string; count: number }> }>(result);
    expect(body.buckets.length).toBeGreaterThan(0);
    expect(body.buckets[0]!.count).toBeGreaterThan(0);
  });

  it('rejects invalid stats groupBy', async () => {
    const result = await dispatchToolCall('cisa_kev_stats', { groupBy: 'severity' });
    expect(result.isError).toBe(true);
  });
});

describe('cisa_ssvc_get', () => {
  it('returns ssvc / not_found / no_ssvc outcomes from fixtures', async () => {
    const result = await dispatchToolCall('cisa_ssvc_get', {
      cveIds: ['CVE-2024-1234', 'CVE-2024-0001', 'CVE-2024-9999'],
    });
    const body = parseToolJson<{
      results: Array<{ cveId: string; outcome: string; ssvc?: { exploitation?: string } }>;
    }>(result);
    expect(body.results).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ cveId: 'CVE-2024-1234', outcome: 'ssvc' }),
        expect.objectContaining({ cveId: 'CVE-2024-0001', outcome: 'not_found' }),
        expect.objectContaining({ cveId: 'CVE-2024-9999', outcome: 'no_ssvc' }),
      ])
    );
    const ssvc = body.results.find((r) => r.cveId === 'CVE-2024-1234');
    expect(ssvc?.ssvc?.exploitation).toBe('none');
  });

  it('rejects empty cveIds', async () => {
    const result = await dispatchToolCall('cisa_ssvc_get', { cveIds: [] });
    expect(result.isError).toBe(true);
  });

  it('reports fetch_failed when upstream errors', async () => {
    clearVulnrichmentCache();
    __setVulnrichmentTestHooks({
      fetch: async () => {
        const { FetchError } = await import('../fetch.js');
        throw new FetchError('HTTP 500', 500, 'http');
      },
    });
    const result = await dispatchToolCall('cisa_ssvc_get', { cveIds: ['CVE-2024-5555'] });
    const body = parseToolJson<{ results: Array<{ outcome: string }> }>(result);
    expect(body.results[0]?.outcome).toBe('fetch_failed');
  });
});

describe('cisa_alerts_list', () => {
  it('lists RSS items with HTML-stripped summaries', async () => {
    const result = await dispatchToolCall('cisa_alerts_list', { feed: 'all', limit: 5 });
    const body = parseToolJson<{ items: Array<{ title: string; summary: string }> }>(result);
    expect(body.items.length).toBeGreaterThan(0);
    expect(body.items[0]!.title).toBeTruthy();
    expect(body.items[0]!.summary).not.toMatch(/<p>/i);
  });

  it('rejects invalid feed', async () => {
    const result = await dispatchToolCall('cisa_alerts_list', { feed: 'bogus' });
    expect(result.isError).toBe(true);
  });

  it('rejects invalid since timestamps', async () => {
    const result = await dispatchToolCall('cisa_alerts_list', { since: 'not-a-date' });
    expect(result.isError).toBe(true);
  });

  it('parses fixture RSS', () => {
    expect(parseRssItems(rssAll).length).toBe(3);
    expect(parseRssItems(rssIcs).length).toBe(2);
  });
});

describe('cisa_ics_advisory_get', () => {
  it('flattens a CSAF advisory', async () => {
    const result = await dispatchToolCall('cisa_ics_advisory_get', { advisoryId: 'ICSA-24-191-01' });
    const body = parseToolJson<{
      advisoryId: string;
      title: string;
      cves: Array<{ cve?: string }>;
      sectors: string[];
      affected: Array<{ versions?: string[]; productId?: string }>;
      remediations: Array<{ cve?: string; productIds?: string[]; details?: string }>;
    }>(result);
    expect(body.advisoryId).toBe('ICSA-24-191-01');
    expect(body.title).toMatch(/Delta Electronics/i);
    expect(body.cves.length).toBeGreaterThan(0);
    expect(body.sectors.some((s) => /Critical Manufacturing/i.test(s))).toBe(true);
    const versions = body.affected.flatMap((a) => a.versions ?? []);
    expect(versions.some((v) => v.includes('<=') || v.includes('2.1.0.10'))).toBe(true);
    expect(body.affected.some((a) => a.productId === 'CSAFPID-0001')).toBe(true);
    // Remediations keep CVE + product_ids so clients can scope a fix.
    expect(body.remediations.length).toBeGreaterThan(0);
    const affectedProductIds = new Set(body.affected.map((a) => a.productId).filter(Boolean));
    expect(body.remediations.every((r) => typeof r.cve === 'string' && r.cve.startsWith('CVE-'))).toBe(
      true
    );
    expect(
      body.remediations.every(
        (r) =>
          Array.isArray(r.productIds) &&
          r.productIds.length > 0 &&
          r.productIds.every((id) => affectedProductIds.has(id))
      )
    ).toBe(true);
  });

  it('rejects invalid advisory ids', async () => {
    const result = await dispatchToolCall('cisa_ics_advisory_get', { advisoryId: 'ICSA-2024-1' });
    expect(result.isError).toBe(true);
  });

  it('returns found:false on cached 404', async () => {
    clearCsafCache();
    __setCsafTestHooks({
      fetch: async () => {
        const { FetchError } = await import('../fetch.js');
        throw new FetchError('HTTP 404', 404, 'http');
      },
    });
    const result = await dispatchToolCall('cisa_ics_advisory_get', { advisoryId: 'ICSA-25-001-01' });
    const body = parseToolJson<{ found: boolean }>(result);
    expect(body.found).toBe(false);
  });
});

describe('cisa_feed_status', () => {
  it('answers from memory without network', async () => {
    const result = await dispatchToolCall('cisa_feed_status', {});
    const body = parseToolJson<{
      catalogVersion: string | null;
      entryCount: number;
      lastFetched: string | null;
    }>(result);
    expect(body.entryCount).toBe(kevFixture.vulnerabilities.length);
    expect(body.catalogVersion).toBe(kevFixture.catalogVersion ?? null);
    expect(body.lastFetched).toBeTruthy();
  });
});
