import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  __resetKevTestHooks,
  __setKevTestHooks,
  getKevIndex,
  isOverdue,
  loadKevFromCatalog,
  refreshKev,
  stopKevBackgroundRefresh,
  type KevCatalog,
} from '../sources/kev.js';
import { readFixtureJson } from './test-helpers.js';

const fixture = readFixtureJson<KevCatalog>('kev.json');

afterEach(() => {
  stopKevBackgroundRefresh();
  __resetKevTestHooks();
  vi.useRealTimers();
});

describe('KEV overdue math', () => {
  it('compares dueDate to UTC today as YYYY-MM-DD', () => {
    __setKevTestHooks({ now: () => new Date('2026-12-14T12:00:00Z') });
    expect(isOverdue('2026-12-13')).toBe(true);
    expect(isOverdue('2026-12-14')).toBe(false);
    expect(isOverdue('2026-12-15')).toBe(false);
  });
});

describe('KEV refresh', () => {
  it('keeps the last good copy when upstream returns 500', async () => {
    loadKevFromCatalog(fixture, {
      etag: '"v1"',
      lastModified: 'Mon, 01 Dec 2026 00:00:00 GMT',
      sourceUrl: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    });
    const before = getKevIndex();
    expect(before?.count).toBeGreaterThan(0);

    __setKevTestHooks({
      fetch: async () => {
        const { FetchError } = await import('../fetch.js');
        throw new FetchError('HTTP 500', 500, 'http');
      },
    });

    await refreshKev({ force: true });
    const after = getKevIndex();
    expect(after?.count).toBe(before?.count);
    expect(after?.staleSince).toBeTruthy();
    expect(after?.byCve.size).toBe(before?.byCve.size);
  });

  it('honors ETag 304 without replacing the catalog', async () => {
    loadKevFromCatalog(fixture, {
      etag: '"abc"',
      lastModified: 'Mon, 01 Dec 2026 00:00:00 GMT',
      sourceUrl: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    });
    const beforeCount = getKevIndex()?.count;

    let sawConditional = false;
    __setKevTestHooks({
      fetch: async (_url, options) => {
        sawConditional = options?.etag === '"abc"';
        return {
          status: 304,
          body: Buffer.alloc(0),
          etag: '"abc"',
          lastModified: 'Mon, 01 Dec 2026 00:00:00 GMT',
          notModified: true,
        };
      },
    });

    await refreshKev();
    expect(sawConditional).toBe(true);
    expect(getKevIndex()?.count).toBe(beforeCount);
    expect(getKevIndex()?.staleSince).toBeUndefined();
  });
});
