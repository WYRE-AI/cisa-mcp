import { afterEach, describe, expect, it } from 'vitest';
import {
  __resetFetchTestHooks,
  __setFetchTestHooks,
  fetchAllowlisted,
  MAX_REDIRECTS,
} from '../fetch.js';

afterEach(() => {
  __resetFetchTestHooks();
});

function jsonResponse(body: string, init: ResponseInit = {}): Response {
  return new Response(body, {
    status: 200,
    headers: { 'content-type': 'application/json', ...(init.headers ?? {}) },
    ...init,
  });
}

describe('manual redirect allowlisting', () => {
  it('follows an allowlisted redirect hop', async () => {
    const calls: string[] = [];
    __setFetchTestHooks({
      fetch: async (input) => {
        const url = String(input);
        calls.push(url);
        if (url.endsWith('/start')) {
          return new Response(null, {
            status: 302,
            headers: { Location: 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json' },
          });
        }
        return jsonResponse('{"ok":true}');
      },
    });

    const result = await fetchAllowlisted('https://www.cisa.gov/start');
    expect(result.status).toBe(200);
    expect(result.body.toString('utf8')).toBe('{"ok":true}');
    expect(calls).toEqual([
      'https://www.cisa.gov/start',
      'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json',
    ]);
  });

  it('rejects a disallowed redirect Location before following it', async () => {
    let secondHop = false;
    __setFetchTestHooks({
      fetch: async (input) => {
        const url = String(input);
        if (url.includes('evil') || url.includes('127.0.0.1')) {
          secondHop = true;
          return jsonResponse('should-not-reach');
        }
        return new Response(null, {
          status: 302,
          headers: { Location: 'http://127.0.0.1:8080/internal' },
        });
      },
    });

    await expect(fetchAllowlisted('https://www.cisa.gov/feed')).rejects.toMatchObject({
      code: 'host_blocked',
    });
    expect(secondHop).toBe(false);
  });

  it('rejects when redirect hop limit is exceeded', async () => {
    let hops = 0;
    __setFetchTestHooks({
      fetch: async () => {
        hops += 1;
        return new Response(null, {
          status: 302,
          headers: { Location: `https://www.cisa.gov/hop-${hops}` },
        });
      },
    });

    await expect(fetchAllowlisted('https://www.cisa.gov/start')).rejects.toMatchObject({
      code: 'redirect',
    });
    // initial request + MAX_REDIRECTS attempted follows that each return 302
    expect(hops).toBe(MAX_REDIRECTS + 1);
  });
});
