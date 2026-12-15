import { afterEach, describe, expect, it, vi } from 'vitest';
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

function assertManualRedirect(init: RequestInit | undefined): void {
  expect(init?.redirect).toBe('manual');
}

describe('manual redirect allowlisting', () => {
  it('follows an allowlisted redirect hop', async () => {
    const calls: string[] = [];
    __setFetchTestHooks({
      fetch: async (input, init) => {
        assertManualRedirect(init);
        const url = String(input);
        calls.push(url);
        if (url.endsWith('/start')) {
          return new Response(null, {
            status: 302,
            headers: {
              Location:
                'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json',
            },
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
      fetch: async (input, init) => {
        assertManualRedirect(init);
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
      fetch: async (_input, init) => {
        assertManualRedirect(init);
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

  it('cancels redirect bodies instead of buffering them', async () => {
    const cancel = vi.fn(async () => undefined);
    __setFetchTestHooks({
      fetch: async (_input, init) => {
        assertManualRedirect(init);
        const body = new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('x'.repeat(1024)));
          },
        });
        const originalCancel = body.cancel.bind(body);
        body.cancel = async (reason?: unknown) => {
          cancel();
          return originalCancel(reason);
        };
        return new Response(body, {
          status: 302,
          headers: { Location: 'http://127.0.0.1/blocked' },
        });
      },
    });

    await expect(fetchAllowlisted('https://www.cisa.gov/feed')).rejects.toMatchObject({
      code: 'host_blocked',
    });
    expect(cancel).toHaveBeenCalled();
  });

  it('cancels the body when Content-Length exceeds the cap', async () => {
    const cancel = vi.fn(async () => undefined);
    __setFetchTestHooks({
      fetch: async (_input, init) => {
        assertManualRedirect(init);
        const body = new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('payload'));
          },
        });
        const originalCancel = body.cancel.bind(body);
        body.cancel = async (reason?: unknown) => {
          cancel();
          return originalCancel(reason);
        };
        return new Response(body, {
          status: 200,
          headers: { 'content-length': String(10 * 1024 * 1024) },
        });
      },
    });

    await expect(
      fetchAllowlisted('https://www.cisa.gov/big', { maxBytes: 1024 })
    ).rejects.toMatchObject({ code: 'too_large', status: 200 });
    expect(cancel).toHaveBeenCalled();
  });

  it('keeps HTTP status when body cancel() rejects on a non-OK response', async () => {
    const cleanup = new Error('stream already errored');
    __setFetchTestHooks({
      fetch: async (_input, init) => {
        assertManualRedirect(init);
        const body = new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('not found'));
          },
        });
        body.cancel = async () => {
          throw cleanup;
        };
        return new Response(body, { status: 404, statusText: 'Not Found' });
      },
    });

    await expect(fetchAllowlisted('https://www.cisa.gov/missing')).rejects.toMatchObject({
      name: 'FetchError',
      code: 'http',
      status: 404,
      cause: cleanup,
    });
  });

  it('keeps too_large status when Content-Length cancel() rejects', async () => {
    const cleanup = new Error('cancel failed');
    __setFetchTestHooks({
      fetch: async (_input, init) => {
        assertManualRedirect(init);
        const body = new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('payload'));
          },
        });
        body.cancel = async () => {
          throw cleanup;
        };
        return new Response(body, {
          status: 200,
          headers: { 'content-length': String(10 * 1024 * 1024) },
        });
      },
    });

    await expect(
      fetchAllowlisted('https://www.cisa.gov/big', { maxBytes: 1024 })
    ).rejects.toMatchObject({
      name: 'FetchError',
      code: 'too_large',
      status: 200,
      cause: cleanup,
    });
  });

  it('keeps too_large when streaming reader.cancel() rejects after the size cap', async () => {
    const cleanup = new Error('reader cancel failed');
    __setFetchTestHooks({
      fetch: async (_input, init) => {
        assertManualRedirect(init);
        let reads = 0;
        const body = new ReadableStream({
          pull(controller) {
            reads += 1;
            controller.enqueue(new TextEncoder().encode('x'.repeat(800)));
            if (reads >= 3) controller.close();
          },
          cancel() {
            throw cleanup;
          },
        });
        return new Response(body, { status: 200 });
      },
    });

    await expect(
      fetchAllowlisted('https://www.cisa.gov/stream', { maxBytes: 1024 })
    ).rejects.toMatchObject({
      name: 'FetchError',
      code: 'too_large',
      status: 200,
      cause: cleanup,
    });
  });
});
