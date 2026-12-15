/**
 * Allowlisted outbound HTTP for CISA public feeds.
 * Callers never supply URLs — only host-allowlisted constants from sources/*.
 *
 * Redirects use `redirect: 'manual'`: every Location hop is allowlist-checked
 * before the next request (CISA SEC L1 / CWE-918).
 */
import { USER_AGENT } from './version.js';

export const ALLOWED_HOSTS = new Set(['www.cisa.gov', 'raw.githubusercontent.com']);

export const DEFAULT_TIMEOUT_MS = 15_000;
export const KEV_MAX_BYTES = 10 * 1024 * 1024;
export const DEFAULT_MAX_BYTES = 5 * 1024 * 1024;
/** Max redirect hops (each hop must pass the allowlist before the next request). */
export const MAX_REDIRECTS = 5;

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export class FetchError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly code?: 'timeout' | 'too_large' | 'host_blocked' | 'network' | 'http' | 'redirect',
    options?: { cause?: unknown }
  ) {
    super(message, options);
    this.name = 'FetchError';
  }
}

export interface FetchOptions {
  timeoutMs?: number;
  maxBytes?: number;
  etag?: string;
  lastModified?: string;
  method?: 'GET' | 'HEAD';
}

export interface FetchResult {
  status: number;
  body: Buffer;
  etag?: string;
  lastModified?: string;
  notModified: boolean;
}

export function assertAllowedUrl(urlString: string, base?: string | URL): URL {
  let url: URL;
  try {
    url = base ? new URL(urlString, base) : new URL(urlString);
  } catch {
    throw new FetchError(`Invalid URL: ${urlString}`, undefined, 'host_blocked');
  }
  if (url.protocol !== 'https:') {
    throw new FetchError(`Blocked non-HTTPS URL host: ${url.host}`, undefined, 'host_blocked');
  }
  if (!ALLOWED_HOSTS.has(url.hostname)) {
    throw new FetchError(`Blocked host (not on allowlist): ${url.hostname}`, undefined, 'host_blocked');
  }
  return url;
}

type FetchImpl = typeof fetch;
let fetchImpl: FetchImpl = fetch;

/** Test hook — restore with __resetFetchTestHooks. */
export function __setFetchTestHooks(hooks: { fetch?: FetchImpl }): void {
  if (hooks.fetch) fetchImpl = hooks.fetch;
}

export function __resetFetchTestHooks(): void {
  fetchImpl = fetch;
}

/**
 * Best-effort body cancel. Never lets a cleanup failure replace a primary
 * FetchError (status/code must stay intact for callers like CSAF 404 caching).
 */
async function discardResponseBody(response: Response): Promise<unknown | undefined> {
  try {
    await response.body?.cancel();
    return undefined;
  } catch (error) {
    return error;
  }
}

function throwHttpError(
  message: string,
  status: number | undefined,
  code: FetchError['code'],
  cleanupError?: unknown
): never {
  throw new FetchError(message, status, code, cleanupError !== undefined ? { cause: cleanupError } : undefined);
}

async function readBodyCapped(response: Response, maxBytes: number): Promise<Buffer> {
  const contentLength = Number(response.headers.get('content-length'));
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    const cleanupError = await discardResponseBody(response);
    throwHttpError(
      `Response Content-Length ${contentLength} exceeds ${maxBytes} bytes`,
      response.status,
      'too_large',
      cleanupError
    );
  }

  const reader = response.body?.getReader();
  if (!reader) {
    const buf = Buffer.from(await response.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      throw new FetchError(`Response body exceeds ${maxBytes} bytes`, response.status, 'too_large');
    }
    return buf;
  }

  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      let cleanupError: unknown;
      try {
        await reader.cancel();
      } catch (error) {
        cleanupError = error;
      }
      throwHttpError(
        `Response body exceeds ${maxBytes} bytes`,
        response.status,
        'too_large',
        cleanupError
      );
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c)));
}

/**
 * GET/HEAD against an allowlisted HTTPS URL with timeout, size cap,
 * conditional-request headers, and manually validated redirects.
 */
export async function fetchAllowlisted(
  urlString: string,
  options: FetchOptions = {}
): Promise<FetchResult> {
  let currentUrl = assertAllowedUrl(urlString);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  let method = options.method ?? 'GET';

  const headers: Record<string, string> = {
    'User-Agent': USER_AGENT,
    Accept: '*/*',
  };
  if (options.etag) headers['If-None-Match'] = options.etag;
  if (options.lastModified) headers['If-Modified-Since'] = options.lastModified;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    for (let hop = 0; ; hop += 1) {
      const response = await fetchImpl(currentUrl, {
        method,
        headers,
        signal: controller.signal,
        redirect: 'manual',
      });

      if (REDIRECT_STATUSES.has(response.status)) {
        // Cancel rather than buffering — redirect bodies can be large and are unused.
        const cleanupError = await discardResponseBody(response);
        if (hop >= MAX_REDIRECTS) {
          throwHttpError(`Too many redirects (max ${MAX_REDIRECTS})`, response.status, 'redirect', cleanupError);
        }
        const location = response.headers.get('location');
        if (!location) {
          throwHttpError(
            `Redirect ${response.status} missing Location header`,
            response.status,
            'redirect',
            cleanupError
          );
        }
        // Validate BEFORE the next request — never follow off-allowlist hops.
        currentUrl = assertAllowedUrl(location, currentUrl);
        continue;
      }

      const etag = response.headers.get('etag') ?? undefined;
      const lastModified = response.headers.get('last-modified') ?? undefined;

      if (response.status === 304) {
        await discardResponseBody(response);
        return { status: 304, body: Buffer.alloc(0), etag, lastModified, notModified: true };
      }

      if (!response.ok) {
        const cleanupError = await discardResponseBody(response);
        throwHttpError(
          `HTTP ${response.status} for ${currentUrl.hostname}${currentUrl.pathname}`,
          response.status,
          'http',
          cleanupError
        );
      }

      if (method === 'HEAD') {
        return { status: response.status, body: Buffer.alloc(0), etag, lastModified, notModified: false };
      }

      const body = await readBodyCapped(response, maxBytes);
      return {
        status: response.status,
        body,
        etag,
        lastModified,
        notModified: false,
      };
    }
  } catch (error) {
    if (error instanceof FetchError) throw error;
    if (error instanceof Error && error.name === 'AbortError') {
      throw new FetchError(`Request timed out after ${timeoutMs}ms`, undefined, 'timeout');
    }
    throw new FetchError(error instanceof Error ? error.message : String(error), undefined, 'network');
  } finally {
    clearTimeout(timer);
  }
}

/** Test helper: same host check without performing a request. */
export function isAllowedUrl(urlString: string): boolean {
  try {
    assertAllowedUrl(urlString);
    return true;
  } catch {
    return false;
  }
}
