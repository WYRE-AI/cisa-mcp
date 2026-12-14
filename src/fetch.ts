/**
 * Allowlisted outbound HTTP for CISA public feeds.
 * Callers never supply URLs — only host-allowlisted constants from sources/*.
 */
import { USER_AGENT } from './version.js';

export const ALLOWED_HOSTS = new Set(['www.cisa.gov', 'raw.githubusercontent.com']);

export const DEFAULT_TIMEOUT_MS = 15_000;
export const KEV_MAX_BYTES = 10 * 1024 * 1024;
export const DEFAULT_MAX_BYTES = 5 * 1024 * 1024;

export class FetchError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly code?: 'timeout' | 'too_large' | 'host_blocked' | 'network' | 'http'
  ) {
    super(message);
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

function assertAllowedUrl(urlString: string): URL {
  let url: URL;
  try {
    url = new URL(urlString);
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

/**
 * GET/HEAD against an allowlisted HTTPS URL with timeout, size cap, and
 * conditional-request headers. No redirects to other hosts are followed
 * beyond the Response.redirect default to same-origin semantics — we reject
 * any final URL that leaves the allowlist.
 */
export async function fetchAllowlisted(
  urlString: string,
  options: FetchOptions = {}
): Promise<FetchResult> {
  const url = assertAllowedUrl(urlString);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const method = options.method ?? 'GET';

  const headers: Record<string, string> = {
    'User-Agent': USER_AGENT,
    Accept: '*/*',
  };
  if (options.etag) headers['If-None-Match'] = options.etag;
  if (options.lastModified) headers['If-Modified-Since'] = options.lastModified;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      method,
      headers,
      signal: controller.signal,
      redirect: 'follow',
    });

    const finalUrl = new URL(response.url);
    if (!ALLOWED_HOSTS.has(finalUrl.hostname) || finalUrl.protocol !== 'https:') {
      throw new FetchError(
        `Blocked redirect host (not on allowlist): ${finalUrl.hostname}`,
        response.status,
        'host_blocked'
      );
    }

    const etag = response.headers.get('etag') ?? undefined;
    const lastModified = response.headers.get('last-modified') ?? undefined;

    if (response.status === 304) {
      return { status: 304, body: Buffer.alloc(0), etag, lastModified, notModified: true };
    }

    if (!response.ok) {
      throw new FetchError(`HTTP ${response.status} for ${url.hostname}${url.pathname}`, response.status, 'http');
    }

    const contentLength = Number(response.headers.get('content-length'));
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      throw new FetchError(`Response Content-Length ${contentLength} exceeds ${maxBytes} bytes`, response.status, 'too_large');
    }

    if (method === 'HEAD') {
      return { status: response.status, body: Buffer.alloc(0), etag, lastModified, notModified: false };
    }

    const reader = response.body?.getReader();
    if (!reader) {
      const buf = Buffer.from(await response.arrayBuffer());
      if (buf.byteLength > maxBytes) {
        throw new FetchError(`Response body exceeds ${maxBytes} bytes`, response.status, 'too_large');
      }
      return { status: response.status, body: buf, etag, lastModified, notModified: false };
    }

    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new FetchError(`Response body exceeds ${maxBytes} bytes`, response.status, 'too_large');
      }
      chunks.push(value);
    }
    return {
      status: response.status,
      body: Buffer.concat(chunks.map((c) => Buffer.from(c))),
      etag,
      lastModified,
      notModified: false,
    };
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
