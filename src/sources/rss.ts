/**
 * CISA cybersecurity advisory RSS feeds.
 */
import { TtlLruCache } from '../cache.js';
import { fetchAllowlisted } from '../fetch.js';

export const RSS_URLS = {
  all: 'https://www.cisa.gov/cybersecurity-advisories/all.xml',
  ics: 'https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml',
} as const;

export type RssFeed = keyof typeof RSS_URLS;

export interface RssItem {
  title: string;
  link: string;
  pubDate?: string;
  summary: string;
}

type FetchImpl = typeof fetchAllowlisted;
const cache = new TtlLruCache<RssItem[]>(2, 15 * 60_000, 60_000);
let fetchImpl: FetchImpl = fetchAllowlisted;

export function __setRssTestHooks(hooks: { fetch?: FetchImpl }): void {
  if (hooks.fetch) fetchImpl = hooks.fetch;
}

export function __resetRssTestHooks(): void {
  fetchImpl = fetchAllowlisted;
}

export function clearRssCache(): void {
  cache.clear();
}

export function rssCacheStats() {
  return cache.stats();
}

const SUMMARY_CAP = 1200;

export function stripHtml(input: string): string {
  return input
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/gi, '$1')
    .replace(/<script[\s\S]*?<\/script>/gi, '')
    .replace(/<style[\s\S]*?<\/style>/gi, '')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

function tagText(block: string, tag: string): string {
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, 'i');
  const match = re.exec(block);
  return match ? match[1].trim() : '';
}

export function parseRssItems(xml: string): RssItem[] {
  const items: RssItem[] = [];
  const itemRe = /<item\b[\s\S]*?<\/item>/gi;
  let match: RegExpExecArray | null;
  while ((match = itemRe.exec(xml)) !== null) {
    const block = match[0];
    const title = stripHtml(tagText(block, 'title'));
    const link = stripHtml(tagText(block, 'link'));
    const pubDate = stripHtml(tagText(block, 'pubDate')) || undefined;
    const rawSummary = tagText(block, 'description') || tagText(block, 'summary');
    let summary = stripHtml(rawSummary);
    if (summary.length > SUMMARY_CAP) summary = `${summary.slice(0, SUMMARY_CAP)}…`;
    if (!title && !link) continue;
    items.push({ title, link, pubDate, summary });
  }
  return items;
}

function parseDate(value: string | undefined): number {
  if (!value) return Number.NaN;
  const t = Date.parse(value);
  return Number.isFinite(t) ? t : Number.NaN;
}

export async function listAlerts(
  feed: RssFeed,
  limit: number,
  since?: string
): Promise<RssItem[]> {
  const cached = cache.get(feed);
  let items: RssItem[];
  if (cached.hit && !cached.negative && cached.value) {
    items = cached.value;
  } else {
    const result = await fetchImpl(RSS_URLS[feed]);
    items = parseRssItems(result.body.toString('utf8'));
    cache.set(feed, items);
  }

  const sinceMs = since ? Date.parse(since) : Number.NaN;
  const filtered = Number.isFinite(sinceMs)
    ? items.filter((item) => {
        const t = parseDate(item.pubDate);
        return Number.isFinite(t) && t >= sinceMs;
      })
    : items;

  return filtered.slice(0, limit);
}

export function seedRssCache(feed: RssFeed, items: RssItem[]): void {
  cache.set(feed, items);
}
