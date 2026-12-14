import { z } from 'zod';
import {
  checkCves,
  ensureKevLoaded,
  getKevEntry,
  kevStats,
  recentKev,
  searchKev,
} from '../sources/kev.js';
import type { CallToolResult, Tool } from './types.js';
import { CveIdSchema, errorResult, parseOrError, READ_ONLY_ANNOTATIONS, textResult } from './shared.js';

const IsoDateSchema = z
  .string()
  .trim()
  .regex(/^\d{4}-\d{2}-\d{2}$/, 'Expected YYYY-MM-DD');

const CheckSchema = z.object({
  cveIds: z.array(CveIdSchema).min(1).max(200),
});

const GetSchema = z.object({
  cveId: CveIdSchema,
});

const SearchSchema = z.object({
  query: z.string().trim().min(1).optional(),
  vendor: z.string().trim().min(1).optional(),
  product: z.string().trim().min(1).optional(),
  cwe: z.string().trim().min(1).optional(),
  addedAfter: IsoDateSchema.optional(),
  addedBefore: IsoDateSchema.optional(),
  dueBefore: IsoDateSchema.optional(),
  overdue: z.boolean().optional(),
  ransomwareOnly: z.boolean().optional(),
  limit: z.number().int().min(1).max(100).default(25),
  cursor: z.string().trim().min(1).optional(),
});

const RecentSchema = z.object({
  days: z.number().int().min(1).max(90).default(7),
  limit: z.number().int().min(1).max(100).default(25),
});

const StatsSchema = z.object({
  groupBy: z.enum(['vendor', 'product', 'cwe', 'month']),
  top: z.number().int().min(1).max(50).default(10),
  since: IsoDateSchema.optional(),
});

export const KEV_TOOLS: Tool[] = [
  {
    name: 'cisa_kev_check_cves',
    description:
      'Check whether one or more CVEs appear in CISA’s Known Exploited Vulnerabilities (KEV) catalog. Returns per-CVE inKev, dateAdded, dueDate, overdue (UTC today), ransomware campaign use, requiredAction, plus a notInKev list. Accepts 1–200 CVE IDs.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Check CVEs against CISA KEV' },
    inputSchema: {
      type: 'object',
      properties: {
        cveIds: {
          type: 'array',
          items: { type: 'string' },
          minItems: 1,
          maxItems: 200,
          description: 'CVE IDs to check (CVE-YYYY-N…, 1–200).',
        },
      },
      required: ['cveIds'],
    },
  },
  {
    name: 'cisa_kev_get',
    description: 'Return the full CISA KEV catalog record for one CVE, or an error if it is not in KEV.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Get CISA KEV record' },
    inputSchema: {
      type: 'object',
      properties: {
        cveId: { type: 'string', description: 'CVE ID (CVE-YYYY-N…).' },
      },
      required: ['cveId'],
    },
  },
  {
    name: 'cisa_kev_search',
    description:
      'Search the CISA KEV catalog with optional text/vendor/product/CWE/date/overdue/ransomware filters. Results are sorted by dateAdded descending with cursor paging.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Search CISA KEV' },
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Free-text match across CVE, vendor, product, name, description, CWEs.' },
        vendor: { type: 'string', description: 'Case-insensitive substring match on vendorProject.' },
        product: { type: 'string', description: 'Case-insensitive substring match on product.' },
        cwe: { type: 'string', description: 'CWE id filter (e.g. CWE-79).' },
        addedAfter: { type: 'string', description: 'Only entries with dateAdded on or after YYYY-MM-DD.' },
        addedBefore: { type: 'string', description: 'Only entries with dateAdded on or before YYYY-MM-DD.' },
        dueBefore: { type: 'string', description: 'Only entries with dueDate on or before YYYY-MM-DD.' },
        overdue: { type: 'boolean', description: 'If true, only overdue (dueDate before UTC today); if false, only not overdue.' },
        ransomwareOnly: { type: 'boolean', description: 'If true, only Known ransomware campaign use.' },
        limit: { type: 'integer', minimum: 1, maximum: 100, description: 'Page size (1–100, default 25).' },
        cursor: { type: 'string', description: 'Opaque cursor from a previous response nextCursor.' },
      },
    },
  },
  {
    name: 'cisa_kev_recent',
    description: 'List KEV entries added in the last N days (1–90, default 7), newest first.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Recent CISA KEV additions' },
    inputSchema: {
      type: 'object',
      properties: {
        days: { type: 'integer', minimum: 1, maximum: 90, description: 'Lookback window in days (default 7).' },
        limit: { type: 'integer', minimum: 1, maximum: 100, description: 'Max results (default 25).' },
      },
    },
  },
  {
    name: 'cisa_kev_stats',
    description: 'Aggregate KEV entry counts by vendor, product, CWE, or calendar month (YYYY-MM).',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'CISA KEV statistics' },
    inputSchema: {
      type: 'object',
      properties: {
        groupBy: {
          type: 'string',
          enum: ['vendor', 'product', 'cwe', 'month'],
          description: 'Aggregation dimension.',
        },
        top: { type: 'integer', minimum: 1, maximum: 50, description: 'How many top buckets to return (default 10).' },
        since: { type: 'string', description: 'Only count entries with dateAdded on or after YYYY-MM-DD.' },
      },
      required: ['groupBy'],
    },
  },
];

export async function handleKevTool(name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  await ensureKevLoaded();

  switch (name) {
    case 'cisa_kev_check_cves': {
      const parsed = parseOrError(CheckSchema, args);
      if (!parsed.ok) return parsed.result;
      return textResult(checkCves(parsed.data.cveIds));
    }
    case 'cisa_kev_get': {
      const parsed = parseOrError(GetSchema, args);
      if (!parsed.ok) return parsed.result;
      const entry = getKevEntry(parsed.data.cveId);
      if (!entry) return errorResult(`CVE ${parsed.data.cveId} is not in the CISA KEV catalog`);
      return textResult({ found: true, entry });
    }
    case 'cisa_kev_search': {
      const parsed = parseOrError(SearchSchema, args);
      if (!parsed.ok) return parsed.result;
      return textResult(searchKev(parsed.data));
    }
    case 'cisa_kev_recent': {
      const parsed = parseOrError(RecentSchema, args);
      if (!parsed.ok) return parsed.result;
      return textResult({
        days: parsed.data.days,
        items: recentKev(parsed.data.days, parsed.data.limit),
      });
    }
    case 'cisa_kev_stats': {
      const parsed = parseOrError(StatsSchema, args);
      if (!parsed.ok) return parsed.result;
      return textResult({
        groupBy: parsed.data.groupBy,
        buckets: kevStats(parsed.data.groupBy, parsed.data.top, parsed.data.since),
      });
    }
    default:
      return textResult({ error: `Unhandled KEV tool: ${name}` });
  }
}
