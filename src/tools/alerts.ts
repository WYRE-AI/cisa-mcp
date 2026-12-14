import { z } from 'zod';
import { listAlerts } from '../sources/rss.js';
import type { CallToolResult, Tool } from './types.js';
import { errorResult, parseOrError, READ_ONLY_ANNOTATIONS, textResult } from './shared.js';

const IsoDateTimeSchema = z
  .string()
  .trim()
  .refine((value) => Number.isFinite(Date.parse(value)), {
    message: 'since must be a valid ISO 8601 date or date-time',
  });

const Schema = z.object({
  feed: z.enum(['all', 'ics']).default('all'),
  limit: z.number().int().min(1).max(50).default(20),
  since: IsoDateTimeSchema.optional(),
});

export const ALERT_TOOLS: Tool[] = [
  {
    name: 'cisa_alerts_list',
    description:
      'List recent CISA cybersecurity advisory RSS items (title, link, pubDate, HTML-stripped summary capped at 1200 chars). feed=all (default) or ics.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'List CISA alert feed items' },
    inputSchema: {
      type: 'object',
      properties: {
        feed: {
          type: 'string',
          enum: ['all', 'ics'],
          description: 'RSS feed: all cybersecurity advisories, or ICS advisories only.',
        },
        limit: { type: 'integer', minimum: 1, maximum: 50, description: 'Max items (default 20).' },
        since: {
          type: 'string',
          description: 'Only items with pubDate on or after this ISO 8601 date/time.',
        },
      },
    },
  },
];

export async function handleAlertsTool(name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  switch (name) {
    case 'cisa_alerts_list': {
      const parsed = parseOrError(Schema, args);
      if (!parsed.ok) return parsed.result;
      try {
        const items = await listAlerts(parsed.data.feed, parsed.data.limit, parsed.data.since);
        return textResult({ feed: parsed.data.feed, items });
      } catch (error) {
        return errorResult(error instanceof Error ? error.message : String(error));
      }
    }
    default:
      return textResult({ error: `Unhandled alerts tool: ${name}` });
  }
}
