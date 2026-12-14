import { kevFeedStatus } from '../sources/kev.js';
import { csafCacheStats } from '../sources/csaf.js';
import { rssCacheStats } from '../sources/rss.js';
import { vulnrichmentCacheStats } from '../sources/vulnrichment.js';
import type { CallToolResult, Tool } from './types.js';
import { READ_ONLY_ANNOTATIONS, textResult } from './shared.js';

export const STATUS_TOOLS: Tool[] = [
  {
    name: 'cisa_feed_status',
    description:
      'Report in-memory CISA feed health: KEV catalogVersion, lastFetched/lastModified, entry counts, staleSince, refresh counters, and document-cache hit stats. Answers from memory even if upstream is down.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'CISA feed status' },
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
];

export async function handleStatusTool(name: string, _args: Record<string, unknown>): Promise<CallToolResult> {
  switch (name) {
    case 'cisa_feed_status':
      return textResult(
        kevFeedStatus({
          vulnrichment: vulnrichmentCacheStats(),
          csaf: csafCacheStats(),
          rss: rssCacheStats(),
        })
      );
    default:
      return textResult({ error: `Unhandled status tool: ${name}` });
  }
}
