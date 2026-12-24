import { z } from 'zod';
import { getSsvcForCves } from '../sources/vulnrichment.js';
import type { CallToolResult, Tool } from './types.js';
import { CveIdSchema, parseOrError, READ_ONLY_ANNOTATIONS, textResult } from './shared.js';

const Schema = z.object({
  cveIds: z.array(CveIdSchema).min(1).max(50),
});

export const SSVC_TOOLS: Tool[] = [
  {
    name: 'cisa_ssvc_get',
    description:
      'Fetch CISA Vulnrichment SSVC decision points (Exploitation, Automatable, Technical Impact) for up to 50 CVEs. Each CVE returns outcome ssvc | not_found | no_ssvc | fetch_failed.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Get CISA SSVC / Vulnrichment' },
    inputSchema: {
      type: 'object',
      properties: {
        cveIds: {
          type: 'array',
          items: { type: 'string' },
          minItems: 1,
          maxItems: 50,
          description: 'CVE IDs (1–50).',
        },
      },
      required: ['cveIds'],
    },
  },
];

export async function handleSsvcTool(name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  switch (name) {
    case 'cisa_ssvc_get': {
      const parsed = parseOrError(Schema, args);
      if (!parsed.ok) return parsed.result;
      const results = await getSsvcForCves(parsed.data.cveIds);
      return textResult({ results });
    }
    default:
      return textResult({ error: `Unhandled SSVC tool: ${name}` });
  }
}
