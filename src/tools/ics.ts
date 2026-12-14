import { z } from 'zod';
import { getIcsAdvisory } from '../sources/csaf.js';
import { FetchError } from '../fetch.js';
import type { CallToolResult, Tool } from './types.js';
import { errorResult, IcsaIdSchema, parseOrError, READ_ONLY_ANNOTATIONS, textResult } from './shared.js';

const Schema = z.object({
  advisoryId: IcsaIdSchema,
});

export const ICS_TOOLS: Tool[] = [
  {
    name: 'cisa_ics_advisory_get',
    description:
      'Fetch and flatten a CISA ICS CSAF advisory by id (ICSA-YY-DDD-NN or ICSMA-…). Returns title, release dates, affected products, CVEs with CVSS/CWE, remediations, sectors, and revision history.',
    annotations: { ...READ_ONLY_ANNOTATIONS, title: 'Get CISA ICS CSAF advisory' },
    inputSchema: {
      type: 'object',
      properties: {
        advisoryId: {
          type: 'string',
          description: 'Advisory id such as ICSA-24-191-01.',
        },
      },
      required: ['advisoryId'],
    },
  },
];

export async function handleIcsTool(name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  switch (name) {
    case 'cisa_ics_advisory_get': {
      const parsed = parseOrError(Schema, args);
      if (!parsed.ok) return parsed.result;
      try {
        const advisory = await getIcsAdvisory(parsed.data.advisoryId);
        return textResult(advisory);
      } catch (error) {
        if (error instanceof FetchError && error.status === 404) {
          return textResult({ found: false, advisoryId: parsed.data.advisoryId });
        }
        return errorResult(error instanceof Error ? error.message : String(error));
      }
    }
    default:
      return textResult({ error: `Unhandled ICS tool: ${name}` });
  }
}
