import type { ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import type { CallToolResult } from './types.js';

export const READ_ONLY_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
};

export const CVE_REGEX = /^CVE-\d{4}-\d{4,}$/;
/** Brief wrote ^ICS[AM]A-… which only matches ICSMA/ICSAA; accept ICSA and ICSMA. */
export const ICSA_REGEX = /^ICS(?:A|MA)-\d{2}-\d{3}-\d{2}$/;

export const CveIdSchema = z
  .string()
  .trim()
  .transform((v) => v.toUpperCase())
  .refine((v) => CVE_REGEX.test(v), { message: 'CVE id must match CVE-YYYY-N… (at least 4 digits)' });

export const IcsaIdSchema = z
  .string()
  .trim()
  .transform((v) => v.toUpperCase())
  .refine((v) => ICSA_REGEX.test(v), {
    message: 'Advisory id must match ICS[AM]A-YY-DDD-NN (e.g. ICSA-24-191-01)',
  });

export function textResult(value: unknown): CallToolResult {
  return { content: [{ type: 'text', text: JSON.stringify(value, null, 2) }] };
}

export function errorResult(message: string): CallToolResult {
  return { content: [{ type: 'text', text: `Error: ${message}` }], isError: true };
}

export function formatZodError(error: z.ZodError): string {
  return error.issues.map((issue) => `${issue.path.join('.') || 'input'}: ${issue.message}`).join('; ');
}

export function parseOrError<T>(schema: z.ZodType<T>, args: unknown): { ok: true; data: T } | { ok: false; result: CallToolResult } {
  const parsed = schema.safeParse(args);
  if (!parsed.success) return { ok: false, result: errorResult(formatZodError(parsed.error)) };
  return { ok: true, data: parsed.data };
}
