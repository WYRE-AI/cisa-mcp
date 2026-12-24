import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), 'fixtures');

export function fixturePath(name: string): string {
  return join(FIXTURES, name);
}

export function readFixture(name: string): string {
  return readFileSync(fixturePath(name), 'utf8');
}

export function readFixtureJson<T>(name: string): T {
  return JSON.parse(readFixture(name)) as T;
}

export function parseToolJson<T>(result: { content: Array<{ type: string; text?: string }>; isError?: boolean }): T {
  const text = result.content.find((c) => c.type === 'text')?.text;
  if (!text) throw new Error('Missing text content in tool result');
  return JSON.parse(text) as T;
}
