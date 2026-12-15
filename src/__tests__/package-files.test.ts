import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

describe('npm package files', () => {
  it('declares files: ["dist"] so shared chunks ship with the bin', () => {
    const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')) as {
      files?: string[];
      bin?: Record<string, string>;
    };
    expect(pkg.files).toEqual(['dist']);
    expect(pkg.bin?.['cisa-mcp']).toBe('./dist/index.js');
  });

  it('npm pack includes the full dist tree, not only the bin entry', () => {
    const listing = execFileSync('npm', ['pack', '--dry-run', '--json'], {
      cwd: new URL('../..', import.meta.url).pathname,
      encoding: 'utf8',
    });
    const parsed = JSON.parse(listing) as Array<{ files: Array<{ path: string }> }>;
    const paths = new Set(parsed[0]?.files.map((f) => f.path) ?? []);
    expect(paths.has('dist/index.js')).toBe(true);
    expect(paths.has('package.json')).toBe(true);
    // tsup emits shared chunks / companion entry alongside the bin
    const distFiles = [...paths].filter((p) => p.startsWith('dist/'));
    expect(distFiles.length).toBeGreaterThan(1);
  });
});
