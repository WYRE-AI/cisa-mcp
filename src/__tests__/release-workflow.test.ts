import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

describe('release workflow docker checkout', () => {
  it('checks out the release tag instead of floating main', () => {
    const caller = readFileSync(new URL('../../.github/workflows/release.yml', import.meta.url), 'utf8');
    expect(caller).toContain('uses: ./.github/workflows/mcp-server-release.yml');

    const reusable = readFileSync(
      new URL('../../.github/workflows/mcp-server-release.yml', import.meta.url),
      'utf8'
    );
    expect(reusable).not.toMatch(/^\s+ref:\s+main\s*$/m);
    expect(reusable).toContain('ref: ${{ needs.release.outputs.tag_name }}');
  });
});
