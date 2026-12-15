import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const TAG_REF = 'refs/tags/${{ needs.release.outputs.tag_name }}';

describe('release workflow docker checkout', () => {
  it('checks out refs/tags/<tag> on the docker job (not bare tag or main)', () => {
    const caller = readFileSync(new URL('../../.github/workflows/release.yml', import.meta.url), 'utf8');
    expect(caller).toContain('uses: ./.github/workflows/mcp-server-release.yml');

    const reusable = readFileSync(
      new URL('../../.github/workflows/mcp-server-release.yml', import.meta.url),
      'utf8'
    );
    expect(reusable).not.toMatch(/^\s+ref:\s+main\s*$/m);

    // Isolate jobs.docker — substring matches on mcpb/registry alone must not pass.
    const dockerJob = reusable.split(/\n  mcpb:\n/)[0]?.split(/\n  docker:\n/)[1];
    expect(dockerJob).toBeTruthy();

    const checkoutMatch = dockerJob!.match(
      /- name: Checkout\n(?:[^\n]*\n)*?        with:\n((?:          [^\n]+\n)+)/
    );
    expect(checkoutMatch).toBeTruthy();
    const withBlock = checkoutMatch![1]!;
    expect(withBlock).toContain(`ref: ${TAG_REF}`);
    expect(withBlock).toContain('persist-credentials: false');
    expect(withBlock).not.toMatch(/^\s*ref:\s+\$\{\{\s*needs\.release\.outputs\.tag_name\s*\}\}\s*$/m);
  });
});
