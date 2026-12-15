import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const workflowsDir = fileURLToPath(new URL('../../.github/workflows/', import.meta.url));
const SHA_REF = '${{ github.sha }}';

describe('release workflow callers and checkouts', () => {
  it('splits PR verify (read-only) from push release (write) callers', () => {
    const caller = readFileSync(`${workflowsDir}release.yml`, 'utf8');
    expect(caller).toMatch(/if:\s*github\.event_name\s*==\s*'pull_request'/);
    expect(caller).toMatch(/if:\s*github\.event_name\s*==\s*'push'/);
    expect(caller).toContain(
      'uses: WYRE-AI/reusable-workflows/.github/workflows/mcp-server-verify.yml@85387ad9e5f2038d362ad95d00eb97e737b0f5f9'
    );
    expect(caller).toContain('uses: ./.github/workflows/mcp-server-release.yml');

    const verifyJob = caller.split(/\n  release:\n/)[0]?.split(/\n  verify:\n/)[1];
    expect(verifyJob).toBeTruthy();
    expect(verifyJob).toMatch(/contents:\s*read/);
    expect(verifyJob).toMatch(/packages:\s*read/);
    expect(verifyJob).not.toMatch(/id-token:\s*write/);
    expect(verifyJob).not.toMatch(/contents:\s*write/);

    const releaseJob = caller.split(/\n  release:\n/)[1];
    expect(releaseJob).toBeTruthy();
    expect(releaseJob).toMatch(/contents:\s*write/);
    expect(releaseJob).toMatch(/id-token:\s*write/);
  });

  it('checks out github.sha on docker/mcpb/mcp-registry (not a movable v* tag)', () => {
    const reusable = readFileSync(`${workflowsDir}mcp-server-release.yml`, 'utf8');
    expect(reusable).not.toMatch(/^\s+ref:\s+main\s*$/m);
    expect(reusable).not.toMatch(/ref:\s+refs\/tags\/\$\{\{\s*needs\.release\.outputs\.tag_name\s*\}\}/);

    for (const [label, nextJob] of [
      ['docker', 'mcpb'],
      ['mcpb', 'mcp-registry'],
      ['mcp-registry', 'security'],
    ] as const) {
      const job = reusable.split(new RegExp(`\\n  ${nextJob}:\\n`))[0]?.split(
        new RegExp(`\\n  ${label}:\\n`)
      )[1];
      expect(job, label).toBeTruthy();
      const checkoutMatch = job!.match(
        /- name: Checkout[^\n]*\n(?:[^\n]*\n)*?        with:\n((?:          [^\n]+\n)+)/
      );
      expect(checkoutMatch, label).toBeTruthy();
      const withBlock = checkoutMatch![1]!;
      expect(withBlock, label).toContain(`ref: ${SHA_REF}`);
      expect(withBlock, label).toContain('persist-credentials: false');
    }
  });

  it('does not mutate GHCR visibility; uses exact-version registry lookups', () => {
    const reusable = readFileSync(`${workflowsDir}mcp-server-release.yml`, 'utf8');
    expect(reusable).not.toMatch(/packages\/container\/.*\/visibility/);
    expect(reusable).toContain('/versions/${VERSION}');
    expect(reusable).toContain('jq -sRr @uri');
    expect(reusable).not.toMatch(/\$\{REGISTRY_URL\}\?search=/);
  });
});
