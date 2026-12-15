import { describe, expect, it } from 'vitest';
import { fetchAllowlisted, isAllowedUrl } from '../fetch.js';

describe('host allowlist', () => {
  it('allows only www.cisa.gov and raw.githubusercontent.com over https', () => {
    expect(isAllowedUrl('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json')).toBe(true);
    expect(isAllowedUrl('https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json')).toBe(true);
    expect(isAllowedUrl('https://api.github.com/repos/cisagov/kev-data')).toBe(false);
    expect(isAllowedUrl('http://www.cisa.gov/x')).toBe(false);
    expect(isAllowedUrl('https://evil.example/x')).toBe(false);
  });

  it('rejects disallowed hosts before fetching', async () => {
    await expect(fetchAllowlisted('https://api.github.com/rate_limit')).rejects.toMatchObject({
      code: 'host_blocked',
    });
  });
});
