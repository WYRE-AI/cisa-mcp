import { describe, expect, it } from 'vitest';
import { ALL_TOOLS } from '../tools/index.js';

const EXPECTED_TOOLS = [
  'cisa_kev_check_cves',
  'cisa_kev_get',
  'cisa_kev_search',
  'cisa_kev_recent',
  'cisa_kev_stats',
  'cisa_ssvc_get',
  'cisa_alerts_list',
  'cisa_ics_advisory_get',
  'cisa_feed_status',
] as const;

describe('tools/list surface', () => {
  it('pins exactly the 9 tool names with readOnlyHint true', () => {
    const names = ALL_TOOLS.map((t) => t.name).sort();
    expect(names).toEqual([...EXPECTED_TOOLS].sort());
    expect(ALL_TOOLS).toHaveLength(9);

    for (const tool of ALL_TOOLS) {
      expect(tool.annotations?.readOnlyHint).toBe(true);
      expect(tool.annotations?.destructiveHint).toBe(false);
      expect(tool.annotations?.idempotentHint).toBe(true);
      expect(tool.annotations?.openWorldHint).toBe(true);
    }
  });
});
