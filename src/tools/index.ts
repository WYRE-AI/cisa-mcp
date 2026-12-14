import { ALERT_TOOLS, handleAlertsTool } from './alerts.js';
import { ICS_TOOLS, handleIcsTool } from './ics.js';
import { KEV_TOOLS, handleKevTool } from './kev.js';
import { SSVC_TOOLS, handleSsvcTool } from './ssvc.js';
import { STATUS_TOOLS, handleStatusTool } from './status.js';
import type { CallToolResult, Tool } from './types.js';

export const ALL_TOOLS: Tool[] = [
  ...KEV_TOOLS,
  ...SSVC_TOOLS,
  ...ALERT_TOOLS,
  ...ICS_TOOLS,
  ...STATUS_TOOLS,
];

const KEV_NAMES = new Set(KEV_TOOLS.map((t) => t.name));
const SSVC_NAMES = new Set(SSVC_TOOLS.map((t) => t.name));
const ALERT_NAMES = new Set(ALERT_TOOLS.map((t) => t.name));
const ICS_NAMES = new Set(ICS_TOOLS.map((t) => t.name));
const STATUS_NAMES = new Set(STATUS_TOOLS.map((t) => t.name));

export async function dispatchToolCall(name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  if (KEV_NAMES.has(name)) return handleKevTool(name, args);
  if (SSVC_NAMES.has(name)) return handleSsvcTool(name, args);
  if (ALERT_NAMES.has(name)) return handleAlertsTool(name, args);
  if (ICS_NAMES.has(name)) return handleIcsTool(name, args);
  if (STATUS_NAMES.has(name)) return handleStatusTool(name, args);
  return { content: [{ type: 'text', text: `Unknown tool: ${name}` }], isError: true };
}
