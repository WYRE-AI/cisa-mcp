import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createServer } from './server.js';
import { startKevBackgroundRefresh } from './sources/kev.js';
import { logger } from './utils/logger.js';

startKevBackgroundRefresh();

const server = createServer();
const transport = new StdioServerTransport();
await server.connect(transport);
logger.info('CISA MCP server started (stdio)');
