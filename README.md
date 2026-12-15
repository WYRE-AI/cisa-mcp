# cisa-mcp

Read-only, **keyless** Model Context Protocol (MCP) server for [CISA](https://www.cisa.gov/) public cybersecurity data:

- Known Exploited Vulnerabilities (KEV) catalog
- Vulnrichment SSVC decision points
- ICS CSAF advisories
- Cybersecurity / ICS advisory RSS feeds

No vendor API keys. Gateway deployments still require Conduit `X-Gateway-S2S` (via `CONDUIT_S2S_SECRET`).

## Tools

| Tool | Purpose |
|------|---------|
| `cisa_kev_check_cves` | Batch KEV membership / overdue / ransomware flags |
| `cisa_kev_get` | Full KEV record for one CVE |
| `cisa_kev_search` | Filtered KEV search with cursor paging |
| `cisa_kev_recent` | Newly added KEV entries |
| `cisa_kev_stats` | Counts by vendor / product / CWE / month |
| `cisa_ssvc_get` | SSVC decision points from Vulnrichment |
| `cisa_alerts_list` | RSS advisory items (`all` or `ics`) |
| `cisa_ics_advisory_get` | Flattened ICS CSAF advisory |
| `cisa_feed_status` | In-memory catalog + cache stats |

All tools are annotated `readOnlyHint: true`.

## Quick start (stdio)

```bash
npm ci
npm run build
npm start
```

## HTTP (gateway / local)

```bash
cp .env.example .env
# set CONDUIT_S2S_SECRET=$(openssl rand -hex 32)  — or MCP_ALLOW_INSECURE_DEV=1 for loopback-only
npm run build
npm run start:http   # loads .env via node --env-file=.env
```

- `POST /mcp` — Streamable HTTP (stateless JSON)
- `GET /health`, `GET /healthz` — unauthenticated liveness

## Configuration

| Variable | Notes |
|----------|-------|
| `MCP_TRANSPORT` | `stdio` (default) or `http` |
| `MCP_HTTP_PORT` | Default `8080` |
| `MCP_HTTP_HOST` | Default `127.0.0.1` (image uses `0.0.0.0`) |
| `CONDUIT_S2S_SECRET` | Required for HTTP unless `MCP_ALLOW_INSECURE_DEV=1` |
| `MCP_ALLOW_INSECURE_DEV` | `1` disables S2S and binds loopback only |
| `CISA_KEV_REFRESH_MINUTES` | KEV refresh interval (default `60`) |
| `LOG_LEVEL` | `debug` / `info` / `warn` / `error` |

## Caching

- **KEV**: in-memory index, loaded at startup without blocking `/health`, refreshed on an interval with `If-None-Match` / `If-Modified-Since`. Failures keep the last good copy (`staleSince`).
- **Vulnrichment + CSAF**: per-document LRU (500, TTL 24h; negative 404 cache 1h); batch concurrency 8.
- **RSS**: TTL 15 minutes.
- No disk persistence.

Outbound hosts are allowlisted to `www.cisa.gov` and `raw.githubusercontent.com` only. User-Agent: `wyre-cisa-mcp/<version>`.

## Development

```bash
npm ci
npm run lint
npm test
npm run build
docker build -t cisa-mcp:test .
```

Tests use recorded fixtures under `src/__tests__/fixtures/` and do not call the live network.

## License

Apache-2.0. CISA KEV / Vulnrichment / CSAF source data are public domain / CC0 as published by CISA.
