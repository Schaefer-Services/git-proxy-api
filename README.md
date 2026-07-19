# Git Proxy API

Multi-tenant Git proxy for LLMs — GitHub, GitLab, Gitea, Bitbucket abstraction with full push support.

## Overview

`git-proxy-api` is a Docker container that gives LLM agents persistent Git sessions through a clean HTTP API. It solves the "Git push from AI sandbox is blocked" problem by running as a service inside your infrastructure.

**Auth pattern:** identical to `ssh-proxy-api` and `browser-proxy-api` — callers authenticate with a Synapse **Mind-Key**, verified against `https://synapse.schaefer.zone/memory/stats`. Each tenant sees only their own tokens and sessions.

## Quick Start

```bash
# 1. Register a Git token (GitHub PAT, GitLab PAT, etc.)
curl -X POST -H "Authorization: Bearer MIND_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name":"github-pat","provider":"github","token":"ghp_xxx"}' \
  https://git-proxy.schaefer.zone/git/tokens

# 2. Clone a repo into a session
curl -X POST -H "Authorization: Bearer MIND_KEY" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://github.com/schaefer-services/synapse","token_id":"tok_abc","depth":1}' \
  https://git-proxy.schaefer.zone/git/session
# → { "session_id": "git_sess_xyz", ... }

# 3. Edit a file
curl -X POST -H "Authorization: Bearer MIND_KEY" \
  -H "Content-Type: application/json" \
  -d '{"path":"README.md","content":"# Updated","commit_message":"Fix typo"}' \
  https://git-proxy.schaefer.zone/git/git_sess_xyz/file

# 4. Push to remote (THIS is why you need this proxy — direct git push from AI sandboxes is often blocked)
curl -X POST -H "Authorization: Bearer MIND_KEY" \
  -H "Content-Type: application/json" \
  -d '{"branch":"main"}' \
  https://git-proxy.schaefer.zone/git/git_sess_xyz/push

# 5. Open a Merge Request
curl -X POST -H "Authorization: Bearer MIND_KEY" \
  -H "Content-Type: application/json" \
  -d '{"source_branch":"feature/fix","target_branch":"main","title":"Fix typo"}' \
  https://git-proxy.schaefer.zone/git/git_sess_xyz/mr

# 6. Cleanup
curl -X DELETE -H "Authorization: Bearer MIND_KEY" \
  https://git-proxy.schaefer.zone/git/git_sess_xyz
```

## Why?

When LLMs try to `git push` directly:
- AI sandboxes (ChatGPT, Claude Code, etc.) often block outbound SSH/HTTPS to git hosts
- GitLab/GitHub IPs may be geo-blocked or rate-limited
- Tokens would need to be in the LLM context (security risk)

`git-proxy-api` solves all three:
- Runs inside your trusted infrastructure — push works
- Tokens are stored encrypted in Redis, never exposed to the LLM
- One Mind-Key per tenant, fully isolated

## Architecture

```
LLM Agent
  ↓ Bearer: MIND_KEY
nginx (synapse.schaefer.zone)
  ↓ location /git/ → :13200
git-proxy container (Fastify + isomorphic-git + native git)
  ├── Synapse  (verify Mind-Key via /memory/stats)
  └── Redis    (sessions + encrypted tokens)
```

**Same auth pattern as `ssh-proxy` and `browser-proxy`:**
1. LLM calls `POST /git/session` with `Authorization: Bearer MIND_KEY`
2. git-proxy verifies Mind-Key against Synapse
3. On 200 OK → execute operation
4. On 401 → reject with `invalid_mind_key`

## Supported Providers

| Provider | Clone | Push | Issues | MR/PR | Pipelines |
|----------|-------|------|--------|-------|-----------|
| GitHub   | ✅    | ✅   | ✅     | ✅    | ✅ (Actions runs) |
| GitLab   | ✅    | ✅   | ✅     | ✅    | ✅ |
| Gitea    | ✅    | ✅   | ⚠️ (generic) | ⚠️ | – |
| Bitbucket | ✅   | ✅   | ⚠️ (generic) | ⚠️ | – |
| Generic  | ✅    | ✅   | –      | –     | – |

## Endpoints

**Standard (no auth):**
- `GET /health` — Health check
- `GET /endpoints` — Machine-readable endpoint list (?format=text for plaintext)
- `GET /help` — Full documentation (?format=json|text|html)
- `GET /` — Landing page

**Token management:**
- `POST /git/tokens` — Register Git token
- `GET /git/tokens` — List registered tokens (masked)
- `DELETE /git/tokens/:id` — Revoke token

**Session management:**
- `POST /git/session` — Clone repo to session
- `GET /git/sessions` — List active sessions
- `DELETE /git/:session_id` — Close session

**Repository operations:**
- `GET /git/:session_id/info` — Branches, remotes, size
- `GET /git/:session_id/files` — List files (?path= for subtree)
- `GET /git/:session_id/file` — Read file (?path=)
- `POST /git/:session_id/file` — Write/create file
- `DELETE /git/:session_id/file` — Delete file

**Branches & commits:**
- `GET /git/:session_id/branches`
- `POST /git/:session_id/branch`
- `POST /git/:session_id/checkout`
- `GET /git/:session_id/commits`
- `POST /git/:session_id/commit`
- `POST /git/:session_id/push` — Push branch to remote
- `GET /git/:session_id/status` — Working tree status

**Platform abstraction (GitHub/GitLab API):**
- `GET /git/:session_id/issues`
- `POST /git/:session_id/issues`
- `GET /git/:session_id/mrs`
- `POST /git/:session_id/mr`
- `GET /git/:session_id/pipelines`

## Configuration

| Env Var | Default | Description |
|---------|---------|-------------|
| `PORT` | `13200` | HTTP port |
| `SYNAPSE_URL` | `http://memory-api:12800` | Synapse API for Mind-Key verification |
| `REDIS_URL` | `redis://redis:6379` | Redis URL (sessions, tokens, auth cache) |
| `GIT_PROXY_API_KEY` | – | Standalone API key (bypasses Synapse, like browser-proxy) |
| `TOKEN_ENCRYPTION_KEY` | – | 32-byte hex key (64 hex chars) for encrypting tokens |
| `MAX_SESSIONS_PER_TENANT` | `5` | Per-tenant session cap |
| `MAX_SESSIONS_GLOBAL` | `50` | Server-wide session cap |
| `SESSION_TTL_MS` | `86400000` (24h) | Idle session TTL |
| `MAX_REPO_SIZE_MB` | `50` | Repo size cap |
| `ALLOWED_GIT_HOSTS` | (default list) | Comma-separated allow-list of git hosts |
| `LOG_LEVEL` | `info` | pino log level |

## Generate `TOKEN_ENCRYPTION_KEY`

```bash
openssl rand -hex 32
# Output: e.g. a1b2c3d4e5f6...
```

Set this as a Docker Secret or environment variable. **Without it, tokens are stored unencrypted** (only safe for development).

## Deployment

The service is deployed as a Docker Swarm stack alongside Synapse, ssh-proxy, and browser-proxy. See `stack-file_schaefer.yml` for the full config.

```bash
# Deploy
docker stack deploy -c stack-file_schaefer.yml --prune schaefer

# Verify
docker service ls | grep git-proxy
curl http://localhost:13200/health
```

## Development

```bash
# Install dependencies
npm install

# Run locally (requires Redis on localhost:6379)
SYNAPSE_URL=http://localhost:12800 REDIS_URL=none PORT=13200 node server.js

# Test
npm test
```

## Security

- **Tenant isolation:** All sessions and tokens are keyed by `sha256(mindKey)` — tenants cannot see each other's data
- **Token encryption:** AES-256-GCM at rest (set `TOKEN_ENCRYPTION_KEY`!)
- **SSRF protection:** Private IPs (10.x, 172.16-31.x, 192.168.x, localhost) are blocked by default
- **Host allow-list:** Only common public git hosts are allowed by default (override with `ALLOWED_GIT_HOSTS`)
- **Auth cache:** Redis-backed 60s TTL cache avoids hammering Synapse
- **Rate limiting:** 60 req/min per IP for `?key=` auth (Bearer auth is unlimited)

## License

MIT — © Michael Schäfer, Schäfer Services

## Related

- [`ssh-proxy-api`](https://gitlab.com/schaefer-services/ssh-proxy-api) — Persistent SSH sessions for LLMs
- [`browser-proxy-api`](https://gitlab.com/schaefer-services/browser-proxy-api) — Browser automation for LLMs
- [`synapse`](https://gitlab.com/schaefer-services/synapse) — LLM memory persistence
- [`synapse-mcp`](https://gitlab.com/schaefer-services/synapse-mcp) — MCP server that exposes these proxies to LLMs
