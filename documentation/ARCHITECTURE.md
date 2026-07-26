# Architecture

## Overview

`git-proxy-api` is a Node.js/Fastify service that provides multi-tenant Git operations via HTTP. It runs as a Docker Swarm service alongside `synapse`, `ssh-proxy-api`, and `browser-proxy-api`.

## Components

### 1. Fastify HTTP Server
- Single `server.js` file (~1000 lines)
- All endpoints under `/git/*` (matches `/ssh/*` and `/browser/*` conventions)
- Standard endpoints `/health`, `/endpoints`, `/help`, `/`

### 2. isomorphic-git (in-memory Git)
- Pure-JS Git implementation, no native dependencies
- Used for: clone, add, commit, branch, checkout, status, list files, read file
- Operates on the local filesystem (work directory per session)

### 3. Native git binary (for push only)
- System `git` package (installed in Dockerfile)
- Used for: `git push` only — isomorphic-git's push has known issues with auth and large repos
- Robust against all auth schemes (HTTPS, embedded credentials, etc.)

### 4. Redis (sessions, tokens, auth cache)
- **Sessions:** Metadata persisted in Redis (`session:<id>:meta`), hot cache in RAM
- **Tokens:** Encrypted (AES-256-GCM) JSON in Redis (`tokens:<tid>`)
- **Auth cache:** Mind-Key verification cached 60s (`auth:<tid>`)
- **Fallback:** If Redis is down, falls back to in-memory cache (sessions lost on restart)

### 5. Synapse (Mind-Key verification)
- Each request: `GET https://synapse.schaefer.zone/memory/stats` with `Authorization: Bearer MIND_KEY`
- On 200 OK → authenticated
- On 401 → `invalid_mind_key` rejected
- Result cached 60s to avoid hammering Synapse

## Tenant Isolation

Each Mind-Key gets its own namespace:

```
tenantId = "mindkey:" + sha256(mindKey).substring(0, 32)
```

- Tokens stored under `tokens:<tenantId>`
- Sessions stored under `sessions:<tenantId>` (Redis Set)
- Sessions in RAM also keyed by tenant
- One tenant cannot access another's data

## Session Lifecycle

```
1. POST /git/session
   → createSession(tid, parsedUrl, tokenId, ...)
   → mkdir /tmp/git_sess_xxxxxxxx
   → isomorphic-git.clone() into dir
   → persist meta to Redis
   → return sessionId

2. POST /git/:id/file (multiple times)
   → write file to dir
   → isomorphic-git.add() + commit()

3. POST /git/:id/push
   → build auth URL with embedded credentials
   → git push origin <branch>

4. DELETE /git/:id
   → rm -rf dir
   → delete Redis meta
   → remove from tenant session set
```

Sessions expire after 24h of inactivity (configurable via `SESSION_TTL_MS`). GC runs every 5 minutes.

## Push Flow (the critical feature)

Push uses native `git` binary (not isomorphic-git):

```javascript
async function nativeGitPush(repoDir, remoteUrl, branch, force = false) {
  await execFile('git', ['remote', 'set-url', 'origin', remoteUrl], { cwd: repoDir });
  const args = ['push', 'origin', branch];
  if (force) args.push('--force');
  const { stdout, stderr } = await execFileAsync('git', args, {
    cwd: repoDir,
    timeout: 120_000, // 2 min
  });
  return { stdout, stderr };
}
```

The `remoteUrl` has credentials embedded:
```
https://x-access-token:ghp_xxx@github.com/owner/repo.git
```

This bypasses all the AI sandbox IP blocks because the push originates from your infrastructure, not the LLM's.

## Multi-Provider URL Parsing

`parseGitUrl(url)` returns:

```javascript
{
  url, host, hostname, projectPath, branch, subPath,
  provider, isGitHub, isGitLab, isGitea, isBitbucket
}
```

Detection logic:
- `github.com` → GitHub (REST API at `api.github.com`)
- `gitlab.com` or self-hosted → GitLab (REST API at `<host>/api/v4`)
- `gitea.com` or self-hosted → Gitea (REST API at `<host>/api/v1`)
- `bitbucket.org` → Bitbucket (REST API at `api.bitbucket.org/2.0`)

For platform abstraction endpoints (`/issues`, `/mrs`, `/pipelines`), the correct API is called based on `provider`.

## Security Layers

1. **SSRF protection:** Private IPs always blocked in `isHostAllowed()`
2. **Host allow-list:** Only common git hosts allowed by default (configurable)
3. **Tenant isolation:** sha256(mindKey) — tenants cannot see each other
4. **Token encryption:** AES-256-GCM at rest (set `TOKEN_ENCRYPTION_KEY`)
5. **Auth cache:** Prevents Synapse from being hammered
6. **Rate limiting:** 60 req/min per IP for `?key=` auth
7. **Standalone API key:** Constant-time comparison (timing-safe)

## Resource Limits

- Max 5 sessions per tenant (`MAX_SESSIONS_PER_TENANT`)
- Max 50 sessions server-wide (`MAX_SESSIONS_GLOBAL`)
- Max 50 MB per repo (`MAX_REPO_SIZE_MB`)
- 24h idle session TTL (`SESSION_TTL_MS`)
- 50 MB request body limit (for large file commits)
- 120s push timeout

## Deployment

Deployed as a Docker Swarm service alongside the other Schäfer Services proxies:

```yaml
git-proxy:
  image: registry.gitlab.com/schaefer-services/git-proxy-api:latest
  environment:
    PORT: 13200
    SYNAPSE_URL: http://memory-api:12800
    REDIS_URL: redis://redis:6379
    TOKEN_ENCRYPTION_KEY: ${TOKEN_ENCRYPTION_KEY}
  ports:
    - target: 13200
      published: 13200
      mode: ingress
  deploy:
    mode: global  # one per swarm node
```

Multi-arch images (amd64 + arm64) built by GitLab CI — runs on Raspberry Pi 4 too.
