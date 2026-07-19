# Git Proxy API — Endpoint Reference

## Base URLs

- **Standalone:** `https://git-proxy.schaefer.zone`
- **Via Synapse:** `https://synapse.schaefer.zone/git`

## Authentication

All `/git/*` endpoints require a Synapse Mind-Key:

```
Authorization: Bearer YOUR_MIND_KEY
```

Or as query parameter: `?key=YOUR_MIND_KEY`

The Mind-Key is verified against `https://synapse.schaefer.zone/memory/stats`. Cached for 60 seconds in Redis.

**Standalone mode:** If `GIT_PROXY_API_KEY` env var is set on the server, that key also works (bypasses Synapse — useful when Synapse is down).

## Standard Endpoints (no auth)

### `GET /health`
Returns service health, session count, Redis status.

```json
{
  "status": "ok",
  "active_sessions": 3,
  "redis": "connected",
  "version": "1.0.0",
  "uptime": 3600
}
```

### `GET /endpoints`
Machine-readable list of all valid endpoints.

**Query params:**
- `format=json` (default) — JSON
- `format=text` — Plaintext table

### `GET /help`
Full API documentation.

**Query params:**
- `format=json` — Structured JSON
- `format=text` — Plaintext
- `format=html` (default) — Styled HTML page

### `GET /`
Landing page with quick-start example.

---

## Token Management

### `POST /git/tokens`
Register a Git token (GitHub PAT, GitLab PAT, etc.).

**Body:**
```json
{
  "name": "github-personal",
  "provider": "github",
  "token": "ghp_xxxxxxxxxxxx",
  "username": "optional-username",
  "scope": ["repo", "read:org"]
}
```

`provider` must be one of: `github`, `gitlab`, `gitea`, `bitbucket`, `generic`.

**Response:** `201 Created`
```json
{
  "status": "created",
  "token_id": "tok_abc123",
  "name": "github-personal",
  "provider": "github",
  "fingerprint": "ghp_***...xyz",
  "created": "2026-07-19T17:00:00Z"
}
```

### `GET /git/tokens`
List registered tokens for current tenant (tokens are masked).

**Response:**
```json
{
  "tokens": [
    {
      "token_id": "tok_abc123",
      "name": "github-personal",
      "provider": "github",
      "username": null,
      "scope": ["repo"],
      "fingerprint": "ghp_***...xyz",
      "created": "2026-07-19T17:00:00Z"
    }
  ],
  "count": 1
}
```

### `DELETE /git/tokens/:id`
Revoke a token.

**Response:**
```json
{ "status": "revoked", "token_id": "tok_abc123" }
```

---

## Session Management

### `POST /git/session`
Clone a repo into a new session.

**Body:**
```json
{
  "url": "https://github.com/owner/repo",
  "token_id": "tok_abc123",
  "branch": "main",
  "depth": 1
}
```

All fields except `url` are optional. `depth` defaults to 1 (shallow clone).

**Response:** `201 Created`
```json
{
  "status": "cloned",
  "session_id": "git_sess_xyz",
  "url": "https://github.com/owner/repo",
  "project": "owner/repo",
  "branch": "main",
  "provider": "github",
  "repo_size_bytes": 1245000,
  "created": "2026-07-19T17:01:00Z"
}
```

### `GET /git/sessions`
List active sessions for current tenant.

### `DELETE /git/:session_id`
Close session (deletes the cloned repo from disk).

---

## Repository Operations

### `GET /git/:session_id/info`
Returns branches, current branch, remotes, repo size.

### `GET /git/:session_id/files`
List all files in the repo.

**Query params:**
- `path=src/` — restrict to subtree

### `GET /git/:session_id/file`
Read a single file.

**Query params:**
- `path=src/server.js` — **required**

**Response:**
```json
{
  "session_id": "git_sess_xyz",
  "path": "src/server.ts",
  "content": "import Fastify...",
  "size": 45000,
  "sha": "abc123..."
}
```

### `POST /git/:session_id/file`
Write or create a file (auto-stages and commits).

**Body:**
```json
{
  "path": "src/new-file.ts",
  "content": "export const foo = 1;",
  "commit_message": "Add new file",
  "author_name": "Optional Author",
  "author_email": "optional@example.com"
}
```

### `DELETE /git/:session_id/file`
Delete a file (auto-commits).

**Query params:**
- `path=src/old-file.ts` — **required**

---

## Branches & Checkouts

### `GET /git/:session_id/branches`
List all branches.

### `POST /git/:session_id/branch`
Create a new branch.

**Body:**
```json
{
  "name": "feature/new-feature",
  "from": "main",
  "checkout": true
}
```

### `POST /git/:session_id/checkout`
Switch to an existing branch.

**Body:**
```json
{ "branch": "feature/new-feature" }
```

---

## Commits & Push

### `GET /git/:session_id/commits`
List recent commits.

**Query params:**
- `branch=main` — branch name (defaults to session's current branch)
- `limit=30` — max commits to return

### `POST /git/:session_id/commit`
Stage and commit multiple files in one commit.

**Body:**
```json
{
  "message": "Refactor server",
  "files": [
    { "path": "src/server.ts", "content": "..." },
    { "path": "src/utils.ts", "content": "..." }
  ],
  "author_name": "Optional",
  "author_email": "optional@example.com"
}
```

### `POST /git/:session_id/push`
Push branch to remote (uses native `git push` for robust auth handling).

**Body:**
```json
{
  "branch": "feature/new-feature",
  "token_id": "tok_abc123",
  "force": false
}
```

**Response:**
```json
{
  "status": "pushed",
  "session_id": "git_sess_xyz",
  "branch": "feature/new-feature",
  "stdout": "...",
  "stderr": "..."
}
```

### `GET /git/:session_id/status`
Returns working tree status (modified, untracked, deleted files).

---

## Platform Abstraction (GitHub/GitLab API)

These endpoints talk directly to GitHub/GitLab REST APIs (not the cloned repo).

### `GET /git/:session_id/issues`
List issues.

**Query params:**
- `state=open|closed|all` (default: `open`)
- `limit=30`

### `POST /git/:session_id/issues`
Create an issue.

**Body:**
```json
{
  "title": "Bug report",
  "body": "Description...",
  "labels": ["bug", "high-priority"]
}
```

### `GET /git/:session_id/mrs`
List merge requests (GitLab) or pull requests (GitHub).

### `POST /git/:session_id/mr`
Create a merge/pull request.

**Body:**
```json
{
  "source_branch": "feature/fix",
  "target_branch": "main",
  "title": "Fix critical bug",
  "description": "Optional description"
}
```

### `GET /git/:session_id/pipelines`
List CI pipelines (GitLab) or workflow runs (GitHub).

**Query params:**
- `status=running|success|failed|pending`

---

## Error Responses

All errors follow this format:

```json
{
  "error": "error_code",
  "message": "Human-readable message"
}
```

Common error codes:
- `401 unauthorized` — Missing or invalid Mind-Key
- `404 not_found` — Session or token not found
- `400 missing_*` — Missing required field
- `400 invalid_url` — URL parsing failed
- `409 session_busy` — A long-running operation is in progress
- `500 clone_failed` — Git clone failed
- `500 push_failed` — Git push failed (includes stdout/stderr)
