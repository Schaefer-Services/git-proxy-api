/**
 * Git Proxy API — server.js (v1.2.1)
 *
 * Urheber / Creator: Michael Schäfer, Schäfer Services
 *
 * Multi-tenant Git proxy for LLMs.
 *
 * Architecture:
 *   - Git operations:   isomorphic-git (in-memory clone, commit, branch)
 *                       + native git for push (uses system git binary)
 *   - Session storage:  Redis (persisted) + in-RAM Map (hot cache)
 *                       Sessions survive container restart
 *   - Token storage:    Redis, AES-256-GCM encrypted at rest
 *   - Auth cache:       Redis (60s TTL) — avoids hammering Synapse /memory/stats
 *   - Tenant isolation: Tokens & sessions keyed by sha256(mindKey)
 *
 * Supported providers (universal via URL parsing):
 *   - GitHub    (github.com, *.github.com)
 *   - GitLab    (gitlab.com, self-hosted instances)
 *   - Gitea      (gitea.com, self-hosted)
 *   - Bitbucket  (bitbucket.org)
 *   - Any git HTTP/SSH URL (generic fallback)
 *
 * Auth (identical to ssh-proxy & browser-proxy):
 *   - Bearer: Authorization: Bearer YOUR_MIND_KEY
 *   - Query:  ?key=YOUR_MIND_KEY
 *   - Verified against Synapse /memory/stats
 *   - Standalone mode: GIT_PROXY_API_KEY env var (bypasses Synapse)
 *
 * Endpoints (mirror ssh-proxy/browser-proxy patterns):
 *   GET  /health                  — no auth
 *   GET  /endpoints               — machine-readable endpoint list (no auth)
 *   GET  /help                    — full documentation (no auth, ?format=json|text|html)
 *   GET  /                         — landing page (no auth)
 *
 *   POST /git/tokens               — register Git token (provider, token, name)
 *   GET  /git/tokens               — list registered tokens (masked)
 *   DEL  /git/tokens/:id           — revoke token
 *   GET  /git/groups               — list groups/organizations (for repo creation)
 *   POST /git/repos                — create new repository (name, group, visibility)
 *   POST /git/session              — clone repo to session
 *   GET  /git/sessions             — list active session
 *   GET  /git/:session_id/info     — repo info (branches, default_branch, etc.)
 *   GET  /git/:session_id/files    — list files (?path= for subtree)
 *   GET  /git/:session_id/file     — read file (?path=)
 *   POST /git/:session_id/file     — write/create file
 *   DEL  /git/:session_id/file     — delete file
 *   GET  /git/:session_id/branches  — list branches
 *   POST /git/:session_id/branch   — create branch
 *   GET  /git/:session_id/commits   — list commits (?branch=, ?limit=)
 *   POST /git/:session_id/commit    — commit changes
 *   POST /git/:session_id/push      — push branch to remote
 *   GET  /git/:session_id/status    — working tree status (uncommitted changes)
 *   POST /git/:session_id/checkout  — checkout branch
 *   DEL  /git/:session_id           — close session (cleanup)
 *
 * Platform abstraction (GitHub/GitLab unified API):
 *   GET  /git/:session_id/issues    — list issues
 *   POST /git/:session_id/issues    — create issue
 *   GET  /git/:session_id/mrs       — list merge/pull requests
 *   POST /git/:session_id/mr       — create merge/pull request
 *   GET  /git/:session_id/pipelines — list CI pipelines
 *
 * Compatible with ssh-proxy & browser-proxy conventions:
 *   - All endpoints under /git/* (matches /ssh/* and /browser/*)
 *   - /health, /endpoints, /help, / follow identical format
 *   - Auth via Mind-Key, verified against Synapse
 */

import Fastify from 'fastify';
import formbody from '@fastify/formbody';
import { createHash, timingSafeEqual, randomUUID, randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';
import { createClient } from 'redis';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import os from 'node:os';

import * as IsoGit from 'isomorphic-git';
import http from 'isomorphic-git/http/node';

const execFileAsync = promisify(execFile);

const app = Fastify({
  logger: { level: process.env.LOG_LEVEL || 'info' },
  trustProxy: true,
  bodyLimit: 5 * 1024 * 1024 * 1024, // 5 GB — large repos and file commits
});
app.register(formbody);
// Allow DELETE/GET requests with Content-Type: application/json but empty body
// (without this, Fastify throws FST_ERR_CTP_EMPTY_JSON_BODY)
app.addContentTypeParser('application/json', { parseAs: 'string' }, (req, body, done) => {
  if (!body || body.length === 0) {
    done(null, {});
    return;
  }
  try {
    done(null, JSON.parse(body));
  } catch (e) {
    done(e, undefined);
  }
});

// ─── Configuration ─────────────────────────────────────────────────────────

const PORT = parseInt(process.env.PORT || '13200', 10);
const HOST = '0.0.0.0';
const SYNAPSE_URL = (process.env.SYNAPSE_URL || 'http://memory-api:12800').replace(/\/$/, '');
const REDIS_URL = process.env.REDIS_URL || 'redis://redis:6379';
const AUTH_CACHE_TTL_SECONDS = parseInt(process.env.AUTH_CACHE_TTL_SECONDS || '60', 10);

// Token encryption (AES-256-GCM)
const TOKEN_ENCRYPTION_KEY = process.env.TOKEN_ENCRYPTION_KEY || null; // 32-byte hex string (64 chars)

// Session limits
const MAX_SESSIONS_PER_TENANT = parseInt(process.env.MAX_SESSIONS_PER_TENANT || '5', 10);
const MAX_SESSIONS_GLOBAL     = parseInt(process.env.MAX_SESSIONS_GLOBAL     || '50', 10);
const SESSION_TTL_MS          = parseInt(process.env.SESSION_TTL_MS          || String(24 * 60 * 60 * 1000), 10); // 24h
const SESSION_GC_INTERVAL_MS = parseInt(process.env.SESSION_GC_INTERVAL_MS || String(5 * 60 * 1000), 10); // 5min
const MAX_REPO_SIZE_MB       = parseInt(process.env.MAX_REPO_SIZE_MB       || '5000', 10); // 5 GB — real repos are big, 50MB was too restrictive

// Allowed git hosts (comma-separated, default: allow common public hosts)
const ALLOWED_GIT_HOSTS = (process.env.ALLOWED_GIT_HOSTS || '').split(',')
  .map(h => h.trim().toLowerCase())
  .filter(Boolean);
const DEFAULT_ALLOWED_HOSTS = [
  'github.com', 'www.github.com',
  'gitlab.com',
  'gitea.com',
  'bitbucket.org', 'www.bitbucket.org',
  'codeberg.org',
];
function isHostAllowed(hostname) {
  const h = hostname.toLowerCase();
  // Block private/internal IPs always (SSRF protection)
  if (h === 'localhost' || h === '127.0.0.1' || h === '::1' || h.startsWith('10.') ||
      h.startsWith('172.') || h.startsWith('192.168.') || h.startsWith('169.254.') ||
      h.endsWith('.local') || h.endsWith('.internal')) {
    return false;
  }
  if (ALLOWED_GIT_HOSTS.length === 0) {
    return DEFAULT_ALLOWED_HOSTS.includes(h);
  }
  return ALLOWED_GIT_HOSTS.includes(h);
}

// ─── Standalone mode (local API key, bypasses Synapse) ────────────────────

const LOCAL_API_KEY = process.env.GIT_PROXY_API_KEY || null;
const LOCAL_API_KEY_TENANT = 'local:api-key-tenant';

function safeEqualStr(a, b) {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

// ─── Redis client (optional cache layer) ──────────────────────────────────

let redisClient = null;
let redisConnected = false;

async function initRedis() {
  if (!REDIS_URL || REDIS_URL === 'none') return;
  try {
    redisClient = createClient({ url: REDIS_URL });
    redisClient.on('error', (err) => {
      app.log.warn({ err: err.message }, 'Redis error — falling back to in-memory cache');
      redisConnected = false;
    });
    redisClient.on('connect',    () => { redisConnected = true;  app.log.info({ url: REDIS_URL }, 'Redis connected'); });
    redisClient.on('reconnecting', () => { app.log.info('Redis reconnecting...'); });
    redisClient.on('end',        () => { redisConnected = false; app.log.warn('Redis connection closed'); });
    await redisClient.connect();
  } catch (err) {
    app.log.warn({ err: err.message }, 'Redis init failed — using in-memory cache only');
    redisClient = null;
    redisConnected = false;
  }
}

// ─── Auth cache (avoids hammering Synapse) ─────────────────────────────────

const memAuthCache = new Map(); // tenantId → { expiresAt }
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of memAuthCache) if (now > v.expiresAt) memAuthCache.delete(k);
}, 300_000);

async function authCacheGet(tenantId) {
  if (redisConnected && redisClient) {
    const v = await redisClient.get(`auth:${tenantId}`);
    return v === '1';
  }
  const entry = memAuthCache.get(tenantId);
  return !!(entry && Date.now() < entry.expiresAt);
}

async function authCacheSet(tenantId) {
  if (redisConnected && redisClient) {
    try { await redisClient.set(`auth:${tenantId}`, '1', { EX: AUTH_CACHE_TTL_SECONDS }); return; } catch {}
  }
  memAuthCache.set(tenantId, { expiresAt: Date.now() + AUTH_CACHE_TTL_SECONDS * 1000 });
}

async function authCacheInvalidate(tenantId) {
  if (redisConnected && redisClient) {
    try { await redisClient.del(`auth:${tenantId}`); } catch {}
  }
  memAuthCache.delete(tenantId);
}

// ─── Token encryption (AES-256-GCM) ────────────────────────────────────────

function getEncryptionKey() {
  if (!TOKEN_ENCRYPTION_KEY) return null;
  try {
    return Buffer.from(TOKEN_ENCRYPTION_KEY, 'hex');
  } catch {
    return null;
  }
}

function encryptToken(plaintext) {
  const key = getEncryptionKey();
  if (!key || key.length !== 32) {
    // No encryption key set — store as-is (DEV ONLY)
    return { v: 1, enc: false, data: plaintext };
  }
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { v: 1, enc: true, iv: iv.toString('hex'), tag: tag.toString('hex'), data: enc.toString('hex') };
}

function decryptToken(stored) {
  if (!stored.enc) return stored.data;
  const key = getEncryptionKey();
  if (!key || key.length !== 32) throw new Error('TOKEN_ENCRYPTION_KEY not set but encrypted token found');
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(stored.iv, 'hex'));
  decipher.setAuthTag(Buffer.from(stored.tag, 'hex'));
  const dec = Buffer.concat([decipher.update(Buffer.from(stored.data, 'hex')), decipher.final()]);
  return dec.toString('utf8');
}

function maskToken(token) {
  if (!token || token.length < 8) return '***';
  return token.substring(0, 4) + '***' + token.substring(token.length - 4);
}

// ─── Tenant helpers (sha256 of Mind-Key for isolation) ─────────────────────

function tenantId(req) {
  if (req._tenantId) return req._tenantId;
  const auth = req.headers.authorization || '';
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if (m) {
    req._tenantId = 'mindkey:' + createHash('sha256').update(m[1]).digest('hex').substring(0, 32);
  } else if (req.query?.key) {
    req._tenantId = 'mindkey:' + createHash('sha256').update(req.query.key).digest('hex').substring(0, 32);
  } else if (req._localApiKey) {
    req._tenantId = LOCAL_API_KEY_TENANT;
  }
  return req._tenantId;
}

// ─── Mind-Key auth (verifies against Synapse) ──────────────────────────────

async function authMindKey(req, reply) {
  // Check standalone API key first
  if (LOCAL_API_KEY) {
    const auth = req.headers.authorization || '';
    const m = auth.match(/^Bearer\s+(.+)$/i);
    if (m && safeEqualStr(m[1], LOCAL_API_KEY)) {
      req._localApiKey = true;
      req._tenantId = LOCAL_API_KEY_TENANT;
      return true;
    }
    if (req.query?.key && safeEqualStr(req.query.key, LOCAL_API_KEY)) {
      req._localApiKey = true;
      req._tenantId = LOCAL_API_KEY_TENANT;
      return true;
    }
  }

  // Mind-Key via Bearer header
  const auth = req.headers.authorization || '';
  let mindKey = null;
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if (m) {
    mindKey = m[1];
  } else if (req.query?.key) {
    mindKey = req.query.key;
  }

  if (!mindKey) {
    reply.code(401).send({ error: 'unauthorized', message: 'Missing Bearer token or ?key= parameter' });
    return false;
  }

  const tid = 'mindkey:' + createHash('sha256').update(mindKey).digest('hex').substring(0, 32);
  req._tenantId = tid;

  // Check auth cache (avoid hammering Synapse)
  const cached = await authCacheGet(tid);
  if (cached) return true;

  // Verify against Synapse /memory/stats
  try {
    const res = await fetch(`${SYNAPSE_URL}/memory/stats`, {
      headers: { 'Authorization': `Bearer ${mindKey}` },
      signal: AbortSignal.timeout(15000),
    });
    if (!res.ok) {
      reply.code(401).send({ error: 'invalid_mind_key', message: 'Mind-Key rejected by Synapse' });
      return false;
    }
    await authCacheSet(tid);
    return true;
  } catch (e) {
    app.log.warn({ err: e.message }, 'Synapse auth check failed');
    reply.code(500).send({ error: 'auth_failed', message: 'Could not verify Mind-Key against Synapse' });
    return false;
  }
}

// ─── Rate limiter (query-param auth only) ───────────────────────────────────

const qpRateLimit = new Map();
const QP_RATE_LIMIT = 60;
const QP_RATE_WINDOW = 60_000;

function checkQpRateLimit(ip) {
  if (process.env.NODE_ENV === 'test') return true;
  const now = Date.now();
  const entry = qpRateLimit.get(ip);
  if (!entry || now > entry.resetAt) {
    qpRateLimit.set(ip, { count: 1, resetAt: now + QP_RATE_WINDOW });
    return true;
  }
  entry.count++;
  return entry.count <= QP_RATE_LIMIT;
}

// ─── Git URL parsing (universal: GitHub/GitLab/Gitea/Bitbucket) ───────────

function parseGitUrl(url) {
  if (!url || typeof url !== 'string') throw new Error('Missing url');
  let urlStr = url.trim();

  // Normalize git@ SSH URLs to HTTPS
  // git@github.com:user/repo.git → https://github.com/user/repo.git
  const sshMatch = urlStr.match(/^git@([^:]+):(.+?)(?:\.git)?$/);
  if (sshMatch) {
    urlStr = `https://${sshMatch[1]}/${sshMatch[2]}`;
  }

  let urlObj;
  try {
    urlObj = new URL(urlStr);
  } catch {
    throw new Error(`Invalid URL: ${url}`);
  }

  const hostname = urlObj.hostname.toLowerCase();
  if (!isHostAllowed(hostname)) {
    throw new Error(`Host not allowed: ${hostname}. Blocked by SSRF protection.`);
  }

  const isGitHub = hostname === 'github.com' || hostname === 'www.github.com';
  const isGitLab = hostname === 'gitlab.com' || hostname.endsWith('.gitlab.com') || urlObj.pathname.includes('/-/') || urlObj.pathname.includes('/api/v4/');
  const isGitea  = hostname === 'gitea.com' || hostname.endsWith('.gitea.com');
  const isBitbucket = hostname === 'bitbucket.org' || hostname === 'www.bitbucket.org';

  let provider = 'generic';
  if (isGitHub) provider = 'github';
  else if (isGitLab) provider = 'gitlab';
  else if (isGitea) provider = 'gitea';
  else if (isBitbucket) provider = 'bitbucket';

  // Parse path: owner/repo[/sub/path][/-/tree/branch/sub/path]
  let path = urlObj.pathname.replace(/^\/+|\/+$/g, '');
  if (path.endsWith('.git')) path = path.substring(0, path.length - 4);

  let projectPath, branch, subPath;

  if (isGitHub) {
    // github.com/owner/repo[/tree/branch[/sub/path]]
    const m = path.match(/^([^/]+\/[^/]+)(?:\/tree\/([^/]+)(\/.*)?)?$/);
    if (!m) throw new Error('Invalid GitHub URL. Expected: https://github.com/owner/repo[/tree/branch]');
    projectPath = m[1]; branch = m[2] || null; subPath = m[3] ? m[3].replace(/^\//, '') : null;
  } else if (isGitLab) {
    // gitlab.com/group/subgroup/repo[/-/tree/branch[/sub/path]]
    const m = path.match(/^(.*?)(?:\/-\/tree\/([^/]+)(\/.*)?)?$/);
    if (!m) throw new Error('Invalid GitLab URL');
    projectPath = m[1].replace(/\/$/, ''); branch = m[2] || null; subPath = m[3] ? m[3].replace(/^\//, '') : null;
  } else if (isBitbucket) {
    // bitbucket.org/owner/repo[/src/branch[/sub/path]]
    const m = path.match(/^([^/]+\/[^/]+)(?:\/src\/([^/]+)(\/.*)?)?$/);
    if (!m) throw new Error('Invalid Bitbucket URL');
    projectPath = m[1]; branch = m[2] || null; subPath = m[3] ? m[3].replace(/^\//, '') : null;
  } else {
    // Generic: full path is project path, no branch parsing
    projectPath = path; branch = null; subPath = null;
  }

  if (!projectPath) throw new Error('Could not extract project path from URL');

  return {
    url: urlStr,
    host: `${urlObj.protocol}//${urlObj.host}`,
    hostname,
    projectPath,
    branch,
    subPath,
    provider,
    isGitHub, isGitLab, isGitea, isBitbucket,
  };
}

// Build URL with embedded credentials for git operations
// Format: https://username:token@github.com/owner/repo.git
function buildAuthUrl(parsedUrl, tokenId, tokens) {
  const token = tokens.get(tokenId);
  if (!token) throw new Error(`Token not found: ${tokenId}`);

  const urlObj = new URL(parsedUrl.url);
  // For GitHub: username can be anything (typically 'x-access-token' or 'oauth2')
  // For GitLab: username is typically 'oauth2'
  // For Gitea: username is the user the token belongs to
  // For Bitbucket: username is the team/user, token is app password
  const username = token.username || (
    parsedUrl.isGitHub ? 'x-access-token' :
    parsedUrl.isGitLab ? 'oauth2' :
    token.username || 'git'
  );
  urlObj.username = encodeURIComponent(username);
  urlObj.password = encodeURIComponent(decryptToken(token.enc));
  return urlObj.toString();
}

// ─── Token storage (Redis + in-memory fallback) ────────────────────────────

const memTokens = new Map(); // tenantId → Map<tokenId, { name, provider, token, username, scope, created }>

async function getTenantTokens(tid) {
  if (redisConnected && redisClient) {
    const raw = await redisClient.get(`tokens:${tid}`);
    if (!raw) return new Map();
    try {
      const obj = JSON.parse(raw);
      return new Map(Object.entries(obj));
    } catch { return new Map(); }
  }
  if (!memTokens.has(tid)) memTokens.set(tid, new Map());
  return memTokens.get(tid);
}

async function saveTenantTokens(tid, tokenMap) {
  if (redisConnected && redisClient) {
    const obj = Object.fromEntries(tokenMap);
    await redisClient.set(`tokens:${tid}`, JSON.stringify(obj));
  }
  // in-memory already updated by reference
}

// ─── Session storage (in-RAM hot cache + Redis persistence) ───────────────

const sessions = new Map(); // sessionId → { dir, parsed, tid, created, lastActivity, busy }
const memSessionsByTenant = new Map(); // tid → Set<sessionId>

async function persistSessionMeta(sessionId, sess) {
  if (redisConnected && redisClient) {
    const meta = {
      sessionId,
      tid: sess.tid,
      url: sess.parsed.url,
      host: sess.parsed.host,
      hostname: sess.parsed.hostname,
      projectPath: sess.parsed.projectPath,
      branch: sess.parsed.branch,
      subPath: sess.parsed.subPath || null,
      provider: sess.parsed.provider,
      created: sess.created,
      lastActivity: sess.lastActivity,
      dir: sess.dir,  // Shared NFS path so other nodes can access it
      repoSizeBytes: sess.repoSizeBytes || 0,
    };
    await redisClient.set(`session:${sessionId}:meta`, JSON.stringify(meta), { EX: Math.ceil(SESSION_TTL_MS / 1000) });
    // Add to tenant's session set
    await redisClient.sAdd(`sessions:${sess.tid}`, sessionId);
  }
}

async function deleteSessionMeta(sessionId, tid) {
  if (redisConnected && redisClient) {
    await redisClient.del(`session:${sessionId}:meta`);
    await redisClient.sRem(`sessions:${tid}`, sessionId);
  }
}

// ─── Session GC (cleanup idle sessions) ────────────────────────────────────

setInterval(async () => {
  const now = Date.now();
  for (const [id, sess] of sessions) {
    if (now - sess.lastActivity > SESSION_TTL_MS) {
      app.log.info({ sessionId: id }, 'cleaning up idle session');
      await cleanupSession(id);
    }
  }
}, SESSION_GC_INTERVAL_MS);

async function cleanupSession(sessionId) {
  const sess = sessions.get(sessionId);
  if (!sess) return;
  try {
    await fs.rm(sess.dir, { recursive: true, force: true });
  } catch {}
  sessions.delete(sessionId);
  const tidSet = memSessionsByTenant.get(sess.tid);
  if (tidSet) tidSet.delete(sessionId);
  await deleteSessionMeta(sessionId, sess.tid);
}

// ─── Native git push (uses system git binary) ──────────────────────────────

// We use native git for push because isomorphic-git's push is finicky
// with auth and large repos. Native git is rock-solid.
async function nativeGitPush(repoDir, remoteUrl, branch, force = false) {
  // Set remote URL with embedded credentials
  await execFileAsync('git', ['remote', 'set-url', 'origin', remoteUrl], { cwd: repoDir });
  const args = ['push', 'origin', branch];
  if (force) args.push('--force');
  const { stdout, stderr } = await execFileAsync('git', args, {
    cwd: repoDir,
    timeout: 120_000, // 2 min
    maxBuffer: 10 * 1024 * 1024,
  });
  return { stdout, stderr };
}

// ─── Session class ─────────────────────────────────────────────────────────

async function createSession(tid, parsedUrl, tokenId, tokens, branch, depth) {
  // Check session limits
  const tidSessions = memSessionsByTenant.get(tid) || new Set();
  if (tidSessions.size >= MAX_SESSIONS_PER_TENANT) {
    throw new Error(`Max sessions per tenant (${MAX_SESSIONS_PER_TENANT}) reached. Close an existing session first.`);
  }
  if (sessions.size >= MAX_SESSIONS_GLOBAL) {
    throw new Error(`Max global sessions (${MAX_SESSIONS_GLOBAL}) reached.`);
  }

  const sessionId = 'git_sess_' + randomUUID().substring(0, 12);
  // Use shared volume (/app/data) so all nodes in the Swarm can access
  // the cloned repo (multi-node cluster scenario).
  const SESSIONS_DIR = process.env.SESSIONS_DIR || '/app/data/sessions';
  const dir = join(SESSIONS_DIR, sessionId);

  // Create work directory
  await fs.mkdir(dir, { recursive: true });

  // Build auth URL if token provided
  let cloneUrl = parsedUrl.url;
  if (tokenId) {
    cloneUrl = buildAuthUrl(parsedUrl, tokenId, tokens);
  }
  // Append .git if not present (helps some servers)
  if (!cloneUrl.endsWith('.git')) cloneUrl += '.git';

  app.log.info({ sessionId, url: parsedUrl.url, branch, depth }, 'cloning repo');

  // Clone using isomorphic-git
  try {
    await IsoGit.clone({
      fs,
      http,
      dir,
      url: cloneUrl,
      ref: branch || undefined,
      depth: depth || 1,
      singleBranch: !!branch,
      corsProxy: null, // we use direct URL with embedded creds
    });
  } catch (e) {
    // Cleanup on failure
    try { await fs.rm(dir, { recursive: true, force: true }); } catch {}
    throw new Error(`Clone failed: ${e.message}`);
  }

  // If no branch specified, get the default branch from the cloned repo
  let actualBranch = branch;
  if (!actualBranch) {
    actualBranch = await IsoGit.currentBranch({ fs, dir, fullname: false });
  }

  // Compute repo size
  let repoSize = 0;
  try {
    const { stdout } = await execFileAsync('du', ['-sb', dir]);
    repoSize = parseInt(stdout.split(/\s+/)[0], 10) || 0;
  } catch {}

  if (repoSize > MAX_REPO_SIZE_MB * 1024 * 1024) {
    await fs.rm(dir, { recursive: true, force: true });
    throw new Error(`Repo size (${Math.round(repoSize / 1024 / 1024)} MB) exceeds limit (${MAX_REPO_SIZE_MB} MB)`);
  }

  const sess = {
    sessionId,
    dir,
    parsed: { ...parsedUrl, branch: actualBranch },
    tid,
    created: Date.now(),
    lastActivity: Date.now(),
    busy: false,
    repoSizeBytes: repoSize,
  };
  sessions.set(sessionId, sess);
  if (!memSessionsByTenant.has(tid)) memSessionsByTenant.set(tid, new Set());
  memSessionsByTenant.get(tid).add(sessionId);
  await persistSessionMeta(sessionId, sess);

  return sess;
}

async function getSessionForTenant(sessionId, tid) {
  // 1. Try in-memory first (fast path - same node)
  const sess = sessions.get(sessionId);
  if (sess) {
    if (sess.tid !== tid) return null; // tenant isolation
    sess.lastActivity = Date.now();
    return sess;
  }
  
  // 2. Try Redis (multi-node scenario - session was created on another node)
  if (redisConnected && redisClient) {
    try {
      const meta = await redisClient.get(`session:${sessionId}:meta`);
      if (!meta) return null;
      const parsed = JSON.parse(meta);
      if (parsed.tid !== tid) return null; // tenant isolation
      
      // Reconstruct session object from Redis meta
      const isGitHub = parsed.provider === 'github';
      const isGitLab = parsed.provider === 'gitlab';
      const isGitea = parsed.provider === 'gitea';
      const isBitbucket = parsed.provider === 'bitbucket';
      
      const newSess = {
        sessionId: parsed.sessionId,
        dir: parsed.dir,  // Must be on shared NFS volume!
        parsed: {
          url: parsed.url,
          host: parsed.host,
          hostname: parsed.hostname,
          projectPath: parsed.projectPath,
          branch: parsed.branch,
          subPath: parsed.subPath || null,
          provider: parsed.provider,
          isGitHub, isGitLab, isGitea, isBitbucket,
        },
        tid: parsed.tid,
        created: parsed.created,
        lastActivity: Date.now(),
        busy: false,
        repoSizeBytes: parsed.repoSizeBytes || 0,
      };
      
      sessions.set(sessionId, newSess);
      if (!memSessionsByTenant.has(newSess.tid)) {
        memSessionsByTenant.set(newSess.tid, new Set());
      }
      memSessionsByTenant.get(newSess.tid).add(sessionId);
      
      app.log.info({ sessionId, tid: tid.substring(0, 20) }, 'session loaded from Redis (cross-node)');
      // Refresh Redis TTL on access so the key doesn't expire while still active
      await redisClient.expire(`session:${sessionId}:meta`, Math.ceil(SESSION_TTL_MS / 1000));
      return newSess;
    } catch (e) {
      app.log.warn({ err: e.message, sessionId }, 'failed to load session from Redis');
      return null;
    }
  }
  
  return null;
}

// ─── Routes ────────────────────────────────────────────────────────────────

// ─── Token management ──────────────────────────────────────────────────────

app.post('/git/tokens', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const body = req.body || {};
  const { name, provider, token, username, scope } = body;

  if (!name || !provider || !token) {
    return reply.code(400).send({
      error: 'missing_fields',
      required: ['name', 'provider', 'token'],
      hint: 'provider must be one of: github, gitlab, gitea, bitbucket, generic',
    });
  }

  if (!['github', 'gitlab', 'gitea', 'bitbucket', 'generic'].includes(provider)) {
    return reply.code(400).send({ error: 'invalid_provider', allowed: ['github', 'gitlab', 'gitea', 'bitbucket', 'generic'] });
  }

  const tokens = await getTenantTokens(tid);

  // Deduplication: if a token with the same provider+name already exists, update it instead of creating a duplicate
  let existingTokenId = null;
  for (const [id, t] of tokens) {
    if (t.provider === provider && t.name === name) {
      existingTokenId = id;
      break;
    }
  }

  const encrypted = encryptToken(token);
  const tokenId = existingTokenId || ('tok_' + randomUUID().substring(0, 12));
  const isUpdate = !!existingTokenId;

  tokens.set(tokenId, {
    name,
    provider,
    username: username || null,
    scope: scope || [],
    enc: encrypted,
    created: isUpdate ? (tokens.get(existingTokenId)?.created || Date.now()) : Date.now(),
    updated: isUpdate ? Date.now() : undefined,
  });
  await saveTenantTokens(tid, tokens);

  app.log.info({ tokenId, provider, name, tid, action: isUpdate ? 'updated' : 'registered' }, isUpdate ? 'token updated (dedup)' : 'token registered');
  return reply.code(isUpdate ? 200 : 201).send({
    status: isUpdate ? 'updated' : 'created',
    token_id: tokenId,
    name,
    provider,
    fingerprint: maskToken(token),
    created: isUpdate ? new Date(tokens.get(tokenId).created).toISOString() : new Date().toISOString(),
    updated: isUpdate ? new Date().toISOString() : undefined,
    dedup: isUpdate,
  });
});

app.get('/git/tokens', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const tokens = await getTenantTokens(tid);
  const list = [];
  for (const [id, t] of tokens) {
    list.push({
      token_id: id,
      name: t.name,
      provider: t.provider,
      username: t.username,
      scope: t.scope,
      fingerprint: maskToken(decryptToken(t.enc)),
      created: new Date(t.created).toISOString(),
    });
  }
  return reply.send({ tokens: list, count: list.length });
});

app.delete('/git/tokens/:id', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const tokens = await getTenantTokens(tid);
  if (!tokens.has(req.params.id)) {
    return reply.code(404).send({ error: 'token_not_found' });
  }
  tokens.delete(req.params.id);
  await saveTenantTokens(tid, tokens);
  app.log.info({ tokenId: req.params.id, tid }, 'token revoked');
  return reply.send({ status: 'revoked', token_id: req.params.id });
});

// ─── Repository management (create repos, list groups) ────────────────────

// Helper: call provider API with the tenant's registered token
async function callProviderApi(tid, provider, host, apiPath, method = 'GET', body = null) {
  const tokens = await getTenantTokens(tid);
  // Pick a token matching the requested provider (fix: previously always used first token regardless of provider)
  let tokenEntry = null;
  let tokenId = null;
  for (const [id, t] of tokens) {
    if (t.provider === provider) {
      tokenEntry = t;
      tokenId = id;
      break;
    }
  }
  // Fallback: if no token matches the provider, use the first available token
  if (!tokenEntry) {
    tokenEntry = tokens.values().next().value;
    tokenId = tokens.keys().next().value;
  }
  if (!tokenEntry) throw new Error('No registered token found. Register a token via POST /git/tokens first.');
  const token = decryptToken(tokenEntry.enc);

  let baseUrl, headers;
  if (provider === 'github') {
    baseUrl = 'https://api.github.com';
    headers = { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json' };
  } else if (provider === 'gitlab') {
    baseUrl = host || 'https://gitlab.com';
    headers = { 'PRIVATE-TOKEN': token };
  } else if (provider === 'gitea') {
    baseUrl = host || 'https://gitea.com';
    headers = { Authorization: `token ${token}` };
  } else {
    throw new Error(`Unsupported provider for API calls: ${provider}. Supported: github, gitlab, gitea.`);
  }

  const url = `${baseUrl}${apiPath}`;
  const fetchOpts = {
    method,
    headers: { ...headers, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    signal: AbortSignal.timeout(30000),
  };
  if (body) fetchOpts.body = JSON.stringify(body);

  const res = await fetch(url, fetchOpts);
  return { res, token, tokenEntry, tokenId };
}

// GET /git/groups — List groups/organizations the authenticated user belongs to
app.get('/git/groups', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const { provider, host } = req.query || {};

  // If no provider specified, use the first registered token's provider
  const tokens = await getTenantTokens(tid);
  const firstToken = tokens.values().next().value;
  const effectiveProvider = provider || (firstToken ? firstToken.provider : null);
  const effectiveHost = host || null;

  if (!effectiveProvider) {
    return reply.code(400).send({ error: 'no_provider', message: 'No registered token found. Register a token via POST /git/tokens, or specify ?provider=github|gitlab|gitea' });
  }
  if (!['github', 'gitlab', 'gitea'].includes(effectiveProvider)) {
    return reply.code(400).send({ error: 'invalid_provider', message: `Groups not supported for provider: ${effectiveProvider}. Supported: github, gitlab, gitea.` });
  }

  try {
    // Get the tenant's registered token for API calls — pick token matching the provider
    const tokens = await getTenantTokens(tid);
    let tokenEntry = null;
    for (const [, t] of tokens) {
      if (t.provider === effectiveProvider) { tokenEntry = t; break; }
    }
    if (!tokenEntry) tokenEntry = tokens.values().next().value; // fallback to first token
    if (!tokenEntry) return reply.code(400).send({ error: 'no_token', message: 'No registered token found for provider ' + effectiveProvider + '. Register one via POST /git/tokens.' });
    const token = decryptToken(tokenEntry.enc);
    let groups = [];
    let personalAccount = null;

    if (effectiveProvider === 'github') {
      // Get user's organizations
      const orgsRes = await fetch('https://api.github.com/user/orgs', {
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json' },
        signal: AbortSignal.timeout(30000),
      });
      if (!orgsRes.ok) throw new Error(`GitHub API error: ${orgsRes.status}`);
      const orgs = await orgsRes.json();
      groups = orgs.map(o => ({
        id: o.id,
        name: o.login,
        full_name: o.login,
        description: o.description || '',
        url: o.url || `https://github.com/${o.login}`,
        avatar_url: o.avatar_url || null,
        provider: 'github',
      }));
      // Also get personal account info
      const userRes = await fetch('https://api.github.com/user', {
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json' },
        signal: AbortSignal.timeout(30000),
      });
      if (userRes.ok) {
        const user = await userRes.json();
        personalAccount = {
          id: user.id,
          name: user.login,
          full_name: user.name || user.login,
          description: user.bio || '',
          url: `https://github.com/${user.login}`,
          avatar_url: user.avatar_url || null,
          provider: 'github',
          is_personal: true,
        };
      }
    } else if (effectiveProvider === 'gitlab') {
      const baseUrl = effectiveHost || 'https://gitlab.com';
      // Get user's groups (subgroups included)
      const groupsRes = await fetch(`${baseUrl}/api/v4/groups?owned=true&top_level_only=true&per_page=50`, {
        headers: { 'PRIVATE-TOKEN': token },
        signal: AbortSignal.timeout(30000),
      });
      if (!groupsRes.ok) throw new Error(`GitLab API error: ${groupsRes.status}`);
      const glGroups = await groupsRes.json();
      groups = glGroups.map(g => ({
        id: g.id,
        name: g.path,
        full_name: g.full_path,
        description: g.description || '',
        url: g.web_url,
        avatar_url: g.avatar_url || null,
        provider: 'gitlab',
      }));
      // Personal namespace
      const userRes = await fetch(`${baseUrl}/api/v4/user`, {
        headers: { 'PRIVATE-TOKEN': token },
        signal: AbortSignal.timeout(30000),
      });
      if (userRes.ok) {
        const user = await userRes.json();
        personalAccount = {
          id: user.id,
          name: user.username,
          full_name: user.name || user.username,
          description: user.bio || '',
          url: `${baseUrl}/${user.username}`,
          avatar_url: user.avatar_url || null,
          provider: 'gitlab',
          is_personal: true,
        };
      }
    } else if (effectiveProvider === 'gitea') {
      const baseUrl = effectiveHost || 'https://gitea.com';
      const orgsRes = await fetch(`${baseUrl}/api/v1/user/orgs`, {
        headers: { Authorization: `token ${token}` },
        signal: AbortSignal.timeout(30000),
      });
      if (!orgsRes.ok) throw new Error(`Gitea API error: ${orgsRes.status}`);
      const orgs = await orgsRes.json();
      groups = (orgs || []).map(o => ({
        id: o.id,
        name: o.username || o.name,
        full_name: o.full_name || o.username || o.name,
        description: o.description || '',
        url: o.website || `${baseUrl}/${o.username || o.name}`,
        avatar_url: o.avatar_url || null,
        provider: 'gitea',
      }));
      // Personal account
      const userRes = await fetch(`${baseUrl}/api/v1/user`, {
        headers: { Authorization: `token ${token}` },
        signal: AbortSignal.timeout(30000),
      });
      if (userRes.ok) {
        const user = await userRes.json();
        personalAccount = {
          id: user.id,
          name: user.login,
          full_name: user.full_name || user.login,
          description: user.description || '',
          url: `${baseUrl}/${user.login}`,
          avatar_url: user.avatar_url || null,
          provider: 'gitea',
          is_personal: true,
        };
      }
    }

    // Combine: personal account first, then groups
    const result = [];
    if (personalAccount) result.push(personalAccount);
    result.push(...groups);

    return reply.send({
      groups: result,
      count: result.length,
      provider: effectiveProvider,
      host: effectiveHost || null,
    });
  } catch (e) {
    return reply.code(500).send({ error: 'list_groups_failed', message: e.message });
  }
});

// POST /git/repos — Create a new repository
app.post('/git/repos', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const body = req.body || {};
  const { name, provider, group, visibility, description, token_id, initialize } = body;

  if (!name) {
    return reply.code(400).send({
      error: 'missing_fields',
      required: ['name'],
      optional: ['provider', 'group', 'visibility', 'description', 'token_id', 'initialize'],
      hint: 'name: repo name. group: org/group namespace. visibility: public|private|internal. initialize: true|false (create with README).',
    });
  }

  // Determine provider from token or explicit parameter
  const tokens = await getTenantTokens(tid);
  let effectiveTokenId = token_id;
  let effectiveProvider = provider;
  let effectiveHost = null;

  if (!effectiveTokenId) {
    // Pick a token matching the provider (if specified), otherwise use first token
    if (effectiveProvider) {
      for (const [id, t] of tokens) {
        if (t.provider === effectiveProvider) { effectiveTokenId = id; break; }
      }
    }
    if (!effectiveTokenId) effectiveTokenId = tokens.keys().next().value;
    if (!effectiveTokenId) return reply.code(400).send({ error: 'no_token', message: 'No registered token. Register one via POST /git/tokens first.' });
  }

  const tokenEntry = tokens.get(effectiveTokenId);
  if (!tokenEntry) return reply.code(400).send({ error: 'token_not_found', message: `Token '${effectiveTokenId}' not found` });

  effectiveProvider = effectiveProvider || tokenEntry.provider;
  if (!['github', 'gitlab', 'gitea'].includes(effectiveProvider)) {
    return reply.code(400).send({ error: 'unsupported_provider', message: `Repo creation not supported for provider: ${effectiveProvider}. Supported: github, gitlab, gitea.` });
  }

  const token = decryptToken(tokenEntry.enc);
  const effectiveVisibility = visibility || 'private';
  const shouldInitialize = initialize !== false; // default: true

  try {
    let repo;

    if (effectiveProvider === 'github') {
      // GitHub: POST /user/repos (personal) or POST /orgs/:org/repos (org)
      const headers = { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'Content-Type': 'application/json' };
      const apiPath = group ? `/orgs/${group}/repos` : '/user/repos';
      const createBody = {
        name,
        description: description || '',
        private: effectiveVisibility === 'private',
        auto_init: shouldInitialize,
      };
      const res = await fetch(`https://api.github.com${apiPath}`, {
        method: 'POST', headers, body: JSON.stringify(createBody), signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) {
        const errText = await res.text();
        throw new Error(`GitHub API error: ${res.status} — ${errText}`);
      }
      repo = await res.json();
      return reply.code(201).send({
        status: 'created',
        name: repo.name,
        full_name: repo.full_name,
        url: repo.html_url,
        clone_url: repo.clone_url,
        ssh_url: repo.ssh_url,
        provider: 'github',
        group: group || null,
        visibility: repo.private ? 'private' : 'public',
        description: repo.description || '',
        default_branch: repo.default_branch || 'main',
        created_at: repo.created_at,
      });

    } else if (effectiveProvider === 'gitlab') {
      const baseUrl = effectiveHost || 'https://gitlab.com';
      // GitLab: POST /projects (with namespace_id for group)
      const headers = { 'PRIVATE-TOKEN': token, 'Content-Type': 'application/json' };

      // If group is specified, we need to find the namespace_id
      let namespaceId = null;
      if (group) {
        // Search for group by path
        const nsRes = await fetch(`${baseUrl}/api/v4/groups?search=${encodeURIComponent(group)}&owned=true&per_page=20`, {
          headers: { 'PRIVATE-TOKEN': token }, signal: AbortSignal.timeout(30000),
        });
        if (nsRes.ok) {
          const nsGroups = await nsRes.json();
          // Find exact match or first match
          const match = nsGroups.find(g => g.path === group) || nsGroups.find(g => g.full_path === group) || nsGroups[0];
          if (match) namespaceId = match.id;
        }
        if (!namespaceId) {
          // Try personal namespace
          const userRes = await fetch(`${baseUrl}/api/v4/user`, {
            headers: { 'PRIVATE-TOKEN': token }, signal: AbortSignal.timeout(30000),
          });
          if (userRes.ok) {
            const user = await userRes.json();
            // Check if "group" matches user's personal namespace
            if (user.username === group) namespaceId = user.namespace_id;
          }
        }
        if (!namespaceId) {
          return reply.code(400).send({ error: 'group_not_found', message: `Group '${group}' not found on GitLab. Use GET /git/groups to list available groups.` });
        }
      }

      const createBody = {
        name,
        description: description || '',
        visibility: effectiveVisibility, // public, private, internal
        initialize_with_readme: shouldInitialize,
      };
      if (namespaceId) createBody.namespace_id = namespaceId;

      const res = await fetch(`${baseUrl}/api/v4/projects`, {
        method: 'POST', headers, body: JSON.stringify(createBody), signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) {
        const errText = await res.text();
        throw new Error(`GitLab API error: ${res.status} — ${errText}`);
      }
      repo = await res.json();
      return reply.code(201).send({
        status: 'created',
        name: repo.name,
        full_name: repo.path_with_namespace,
        url: repo.web_url,
        clone_url: repo.http_url_to_repo,
        ssh_url: repo.ssh_url_to_repo,
        provider: 'gitlab',
        group: group || null,
        visibility: repo.visibility,
        description: repo.description || '',
        default_branch: repo.default_branch || 'main',
        created_at: repo.created_at,
      });

    } else if (effectiveProvider === 'gitea') {
      const baseUrl = effectiveHost || 'https://gitea.com';
      const headers = { Authorization: `token ${token}`, 'Content-Type': 'application/json' };
      // Gitea: POST /api/v1/user/repos (personal) or POST /api/v1/org/:org/repos (org)
      let apiPath;
      if (group) {
        apiPath = `/api/v1/org/${group}/repos`;
      } else {
        apiPath = '/api/v1/user/repos';
      }
      const createBody = {
        name,
        description: description || '',
        private: effectiveVisibility === 'private',
        auto_init: shouldInitialize,
      };
      const res = await fetch(`${baseUrl}${apiPath}`, {
        method: 'POST', headers, body: JSON.stringify(createBody), signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) {
        const errText = await res.text();
        throw new Error(`Gitea API error: ${res.status} — ${errText}`);
      }
      repo = await res.json();
      return reply.code(201).send({
        status: 'created',
        name: repo.name,
        full_name: repo.full_name,
        url: repo.html_url,
        clone_url: repo.clone_url,
        ssh_url: repo.ssh_url,
        provider: 'gitea',
        group: group || null,
        visibility: repo.private ? 'private' : 'public',
        description: repo.description || '',
        default_branch: repo.default_branch || 'main',
        created_at: repo.created_at,
      });
    }

    return reply.code(400).send({ error: 'unsupported_provider', message: `Provider '${effectiveProvider}' does not support repo creation.` });
  } catch (e) {
    return reply.code(500).send({ error: 'create_repo_failed', message: e.message });
  }
});

// ─── Session management ────────────────────────────────────────────────────

app.post('/git/session', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const body = req.body || {};
  const { url, token_id, branch, depth } = body;

  if (!url) return reply.code(400).send({ error: 'missing_url' });

  let parsed;
  try {
    parsed = parseGitUrl(url);
  } catch (e) {
    return reply.code(400).send({ error: 'invalid_url', message: e.message });
  }

  const tokens = await getTenantTokens(tid);
  if (token_id && !tokens.has(token_id)) {
    return reply.code(404).send({ error: 'token_not_found', message: `Token '${token_id}' not registered for this tenant` });
  }

  try {
    const sess = await createSession(tid, parsed, token_id, tokens, branch, depth);
    return reply.code(201).send({
      status: 'cloned',
      session_id: sess.sessionId,
      url: parsed.url,
      project: parsed.projectPath,
      branch: sess.parsed.branch,
      provider: parsed.provider,
      repo_size_bytes: sess.repoSizeBytes,
      created: new Date(sess.created).toISOString(),
    });
  } catch (e) {
    return reply.code(500).send({ error: 'clone_failed', message: e.message });
  }
});

app.get('/git/sessions', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const tidSessions = memSessionsByTenant.get(tid) || new Set();
  const list = [];
  for (const id of tidSessions) {
    const s = sessions.get(id);
    if (s && s.tid === tid) {
      list.push({
        session_id: s.sessionId,
        url: s.parsed.url,
        project: s.parsed.projectPath,
        branch: s.parsed.branch,
        provider: s.parsed.provider,
        created: new Date(s.created).toISOString(),
        last_activity: new Date(s.lastActivity).toISOString(),
        repo_size_bytes: s.repoSizeBytes,
        busy: s.busy,
      });
    }
  }
  return reply.send({ sessions: list, count: list.length });
});

app.delete('/git/:session_id', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });
  await cleanupSession(sess.sessionId);
  return reply.send({ status: 'closed', session_id: sess.sessionId });
});

// ─── Repo operations (within a session) ────────────────────────────────────

app.get('/git/:session_id/info', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  try {
    const branches = await IsoGit.listBranches({ fs, dir: sess.dir });
    const currentBranch = await IsoGit.currentBranch({ fs, dir: sess.dir, fullname: false });
    const remotes = await IsoGit.listRemotes({ fs, dir: sess.dir });
    return reply.send({
      session_id: sess.sessionId,
      url: sess.parsed.url,
      project: sess.parsed.projectPath,
      provider: sess.parsed.provider,
      current_branch: currentBranch,
      branches,
      remotes: remotes.map(r => ({ remote: r.remote, url: r.url.replace(/\/\/[^@/]+@/, '//***@') })),
      repo_size_bytes: sess.repoSizeBytes,
    });
  } catch (e) {
    return reply.code(500).send({ error: 'info_failed', message: e.message });
  }
});

app.get('/git/:session_id/files', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  try {
    const { path: subPath } = req.query || {};
    const files = await IsoGit.listFiles({ fs, dir: sess.dir, ref: sess.parsed.branch });
    // Filter by subPath if provided
    const filtered = subPath
      ? files.filter(f => f.startsWith(subPath === '/' ? '' : subPath))
      : files;
    return reply.send({
      session_id: sess.sessionId,
      branch: sess.parsed.branch,
      path: subPath || '/',
      files: filtered,
      count: filtered.length,
    });
  } catch (e) {
    return reply.code(500).send({ error: 'list_files_failed', message: e.message });
  }
});

app.get('/git/:session_id/file', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  const { path } = req.query || {};
  if (!path) return reply.code(400).send({ error: 'missing_path', hint: 'Add ?path=src/server.js' });

  try {
    const commit = await IsoGit.readCommit({ fs, dir: sess.dir, oid: await IsoGit.resolveRef({ fs, dir: sess.dir, ref: sess.parsed.branch }) });
    const blob = await IsoGit.readBlob({ fs, dir: sess.dir, oid: commit.commit.tree, filepath: path });
    const content = Buffer.from(blob.blob).toString('utf8');
    return reply.send({
      session_id: sess.sessionId,
      path,
      content,
      size: blob.blob.length,
      sha: blob.oid,
    });
  } catch (e) {
    if (e.code === 'NotFoundError' || e.message.includes('not found')) {
      return reply.code(404).send({ error: 'file_not_found', path });
    }
    return reply.code(500).send({ error: 'read_file_failed', message: e.message });
  }
});

app.post('/git/:session_id/file', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  const body = req.body || {};
  const { path, content, commit_message, author_name, author_email } = body;
  if (!path) return reply.code(400).send({ error: 'missing_path' });
  if (content === undefined || content === null) return reply.code(400).send({ error: 'missing_content' });

  try {
    // Write file to filesystem
    const filePath = join(sess.dir, path);
    await fs.mkdir(join(filePath, '..'), { recursive: true });
    await fs.writeFile(filePath, content, 'utf8');

    // Stage and commit via isomorphic-git
    await IsoGit.add({ fs, dir: sess.dir, filepath: path });

    const oid = await IsoGit.commit({
      fs,
      dir: sess.dir,
      message: commit_message || `Update ${path}`,
      author: {
        name: author_name || 'Git Proxy',
        email: author_email || 'git-proxy@schaefer.zone',
      },
    });

    return reply.code(201).send({
      status: 'committed',
      session_id: sess.sessionId,
      path,
      commit: oid,
      branch: sess.parsed.branch,
      message: commit_message || `Update ${path}`,
    });
  } catch (e) {
    return reply.code(500).send({ error: 'write_file_failed', message: e.message });
  }
});

app.delete('/git/:session_id/file', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  const { path } = req.query || {};
  if (!path) return reply.code(400).send({ error: 'missing_path' });

  try {
    await IsoGit.remove({ fs, dir: sess.dir, filepath: path });
    const oid = await IsoGit.commit({
      fs, dir: sess.dir,
      message: `Delete ${path}`,
      author: { name: 'Git Proxy', email: 'git-proxy@schaefer.zone' },
    });
    return reply.send({ status: 'deleted', session_id: sess.sessionId, path, commit: oid });
  } catch (e) {
    return reply.code(500).send({ error: 'delete_file_failed', message: e.message });
  }
});

app.get('/git/:session_id/branches', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  try {
    const branches = await IsoGit.listBranches({ fs, dir: sess.dir });
    const current = await IsoGit.currentBranch({ fs, dir: sess.dir, fullname: false });
    return reply.send({ session_id: sess.sessionId, branches, current_branch: current });
  } catch (e) {
    return reply.code(500).send({ error: 'list_branches_failed', message: e.message });
  }
});

app.post('/git/:session_id/branch', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  const { name, from, checkout = true } = req.body || {};
  if (!name) return reply.code(400).send({ error: 'missing_branch_name' });

  try {
    const ref = from || sess.parsed.branch;
    await IsoGit.branch({ fs, dir: sess.dir, ref: name, checkout });
    if (checkout) sess.parsed.branch = name;
    return reply.code(201).send({
      status: 'created',
      session_id: sess.sessionId,
      branch: name,
      from: ref,
      checked_out: checkout,
    });
  } catch (e) {
    return reply.code(500).send({ error: 'create_branch_failed', message: e.message });
  }
});

app.post('/git/:session_id/checkout', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  const { branch } = req.body || {};
  if (!branch) return reply.code(400).send({ error: 'missing_branch' });

  try {
    await IsoGit.checkout({ fs, dir: sess.dir, ref: branch });
    sess.parsed.branch = branch;
    return reply.send({ status: 'checked_out', session_id: sess.sessionId, branch });
  } catch (e) {
    return reply.code(500).send({ error: 'checkout_failed', message: e.message });
  }
});

app.get('/git/:session_id/commits', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  try {
    const { branch, limit = 30 } = req.query || {};
    const ref = branch || sess.parsed.branch;
    const head = await IsoGit.resolveRef({ fs, dir: sess.dir, ref });
    const commits = [];
    let oid = head;
    while (oid && commits.length < parseInt(limit, 10)) {
      try {
        const c = await IsoGit.readCommit({ fs, dir: sess.dir, oid });
        commits.push({
          oid: c.oid,
          message: c.commit.message,
          author: c.commit.author,
          committer: c.commit.committer,
          parents: c.commit.parent,
          timestamp: c.commit.committer.timestamp,
        });
        oid = c.commit.parent[0];
        // For shallow clones, parent[0] may be undefined or refer to a commit
        // that doesn't exist locally. Stop the loop gracefully.
        if (!oid) break;
      } catch (readErr) {
        // Could not find parent commit (shallow clone boundary).
        // Add a placeholder indicating the history was truncated.
        if (commits.length > 0) {
          commits[commits.length - 1].shallow = true;
        }
        break;
      }
    }
    return reply.send({
      session_id: sess.sessionId,
      branch: ref,
      head,
      commits,
      count: commits.length,
      truncated: commits.length > 0 && commits[commits.length - 1].shallow === true,
    });
  } catch (e) {
    return reply.code(500).send({ error: 'list_commits_failed', message: e.message });
  }
});

app.post('/git/:session_id/commit', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  const { message, files, author_name, author_email } = req.body || {};
  if (!message) return reply.code(400).send({ error: 'missing_message' });
  if (!Array.isArray(files)) return reply.code(400).send({ error: 'missing_files', hint: 'files must be an array of {path, content}' });

  try {
    for (const f of files) {
      if (!f.path || f.content === undefined) continue;
      const filePath = join(sess.dir, f.path);
      await fs.mkdir(join(filePath, '..'), { recursive: true });
      await fs.writeFile(filePath, f.content, 'utf8');
      await IsoGit.add({ fs, dir: sess.dir, filepath: f.path });
    }
    const oid = await IsoGit.commit({
      fs, dir: sess.dir, message,
      author: {
        name: author_name || 'Git Proxy',
        email: author_email || 'git-proxy@schaefer.zone',
      },
    });
    return reply.send({
      status: 'committed',
      session_id: sess.sessionId,
      commit: oid,
      branch: sess.parsed.branch,
      files: files.map(f => f.path),
    });
  } catch (e) {
    return reply.code(500).send({ error: 'commit_failed', message: e.message });
  }
});

app.post('/git/:session_id/push', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });
  if (sess.busy) return reply.code(409).send({ error: 'session_busy' });

  const { branch, token_id, force = false } = req.body || {};
  const pushBranch = branch || sess.parsed.branch;
  if (!pushBranch) return reply.code(400).send({ error: 'missing_branch', hint: 'No branch specified and session has no current branch' });

  const tokens = await getTenantTokens(tid);
  const tokenId = token_id || sess.tokenId;
  if (!tokenId && !tokens.size) {
    return reply.code(400).send({ error: 'no_token', message: 'Push requires a token. Register one via POST /git/tokens.' });
  }

  sess.busy = true;
  sess.lastActivity = Date.now();
  try {
    // Build auth URL — pick token matching the session's provider first
    let tokenIdToUse = tokenId;
    if (!tokenIdToUse) {
      // Try to find a token matching the session's provider
      for (const [id, t] of tokens) {
        if (t.provider === sess.parsed.provider) { tokenIdToUse = id; break; }
      }
      if (!tokenIdToUse) tokenIdToUse = tokens.keys().next().value;
    }
    const authUrl = buildAuthUrl(sess.parsed, tokenIdToUse, tokens);

    app.log.info({ sessionId: sess.sessionId, branch: pushBranch }, 'pushing to remote');
    const result = await nativeGitPush(sess.dir, authUrl, pushBranch, force);

    return reply.send({
      status: 'pushed',
      session_id: sess.sessionId,
      branch: pushBranch,
      stdout: result.stdout,
      stderr: result.stderr,
    });
  } catch (e) {
    app.log.error({ err: e.message, sessionId: sess.sessionId }, 'push failed');
    return reply.code(500).send({
      error: 'push_failed',
      message: e.message,
      stdout: e.stdout || '',
      stderr: e.stderr || '',
    });
  } finally {
    sess.busy = false;
  }
});

app.get('/git/:session_id/status', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  try {
    const matrix = await IsoGit.statusMatrix({ fs, dir: sess.dir });
    const changes = matrix
      .filter(([_, head, workdir, stage]) => head !== 1 || workdir !== 1 || stage !== 1)
      .map(([path, head, workdir, stage]) => ({
        path,
        head, workdir, stage,
        status: head === 0 ? 'new' : (workdir === 0 ? 'deleted' : 'modified'),
      }));
    return reply.send({
      session_id: sess.sessionId,
      branch: sess.parsed.branch,
      changes,
      count: changes.length,
    });
  } catch (e) {
    return reply.code(500).send({ error: 'status_failed', message: e.message });
  }
});

// ─── Platform abstraction: Issues, MRs, Pipelines ──────────────────────────

app.get('/git/:session_id/issues', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  const { state = 'open', limit = 30 } = req.query || {};
  const tokens = await getTenantTokens(tid);
  // Use the first registered token for this tenant (or specified one)
  const tokenEntry = tokens.values().next().value;
  const token = tokenEntry ? decryptToken(tokenEntry.enc) : null;

  try {
    let issues = [];
    if (sess.parsed.isGitHub) {
      const headers = token ? { Authorization: `Bearer ${token}` } : {};
      const stateParam = state === 'all' ? 'all' : state;
      const res = await fetch(`https://api.github.com/repos/${sess.parsed.projectPath}/issues?state=${stateParam}&per_page=${limit}`, {
        headers: { ...headers, Accept: 'application/vnd.github+json' },
        signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) throw new Error(`GitHub API error: ${res.status}`);
      const data = await res.json();
      issues = data.map(i => ({
        number: i.number, title: i.title, state: i.state, body: i.body?.substring(0, 500),
        author: i.user?.login, created_at: i.created_at, labels: i.labels?.map(l => l.name) || [],
      }));
    } else if (sess.parsed.isGitLab) {
      const headers = token ? { 'PRIVATE-TOKEN': token } : {};
      const res = await fetch(`${sess.parsed.host}/api/v4/projects/${encodeURIComponent(sess.parsed.projectPath)}/issues?state=${state}&per_page=${limit}`, {
        headers, signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) throw new Error(`GitLab API error: ${res.status}`);
      const data = await res.json();
      issues = data.map(i => ({
        number: i.iid, title: i.title, state: i.state, body: i.description?.substring(0, 500),
        author: i.author?.username, created_at: i.created_at, labels: i.labels || [],
      }));
    } else {
      return reply.code(400).send({ error: 'unsupported_provider', message: `Issues not supported for provider: ${sess.parsed.provider}` });
    }

    return reply.send({
      session_id: sess.sessionId,
      project: sess.parsed.projectPath,
      provider: sess.parsed.provider,
      issues,
      count: issues.length,
    });
  } catch (e) {
    return reply.code(500).send({ error: 'list_issues_failed', message: e.message });
  }
});

app.post('/git/:session_id/issues', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  const { title, body, labels } = req.body || {};
  if (!title) return reply.code(400).send({ error: 'missing_title' });

  const tokens = await getTenantTokens(tid);
  const tokenEntry = tokens.values().next().value;
  if (!tokenEntry) return reply.code(400).send({ error: 'no_token', message: 'Creating issues requires a registered token' });
  const token = decryptToken(tokenEntry.enc);

  try {
    let issue;
    if (sess.parsed.isGitHub) {
      const res = await fetch(`https://api.github.com/repos/${sess.parsed.projectPath}/issues`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ title, body, labels: labels || [] }),
        signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) throw new Error(`GitHub API error: ${res.status} ${await res.text()}`);
      issue = await res.json();
      return reply.code(201).send({
        status: 'created', number: issue.number, url: issue.html_url,
        provider: 'github', project: sess.parsed.projectPath,
      });
    } else if (sess.parsed.isGitLab) {
      const res = await fetch(`${sess.parsed.host}/api/v4/projects/${encodeURIComponent(sess.parsed.projectPath)}/issues`, {
        method: 'POST',
        headers: { 'PRIVATE-TOKEN': token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ title, description: body, labels: labels || [] }),
        signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) throw new Error(`GitLab API error: ${res.status} ${await res.text()}`);
      issue = await res.json();
      return reply.code(201).send({
        status: 'created', number: issue.iid, url: issue.web_url,
        provider: 'gitlab', project: sess.parsed.projectPath,
      });
    }
    return reply.code(400).send({ error: 'unsupported_provider' });
  } catch (e) {
    return reply.code(500).send({ error: 'create_issue_failed', message: e.message });
  }
});

app.get('/git/:session_id/mrs', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  const { state = 'open', limit = 30 } = req.query || {};
  const tokens = await getTenantTokens(tid);
  const tokenEntry = tokens.values().next().value;
  const token = tokenEntry ? decryptToken(tokenEntry.enc) : null;

  try {
    let mrs = [];
    if (sess.parsed.isGitHub) {
      const headers = token ? { Authorization: `Bearer ${token}` } : {};
      const res = await fetch(`https://api.github.com/repos/${sess.parsed.projectPath}/pulls?state=${state}&per_page=${limit}`, {
        headers: { ...headers, Accept: 'application/vnd.github+json' },
        signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) throw new Error(`GitHub API error: ${res.status}`);
      const data = await res.json();
      mrs = data.map(p => ({
        number: p.number, title: p.title, state: p.state, source_branch: p.head?.ref, target_branch: p.base?.ref,
        url: p.html_url, author: p.user?.login, draft: p.draft,
      }));
    } else if (sess.parsed.isGitLab) {
      const headers = token ? { 'PRIVATE-TOKEN': token } : {};
      const res = await fetch(`${sess.parsed.host}/api/v4/projects/${encodeURIComponent(sess.parsed.projectPath)}/merge_requests?state=${state}&per_page=${limit}`, {
        headers, signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) throw new Error(`GitLab API error: ${res.status}`);
      const data = await res.json();
      mrs = data.map(m => ({
        number: m.iid, title: m.title, state: m.state, source_branch: m.source_branch, target_branch: m.target_branch,
        url: m.web_url, author: m.author?.username, draft: m.work_in_progress,
      }));
    } else {
      return reply.code(400).send({ error: 'unsupported_provider' });
    }

    return reply.send({
      session_id: sess.sessionId, project: sess.parsed.projectPath,
      provider: sess.parsed.provider, merge_requests: mrs, count: mrs.length,
    });
  } catch (e) {
    return reply.code(500).send({ error: 'list_mrs_failed', message: e.message });
  }
});

app.post('/git/:session_id/mr', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  const { source_branch, target_branch, title, description } = req.body || {};
  if (!source_branch || !target_branch || !title) {
    return reply.code(400).send({
      error: 'missing_fields',
      required: ['source_branch', 'target_branch', 'title'],
    });
  }

  const tokens = await getTenantTokens(tid);
  const tokenEntry = tokens.values().next().value;
  if (!tokenEntry) return reply.code(400).send({ error: 'no_token' });
  const token = decryptToken(tokenEntry.enc);

  try {
    if (sess.parsed.isGitHub) {
      const res = await fetch(`https://api.github.com/repos/${sess.parsed.projectPath}/pulls`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ title, body: description, head: source_branch, base: target_branch }),
        signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) throw new Error(`GitHub API error: ${res.status} ${await res.text()}`);
      const pr = await res.json();
      return reply.code(201).send({
        status: 'created', number: pr.number, url: pr.html_url,
        provider: 'github', source_branch, target_branch,
      });
    } else if (sess.parsed.isGitLab) {
      const res = await fetch(`${sess.parsed.host}/api/v4/projects/${encodeURIComponent(sess.parsed.projectPath)}/merge_requests`, {
        method: 'POST',
        headers: { 'PRIVATE-TOKEN': token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ title, description, source_branch, target_branch }),
        signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) throw new Error(`GitLab API error: ${res.status} ${await res.text()}`);
      const mr = await res.json();
      return reply.code(201).send({
        status: 'created', number: mr.iid, url: mr.web_url,
        provider: 'gitlab', source_branch, target_branch,
      });
    }
    return reply.code(400).send({ error: 'unsupported_provider' });
  } catch (e) {
    return reply.code(500).send({ error: 'create_mr_failed', message: e.message });
  }
});

app.get('/git/:session_id/pipelines', async (req, reply) => {
  const ok = await authMindKey(req, reply); if (!ok) return;
  const tid = tenantId(req);
  const sess = await getSessionForTenant(req.params.session_id, tid);
  if (!sess) return reply.code(404).send({ error: 'session_not_found' });

  const { status: statusFilter } = req.query || {};
  const tokens = await getTenantTokens(tid);
  const tokenEntry = tokens.values().next().value;
  if (!tokenEntry) return reply.code(400).send({ error: 'no_token' });
  const token = decryptToken(tokenEntry.enc);

  try {
    let pipelines = [];
    if (sess.parsed.isGitHub) {
      // GitHub Actions runs (workflow runs)
      const url = `https://api.github.com/repos/${sess.parsed.projectPath}/actions/runs${statusFilter ? `?status=${statusFilter}` : ''}`;
      const res = await fetch(url, {
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json' },
        signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) throw new Error(`GitHub API error: ${res.status}`);
      const data = await res.json();
      pipelines = (data.workflow_runs || []).slice(0, 30).map(r => ({
        id: r.id, name: r.name, status: r.status, conclusion: r.conclusion,
        branch: r.head_branch, url: r.html_url, created_at: r.created_at,
      }));
    } else if (sess.parsed.isGitLab) {
      const url = `${sess.parsed.host}/api/v4/projects/${encodeURIComponent(sess.parsed.projectPath)}/pipelines${statusFilter ? `?status=${statusFilter}` : ''}`;
      const res = await fetch(url, {
        headers: { 'PRIVATE-TOKEN': token },
        signal: AbortSignal.timeout(30000),
      });
      if (!res.ok) throw new Error(`GitLab API error: ${res.status}`);
      const data = await res.json();
      pipelines = data.slice(0, 30).map(p => ({
        id: p.id, status: p.status, ref: p.ref, sha: p.sha?.substring(0, 8),
        url: `${sess.parsed.host}/${sess.parsed.projectPath}/-/pipelines/${p.id}`,
        created_at: p.created_at,
      }));
    } else {
      return reply.code(400).send({ error: 'unsupported_provider' });
    }

    return reply.send({
      session_id: sess.sessionId, project: sess.parsed.projectPath,
      provider: sess.parsed.provider, pipelines, count: pipelines.length,
    });
  } catch (e) {
    return reply.code(500).send({ error: 'list_pipelines_failed', message: e.message });
  }
});

// ─── Standard endpoints (/health, /endpoints, /help, /) ───────────────────

app.get('/health', async () => {
  let redisOk = false;
  if (redisConnected) redisOk = true;
  return {
    status: 'ok',
    active_sessions: sessions.size,
    redis: redisOk ? 'connected' : 'disconnected',
    version: '1.2.1',
    uptime: process.uptime(),
  };
});

// Aliases for /git/ prefix (so /git/health works through nginx without prefix stripping)
// This matches how ssh-proxy and browser-proxy handle their prefixed paths
const healthHandler = async () => {
  let redisOk = false;
  if (redisConnected) redisOk = true;
  return {
    status: 'ok',
    active_sessions: sessions.size,
    redis: redisOk ? 'connected' : 'disconnected',
    version: '1.2.1',
    uptime: process.uptime(),
  };
};
app.get('/git/health', healthHandler);

const GIT_ENDPOINTS = {
  name: 'Git Proxy API',
  version: '1.2.1',
  description: 'Multi-tenant Git proxy for LLMs — GitHub/GitLab/Gitea/Bitbucket abstraction with push support. Now supports creating new repositories!',
  warning: 'ONLY the endpoints listed below exist. All other paths return 404.',
  multi_tenant: true,
  auth: 'Bearer MIND_KEY (verified against Synapse /memory/stats) OR ?key=MIND_KEY',
  standalone: 'If GIT_PROXY_API_KEY env var is set, that key also works (no Synapse required).',
  base_urls: ['https://git-proxy.schaefer.zone', 'https://synapse.schaefer.zone/git'],
  endpoints: [
    { method: 'GET',  path: '/health',                       description: 'Health check (no auth)' },
    { method: 'GET',  path: '/endpoints',                    description: 'Machine-readable endpoint list (no auth)' },
    { method: 'GET',  path: '/help',                          description: 'API documentation (?format=json|text|html, no auth)' },
    // Token management
    { method: 'POST', path: '/git/tokens',                    description: 'Register Git token (JSON: name, provider, token, username?, scope?)' },
    { method: 'GET',  path: '/git/tokens',                    description: 'List registered tokens (masked)' },
    { method: 'DEL',  path: '/git/tokens/:id',                description: 'Revoke token' },
    // Repository management
    { method: 'GET',  path: '/git/groups',                    description: 'List groups/organizations (?provider=github|gitlab|gitea, ?host=)' },
    { method: 'POST', path: '/git/repos',                     description: 'Create repository (JSON: name, group?, visibility?, description?, token_id?, initialize?)' },
    // Session management
    { method: 'POST', path: '/git/session',                   description: 'Clone repo to session (JSON: url, token_id?, branch?, depth?)' },
    { method: 'GET',  path: '/git/sessions',                  description: 'List active sessions for current tenant' },
    { method: 'DEL',  path: '/git/:session_id',               description: 'Close session (cleanup cloned repo)' },
    // Repo info
    { method: 'GET',  path: '/git/:session_id/info',          description: 'Repo info: branches, current branch, remotes' },
    { method: 'GET',  path: '/git/:session_id/files',         description: 'List files (?path= for subtree)' },
    { method: 'GET',  path: '/git/:session_id/file',          description: 'Read file (?path=src/server.js)' },
    { method: 'POST', path: '/git/:session_id/file',          description: 'Write/create file (JSON: path, content, commit_message?)' },
    { method: 'DEL',  path: '/git/:session_id/file',          description: 'Delete file (?path=)' },
    // Branches
    { method: 'GET',  path: '/git/:session_id/branches',     description: 'List branches' },
    { method: 'POST', path: '/git/:session_id/branch',       description: 'Create branch (JSON: name, from?, checkout?)' },
    { method: 'POST', path: '/git/:session_id/checkout',      description: 'Checkout branch (JSON: {branch})' },
    // Commits
    { method: 'GET',  path: '/git/:session_id/commits',       description: 'List commits (?branch=, ?limit=30)' },
    { method: 'POST', path: '/git/:session_id/commit',        description: 'Commit changes (JSON: message, files: [{path, content}])' },
    { method: 'POST', path: '/git/:session_id/push',           description: 'Push branch to remote (JSON: branch?, token_id?, force?)' },
    { method: 'GET',  path: '/git/:session_id/status',         description: 'Working tree status (uncommitted changes)' },
    // Platform abstraction
    { method: 'GET',  path: '/git/:session_id/issues',        description: 'List issues (?state=open|closed|all, ?limit=30)' },
    { method: 'POST', path: '/git/:session_id/issues',        description: 'Create issue (JSON: title, body?, labels?)' },
    { method: 'GET',  path: '/git/:session_id/mrs',            description: 'List merge/pull requests (?state=open|closed|all)' },
    { method: 'POST', path: '/git/:session_id/mr',             description: 'Create MR/PR (JSON: source_branch, target_branch, title, description?)' },
    { method: 'GET',  path: '/git/:session_id/pipelines',     description: 'List CI pipelines (?status=running|success|failed)' },
  ],
};

app.get('/endpoints', async (req, reply) => {
  if (req.query?.format === 'text') {
    const lines = ['# Git Proxy API v1.1.0 — Valid Endpoints', '',
      'Auth: Authorization: Bearer YOUR_MIND_KEY OR ?key=YOUR_MIND_KEY',
      'Standalone: If GIT_PROXY_API_KEY env var is set, that key also works (no Synapse required).', '',
      'Multi-tenant: Sessions and tokens are isolated per Mind-Key.', '',
      `Base URLs: ${GIT_ENDPOINTS.base_urls.join(' or ')}`, ''];
    for (const ep of GIT_ENDPOINTS.endpoints)
      lines.push(`  ${ep.method.padEnd(7)} ${ep.path.padEnd(40)} ${ep.description}`);
    return reply.type('text/plain').send(lines.join('\n'));
  }
  return reply.send(GIT_ENDPOINTS);
});

app.get('/help', async (req, reply) => {
  if (req.query?.format === 'json') return reply.send(GIT_ENDPOINTS);
  if (req.query?.format === 'text') {
    const lines = ['# Git Proxy API v1.1.0', '',
      GIT_ENDPOINTS.description, '',
      `Auth: ${GIT_ENDPOINTS.auth}`, '',
      'Endpoints:'];
    for (const ep of GIT_ENDPOINTS.endpoints)
      lines.push(`  ${ep.method.padEnd(7)} ${ep.path.padEnd(40)} ${ep.description}`);
    return reply.type('text/plain').send(lines.join('\n'));
  }
  // HTML
  const rows = GIT_ENDPOINTS.endpoints.map(ep =>
    `<tr><td><span class="method ${ep.method}">${ep.method}</span></td><td><code>${ep.path}</code></td><td>${ep.description}</td></tr>`
  ).join('\n');
  reply.type('text/html').send(`<!doctype html><html><head><title>Git Proxy API</title>
<style>
body { background:#0a0c10; color:#e6e9ef; font:14px/1.6 -apple-system,BlinkMacSystemFont,sans-serif; padding:40px; max-width:1100px; margin:0 auto; }
h1 { color:#58a6ff; border-bottom:1px solid #30363d; padding-bottom:10px; }
h2 { color:#f0883e; margin-top:40px; }
table { border-collapse:collapse; width:100%; }
td,th { padding:8px 12px; text-align:left; border-bottom:1px solid #21262d; }
td code, pre { background:#161b22; padding:2px 6px; border-radius:3px; font-family:monospace; }
.method { padding:2px 8px; border-radius:3px; font-weight:600; font-size:12px; }
.GET { background:#1f6f3c; color:white; }
.POST { background:#1f6feb; color:white; }
.DEL { background:#da3633; color:white; }
pre { padding:16px; overflow-x:auto; }
.note { background:#161b22; padding:16px; border-radius:6px; border-left:4px solid #f0883e; margin:20px 0; }
</style></head><body>
<h1>🔧 Git Proxy API</h1>
<p>Multi-tenant Git proxy for LLMs — GitHub/GitLab/Gitea/Bitbucket abstraction with push support. Now supports creating new repositories!</p>

<div class="note">
<strong>Auth:</strong> Bearer MIND_KEY (verified against Synapse /memory/stats)<br>
<strong>Standalone:</strong> If GIT_PROXY_API_KEY env var is set, that key also works (no Synapse required).<br>
<strong>Multi-tenant:</strong> Sessions and tokens are isolated per Mind-Key.
</div>

<h2>Quick Start</h2>
<pre>curl -X POST -H "Authorization: Bearer MIND_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"name":"github-pat","provider":"github","token":"ghp_xxx"}' \\
  https://git-proxy.schaefer.zone/git/tokens

curl -X POST -H "Authorization: Bearer MIND_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"url":"https://github.com/schaefer-services/synapse","token_id":"tok_abc"}' \\
  https://git-proxy.schaefer.zone/git/session

# Create a new repository
curl -X POST -H "Authorization: Bearer MIND_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"name":"my-new-repo","group":"schaefer-services","visibility":"private","initialize":true}' \\
  https://git-proxy.schaefer.zone/git/repos

# List available groups/organizations
curl -H "Authorization: Bearer MIND_KEY" \\
  https://git-proxy.schaefer.zone/git/groups

# Edit a file
curl -X POST -H "Authorization: Bearer MIND_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"path":"README.md","content":"# Updated","commit_message":"Update README"}' \\
  https://git-proxy.schaefer.zone/git/SESSION_ID/file

# Push to remote
curl -X POST -H "Authorization: Bearer MIND_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"branch":"main"}' \\
  https://git-proxy.schaefer.zone/git/SESSION_ID/push</pre>

<h2>Endpoints</h2>
<table>
<thead><tr><th>Method</th><th>Path</th><th>Description</th></tr></thead>
<tbody>
${rows}
</tbody>
</table>
</body></html>`);
});

app.get('/', async (_req, reply) => {
  reply.type('text/html').send(`<!doctype html><html><head><title>Git Proxy</title></head>
<body style="background:#0a0c10;color:#e6e9ef;font:15px/1.6 monospace;padding:40px">
<h1>🔧 Git Proxy</h1>
<p>Git operations for LLMs. Clone, edit, commit, push, create repos — GitHub, GitLab, Gitea, Bitbucket.</p>
<h2>Quick Start</h2>
<pre>curl -X POST -H "Authorization: Bearer MIND_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"name":"github-pat","provider":"github","token":"ghp_xxx"}' \\
  https://git-proxy.schaefer.zone/git/tokens

curl -X POST -H "Authorization: Bearer MIND_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"url":"https://github.com/schaefer-services/synapse","token_id":"tok_abc"}' \\
  https://git-proxy.schaefer.zone/git/session

# Create a new repo
curl -X POST -H "Authorization: Bearer MIND_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"name":"my-new-repo","group":"schaefer-services","visibility":"private"}' \\
  https://git-proxy.schaefer.zone/git/repos

# List groups
curl -H "Authorization: Bearer MIND_KEY" \\
  https://git-proxy.schaefer.zone/git/groups

curl -X POST -H "Authorization: Bearer MIND_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"path":"README.md","content":"# Updated","commit_message":"Update README"}' \\
  https://git-proxy.schaefer.zone/git/SESSION_ID/file

curl -X POST -H "Authorization: Bearer MIND_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"branch":"main"}' \\
  https://git-proxy.schaefer.zone/git/SESSION_ID/push</pre>
<p><a href="/help">Full Documentation</a> | <a href="/endpoints">Endpoints (JSON)</a> | <a href="/endpoints?format=text">Endpoints (Text)</a></p>
</body></html>`);
});

// ─── Aliases for /git/ prefix (so /git/endpoints, /git/help, /git/ work via nginx without prefix stripping) ─

app.get('/git/endpoints', async (req, reply) => {
  if (req.query?.format === 'text') {
    const lines = ['# Git Proxy API v1.1.0 — Valid Endpoints', '',
      'Auth: Authorization: Bearer YOUR_MIND_KEY OR ?key=YOUR_MIND_KEY',
      'Standalone: If GIT_PROXY_API_KEY env var is set, that key also works (no Synapse required).', '',
      'Multi-tenant: Sessions and tokens are isolated per Mind-Key.', '',
      `Base URLs: ${GIT_ENDPOINTS.base_urls.join(' or ')}`, ''];
    for (const ep of GIT_ENDPOINTS.endpoints)
      lines.push(`  ${ep.method.padEnd(7)} ${ep.path.padEnd(40)} ${ep.description}`);
    return reply.type('text/plain').send(lines.join('\n'));
  }
  return reply.send(GIT_ENDPOINTS);
});

app.get('/git/help', async (req, reply) => {
  // Reuse the /help handler logic
  req.query = req.query || {};
  if (req.query.format === 'json') return reply.send(GIT_ENDPOINTS);
  // For HTML/text, redirect to /help
  return reply.redirect(`/help${req.query.format ? `?format=${req.query.format}` : ''}`);
});

app.get('/git', async (_req, reply) => {
  // Redirect /git (no trailing slash) to / (landing page)
  return reply.redirect('/');
});

// ─── 404 handler (helpful error) ───────────────────────────────────────────

app.setNotFoundHandler((req, reply) => {
  reply.code(404).send({
    error: 'not_found',
    path: req.url,
    hint: 'GET /endpoints for valid endpoints, GET /help for documentation',
  });
});

// ─── Error handler ─────────────────────────────────────────────────────────

app.setErrorHandler((err, req, reply) => {
  app.log.error({ err: err.message, url: req.url }, 'request failed');
  reply.code(err.statusCode || 500).send({
    error: err.code || 'internal_error',
    message: err.message,
  });
});

// ─── Start ────────────────────────────────────────────────────────────────

async function start() {
  await initRedis();
  app.listen({ host: HOST, port: PORT }).then(() => {
    app.log.info(`🔧 Git Proxy API listening on ${HOST}:${PORT}`);
    app.log.info(`   Synapse URL: ${SYNAPSE_URL}`);
    app.log.info(`   Redis: ${redisConnected ? 'connected' : 'in-memory only'}`);
    app.log.info(`   Token encryption: ${TOKEN_ENCRYPTION_KEY ? 'enabled (AES-256-GCM)' : 'DISABLED (UNSAFE in production!)'}`);
  }).catch(err => {
    app.log.error({ err }, 'failed to start');
    process.exit(1);
  });
}

start();
