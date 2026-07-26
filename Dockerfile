# Git Proxy API — Multi-tenant Git Proxy for LLMs
# Same auth pattern as ssh-proxy & browser-proxy: Mind-Key via Synapse

FROM node:22-slim

# git is REQUIRED for native git operations (clone, push with credentials)
# isomorphic-git handles most ops in-memory but push to remote uses native git
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package.json ./
RUN npm install --production

COPY server.js ./
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Healthcheck — Git Proxy /health endpoint (no auth required)
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||13200)+'/health').then(r=>r.ok?process.exit(0):process.exit(1)).catch(()=>process.exit(1))"

# Runtime env vars:
#   PORT                    — HTTP port (default 13200)
#   SYNAPSE_URL             — Synapse API base URL for Mind-Key verification
#                             (default: http://memory-api:12800)
#   REDIS_URL               — Redis URL for sessions/tokens cache
#                             (default: redis://redis:6379, or 'none' to disable)
#   GIT_PROXY_API_KEY       — optional standalone API key (bypasses Synapse auth
#                             like browser-proxy's BROWSER_PROXY_API_KEY)
#   TOKEN_ENCRYPTION_KEY    — 32-byte hex key for encrypting stored tokens
#                             (if unset, tokens are stored unencrypted — DEV ONLY)
#   MAX_SESSIONS_PER_TENANT — per-tenant session cap (default 5)
#   MAX_SESSIONS_GLOBAL     — server-wide session cap (default 50)
#   SESSION_TTL_MS          — idle session TTL in ms (default 86400000 = 24h)
#   MAX_REPO_SIZE_MB        — repo size cap (default 50)
#   ALLOWED_GIT_HOSTS      — comma-separated allow-list (default: allow all
#                             public git hosts; private IPs always blocked)
#   LOG_LEVEL               — pino log level (default info)

EXPOSE 13200

ENTRYPOINT ["/entrypoint.sh"]
CMD []
