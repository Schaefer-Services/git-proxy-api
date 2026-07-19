#!/bin/sh
set -e

# Default config
export PORT="${PORT:-13200}"
export SYNAPSE_URL="${SYNAPSE_URL:-http://memory-api:12800}"
export REDIS_URL="${REDIS_URL:-redis://redis:6379}"
export LOG_LEVEL="${LOG_LEVEL:-info}"

# Warn if TOKEN_ENCRYPTION_KEY is missing in production
if [ "$NODE_ENV" = "production" ] && [ -z "$TOKEN_ENCRYPTION_KEY" ]; then
  echo "WARNING: TOKEN_ENCRYPTION_KEY not set. Tokens will be stored UNENCRYPTED in Redis."
  echo "         Set TOKEN_ENCRYPTION_KEY to a 32-byte hex key (64 hex chars) for production."
fi

# Start the server
exec node server.js
