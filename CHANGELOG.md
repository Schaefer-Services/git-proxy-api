# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-07-19

### Added
- Initial release
- Multi-provider support: GitHub, GitLab, Gitea, Bitbucket, generic git URLs
- Token management: register, list, revoke (AES-256-GCM encrypted at rest)
- Session management: clone, list, close (with 24h idle TTL)
- Repository operations: list files, read/write/delete files, branches
- Commit operations: single file, multi-file, working tree status
- Push to remote: native git binary for robust auth handling
- Platform abstraction: issues, merge/pull requests, pipelines (GitHub/GitLab)
- Standard endpoints: /health, /endpoints, /help (matches ssh-proxy & browser-proxy conventions)
- Mind-Key auth verified against Synapse /memory/stats (60s Redis cache)
- Standalone API key mode (GIT_PROXY_API_KEY env var, bypasses Synapse)
- Multi-tenant isolation via sha256(mindKey)
- SSRF protection: private IPs always blocked, host allow-list enforced
- Docker Swarm deployment via shared schaefer stack
- Multi-arch images (amd64 + arm64) for Raspberry Pi support
