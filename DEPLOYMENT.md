# Deployment Guide

## Prerequisites

- Docker Swarm cluster (already set up at `schaefer-services`)
- NFS-mounted storage at `/mnt/storage/docker-volumes/`
- Redis service running in the Swarm (shared with `browser-proxy-api`)
- Synapse service running (for Mind-Key verification)
- Traefik/Nginx ingress (already configured)
- SSL certificates for `git-proxy.schaefer.zone`

## First-time Setup

### 1. Generate Token Encryption Key

```bash
openssl rand -hex 32
# Output: e.g. a1b2c3d4e5f6...
```

Save this in a Docker Secret or as an environment variable on the Swarm:

```bash
echo "a1b2c3d4e5f6..." | docker secret create git_proxy_token_key -
```

### 2. Add Service to Stack File

Edit `/mnt/rackstationms/projects/docker-swarm_files/cl01.schaefer.zone/stack-file_schaefer.yml`:

```yaml
git-proxy:
  image: registry.gitlab.com/schaefer-services/git-proxy-api:latest
  environment:
    PORT: 13200
    SYNAPSE_URL: http://memory-api:12800
    REDIS_URL: redis://redis:6379
    TOKEN_ENCRYPTION_KEY: "${GIT_PROXY_TOKEN_KEY}"
    LOG_LEVEL: info
  ports:
    - target: 13200
      published: 13200
      protocol: tcp
      mode: ingress
  volumes:
    - "/mnt/storage/docker-volumes/git-proxy:/app/data:rw"
  healthcheck:
    test: ["CMD-SHELL", "node -e \"fetch('http://localhost:'+process.env.PORT+'/health').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))\""]
    interval: 30s
    timeout: 10s
    retries: 3
    start_period: 30s
  deploy:
    mode: global
    restart_policy:
      condition: any
      delay: 5s
      max_attempts: 10
  networks:
    - synapse-net
```

### 3. Configure nginx

Create `/etc/nginx/sites-enabled/git-proxy.schaefer.zone`:

```nginx
server {
    listen 443 ssl http2;
    server_name git-proxy.schaefer.zone;

    ssl_certificate /etc/letsencrypt/live/git-proxy.schaefer.zone/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/git-proxy.schaefer.zone/privkey.pem;
    include /etc/letsencrypt/options-ssl-nginx.conf;
    ssl_dhparam /etc/letsencrypt/ssl-dhparams.pem;

    # Security headers
    add_header X-Frame-Options DENY always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Content-Type-Options "nosniff" always;

    location / {
        proxy_pass http://127.0.0.1:13200;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_connect_timeout 5s;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
}

server {
    if ($host = git-proxy.schaefer.zone) {
        return 301 https://$host$request_uri;
    }
    listen 80;
    listen [::]:80;
    server_name git-proxy.schaefer.zone;
    return 404;
}
```

Add to existing `synapse.schaefer.zone` config (for `/git/*` path prefix):

```nginx
location /git/ {
    proxy_pass http://127.0.0.1:13200;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_connect_timeout 5s;
    proxy_read_timeout 300s;
    proxy_send_timeout 300s;
}
```

### 4. SSL Certificates via Certbot

```bash
# Get new cert for git-proxy.schaefer.zone
sudo certbot certonly --nginx -d git-proxy.schaefer.zone

# Also fix the Sub-Sub-Domain issue for existing proxies:
# ssh-proxy.schaefer.zone (cleaner than ssh.proxy.schaefer.zone)
sudo certbot certonly --nginx -d ssh-proxy.schaefer.zone

# browser-proxy.schaefer.zone (cleaner than browser.proxy.schaefer.zone)
sudo certbot certonly --nginx -d browser-proxy.schaefer.zone
```

### 5. Deploy

```bash
# Deploy the updated stack
docker stack deploy -c /mnt/rackstationms/projects/docker-swarm_files/cl01.schaefer.zone/stack-file_schaefer.yml --prune schaefer

# Wait for service to be ready
watch -n 2 'docker service ls --filter name=schaefer_git-proxy'
```

### 6. Verify

```bash
# Health check
curl https://git-proxy.schaefer.zone/health

# Endpoints list
curl https://git-proxy.schaefer.zone/endpoints

# Help page (open in browser)
open https://git-proxy.schaefer.zone/help
```

## Upgrading

```bash
# Pull latest image
docker service update --image registry.gitlab.com/schaefer-services/git-proxy-api:latest schaefer_git-proxy

# Or redeploy whole stack
docker stack deploy -c stack-file_schaefer.yml --prune schaefer
```

## Troubleshooting

### Service won't start
```bash
# Check logs
docker service logs schaefer_git-proxy --tail 50

# Check container status
docker service ps schaefer_git-proxy --no-trunc

# Common issues:
# - TOKEN_ENCRYPTION_KEY not set (warning, but works)
# - Redis not reachable (check schaefer_redis service)
# - Synapse not reachable (check schaefer_memory-api service)
```

### Push fails
```bash
# Check if git binary is in the image
docker exec -it $(docker ps -q --filter name=git-proxy) git --version

# Test push manually
docker exec -it $(docker ps -q --filter name=git-proxy) \
  git clone https://x-access-token:TOKEN@github.com/owner/repo.git /tmp/test
cd /tmp/test
echo "test" > test.txt
git add . && git commit -m "test" && git push
```

### Token storage issues
```bash
# Check Redis
docker exec -it $(docker ps -q --filter name=redis) redis-cli KEYS 'tokens:*'
docker exec -it $(docker ps -q --filter name=redis) redis-cli GET tokens:mindkey:abc...
```

## Monitoring

- Health endpoint: `https://git-proxy.schaefer.zone/health`
- Logs: `docker service logs schaefer_git-proxy -f`
- Stats: `docker service ps schaefer_git-proxy`

## Backup

Tokens are stored in Redis. To back up:

```bash
# Export Redis dump
docker exec $(docker ps -q --filter name=redis) redis-cli SAVE
docker cp $(docker ps -q --filter name=redis):/data/dump.rdb /backup/redis-$(date +%F).rdb
```

**Important:** Without `TOKEN_ENCRYPTION_KEY`, restoring Redis on a new server with a different key will make all tokens unreadable.
