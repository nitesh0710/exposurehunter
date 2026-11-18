# Deployment (self-hosted Linux)

## 1. Prepare

- A Linux server with Docker Engine and the Compose plugin (2 vCPU / 4 GB RAM is enough for small teams).
- A DNS name for the UI, e.g. `exposurehunter.example.com`.

```bash
git clone <your copy> /opt/exposurehunter && cd /opt/exposurehunter
bash scripts/generate-secrets.sh
nano .env    # set BOOTSTRAP_ADMIN_EMAIL; optionally SMTP_*; keep ENVIRONMENT=production and COOKIE_SECURE=true
docker compose up -d --build
docker compose ps
```

nginx listens on `127.0.0.1:8080` by default (`HTTP_BIND`/`HTTP_PORT`). Put a TLS-terminating reverse
proxy in front. With Caddy:

```
exposurehunter.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Or with host nginx and certbot:

```nginx
server {
  listen 443 ssl http2;
  server_name exposurehunter.example.com;
  ssl_certificate     /etc/letsencrypt/live/exposurehunter.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/exposurehunter.example.com/privkey.pem;
  add_header Strict-Transport-Security "max-age=31536000" always;
  location / { proxy_pass http://127.0.0.1:8080; proxy_set_header Host $host; proxy_set_header X-Forwarded-Proto https; }
}
```

After the first login, change the admin password in **Settings → Account** and remove
`BOOTSTRAP_ADMIN_PASSWORD` from `.env`.

## 2. Services

| Service | Role | Networks |
| --- | --- | --- |
| postgres | Database | data (internal) |
| redis | Celery broker, rate limits | data (internal) |
| backend | FastAPI; runs migrations on start | data, web |
| worker | Celery worker = the scanner (Playwright included) | data, egress |
| beat | Schedules monitoring and authorization expiry | data |
| frontend | Next.js | web |
| nginx | Single origin for UI and `/api`, rate limits, security headers | web |

Set `INSTALL_BROWSER=false` (build arg on the worker) to build without Chromium if you will never use
browser inspection.

## 3. Operations

- **Logs:** `docker compose logs -f backend worker`
- **Upgrade:** `git pull && docker compose up -d --build` (migrations run automatically).
- **Backups:** `docker compose exec postgres pg_dump -U exposurehunter exposurehunter > backup.sql`, plus the
  `appdata` volume (reports, screenshots). Back up `.env` separately and securely: without
  `ENCRYPTION_KEY`, encrypted metadata cannot be read; without `SECRET_KEY`, fingerprints no longer
  match old findings.
- **Scaling:** raise worker concurrency (`--concurrency`) or run more worker replicas. Per-domain pacing is
  shared through Redis.

## 4. Network egress

Only the worker needs outbound internet access (ports 80/443 to the domains you scan). The scanner does
**not** use HTTP proxies by design (a proxy would defeat destination-IP checks). If your network
requires a proxy for outbound web traffic, allow direct egress for the worker container instead. If a
corporate TLS-inspecting device sits in the path, mount its CA and set `SCANNER_CA_BUNDLE` to its path in
the container.

Build-time proxies (for pulling packages while building images) can be set with `BUILD_HTTP_PROXY`,
`BUILD_HTTPS_PROXY` and an extra CA file at `docker/extra-ca.crt`. These are never used at runtime.

## 5. Windows

Use Docker Desktop with the WSL2 backend and run the same commands from a WSL shell or PowerShell
(`scripts/generate-secrets.sh` needs bash: run it from WSL or Git Bash, or copy `.env.example` to `.env`
and fill it in by hand).
