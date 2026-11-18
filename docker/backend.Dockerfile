# Backend API and Celery worker image.
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
# Optional: trust an extra CA during build (e.g. a corporate TLS-inspecting proxy). Put it at docker/extra-ca.crt.
COPY docker/extra-ca.crt* /usr/local/share/ca-certificates/
RUN if [ -f /usr/local/share/ca-certificates/extra-ca.crt ]; then \
      cat /usr/local/share/ca-certificates/extra-ca.crt >> /etc/ssl/certs/ca-certificates.crt; fi
ENV PIP_CERT=/etc/ssl/certs/ca-certificates.crt REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
RUN groupadd -r app && useradd -r -g app -d /app -s /usr/sbin/nologin app
WORKDIR /app
COPY backend/requirements.txt backend/requirements-browser.txt ./
RUN pip install -r requirements.txt

FROM base AS api
COPY backend/ ./
RUN mkdir -p /data/reports /data/screenshots && chown -R app:app /data
USER app
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*' --workers 2"]

FROM base AS worker
# Headless Chromium for the optional browser_inspection method (owner-authorized scopes only).
ARG INSTALL_BROWSER=true
RUN if [ "$INSTALL_BROWSER" = "true" ]; then sed -i "s|http://deb.debian.org|https://deb.debian.org|g" /etc/apt/sources.list.d/debian.sources && \
      apt-get update && apt-get install -y --no-install-recommends libatomic1 && \
      pip install -r requirements-browser.txt && \
      PLAYWRIGHT_BROWSERS_PATH=/ms-playwright playwright install --with-deps chromium && chmod -R a+rx /ms-playwright; fi
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
COPY backend/ ./
RUN mkdir -p /data/reports /data/screenshots && chown -R app:app /data
USER app
CMD ["celery", "-A", "app.workers.celery_app", "worker", "--loglevel=INFO", "--concurrency=2"]
