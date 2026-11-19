FROM node:22-alpine AS deps
WORKDIR /app
# Behind a corporate TLS-inspecting proxy at BUILD time? Put the proxy CA at docker/extra-ca.crt and
# uncomment the next two lines so npm trusts it:
#   COPY docker/extra-ca.crt /tmp/extra-ca.crt
#   ENV NODE_EXTRA_CA_CERTS=/tmp/extra-ca.crt
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM node:22-alpine AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY frontend/ ./
RUN npm run build

FROM node:22-alpine AS run
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
RUN addgroup -S app && adduser -S app -G app
COPY --from=build --chown=app:app /app/.next/standalone ./
COPY --from=build --chown=app:app /app/.next/static ./.next/static
COPY --from=build --chown=app:app /app/public ./public
USER app
EXPOSE 3000
CMD ["node", "server.js"]
