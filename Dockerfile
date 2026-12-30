# syntax=docker/dockerfile:1.7
FROM node:22-alpine

LABEL org.opencontainers.image.title="SYZYGY PQ-Sidecar" \
      org.opencontainers.image.description="Wire-Verified Transparent TLS 1.3 Post-Quantum Sidecar Proxy (HTTP + Raw TCP, X25519MLKEM768 / MLKEM1024 + FIPS 204 ML-DSA-87 Attestation)" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="Syzygy Holdings B.V. / Syzygy Defense, Inc."

WORKDIR /app

COPY package.json yarn.lock ./
RUN corepack enable && yarn install --frozen-lockfile --production || yarn install --production

COPY bin/ ./bin/
COPY src/ ./src/
COPY LICENSE NOTICE README.md SECURITY.md ./

RUN addgroup -S syzygy -g 10001 && \
    adduser -S syzygy -u 10001 -G syzygy && \
    chown -R syzygy:syzygy /app

USER 10001:10001

ENV NODE_ENV=production \
    SYZYGY_PQ_LISTEN_HOST=0.0.0.0 \
    SYZYGY_PQ_LISTEN_PORT=8443 \
    SYZYGY_PQ_HEALTH_PORT=8081 \
    SYZYGY_PQ_UPSTREAM_URL=http://127.0.0.1:8080 \
    SYZYGY_PQ_GROUP=X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024 \
    SYZYGY_PQ_BLOCK_CLASSICAL=true \
    SYZYGY_PQ_MTLS=false

EXPOSE 8443 8081

# Dedicated non-mTLS HTTP health port prevents Kubelet / Docker HEALTHCHECK failure when SYZYGY_PQ_MTLS=true!
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "import('node:http').then(h => { const req = h.get({ host: '127.0.0.1', port: Number(process.env.SYZYGY_PQ_HEALTH_PORT || 8081), path: '/_syzygy/healthz' }, r => process.exit(r.statusCode === 200 ? 0 : 1)); req.on('error', () => process.exit(1)); });"

ENTRYPOINT ["node", "/app/bin/pq-sidecar.mjs"]
CMD ["proxy"]
