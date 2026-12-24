# syntax=docker/dockerfile:1.7
FROM node:22-alpine

LABEL org.opencontainers.image.title="SYZYGY PQ-Sidecar" \
      org.opencontainers.image.description="Transparent TLS 1.3 Post-Quantum Sidecar Reverse Proxy (X25519MLKEM768 / MLKEM1024 + FIPS 204 ML-DSA-87 Attestation)" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="Syzygy Holdings B.V. / Syzygy Defense, Inc."

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund

COPY bin/ ./bin/
COPY src/ ./src/
COPY LICENSE README.md SECURITY.md ./

RUN addgroup -S syzygy -g 10001 && \
    adduser -S syzygy -u 10001 -G syzygy && \
    chown -R syzygy:syzygy /app

USER 10001:10001

ENV NODE_ENV=production \
    SYZYGY_PQ_LISTEN_HOST=0.0.0.0 \
    SYZYGY_PQ_LISTEN_PORT=8443 \
    SYZYGY_PQ_UPSTREAM_URL=http://127.0.0.1:8080 \
    SYZYGY_PQ_GROUP=X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:X25519:P-256 \
    SYZYGY_PQ_MTLS=false

EXPOSE 8443

HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "import('node:https').then(h => { const req = h.get({ host: '127.0.0.1', port: Number(process.env.SYZYGY_PQ_LISTEN_PORT || 8443), path: '/_syzygy/healthz', rejectUnauthorized: false }, r => process.exit(r.statusCode === 200 ? 0 : 1)); req.on('error', () => process.exit(1)); });"

ENTRYPOINT ["node", "/app/bin/pq-sidecar.mjs"]
CMD ["proxy"]
