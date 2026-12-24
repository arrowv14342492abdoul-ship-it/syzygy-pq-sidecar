# `@syzygy-pqc/pq-sidecar`

**Apache-2.0 Drop-In Transparent TLS 1.3 Post-Quantum Sidecar Proxy (`X25519MLKEM768` / `SecP384r1MLKEM1024` / `MLKEM1024` + FIPS 204 `ML-DSA-87` Attestation Headers)** — eliminating the **Dec 2026 Istio/Envoy BoringSSL FIPS PQC Blocker**, closing the **Edge-vs-Origin PQ Illusion**, and unlocking **Jan 1, 2027 CNSA 2.0** readiness with zero application code changes.

Built by **Syzygy Holdings B.V.** (Standalone EU Entity · Netherlands) & **Syzygy Defense, Inc.** (Standalone US Entity).

---

## Why Drop-In PQ Sidecars Solve the Dec 2026 Mesh Blocker

Cloudflare and edge CDNs now negotiate `X25519MLKEM768` on public edges, creating a dangerous **Edge-vs-Origin PQ Illusion**: once traffic crosses into Istio/Envoy FIPS (`BoringSSL FIPS 140-3`), NGINX ingress, legacy Java/Spring services, or database gateways, east-west hops fall back to classical ECDHE/RSA.

`@syzygy-pqc/pq-sidecar` runs beside any pod or container as a lightweight, zero-native-build transparent TLS 1.3 Post-Quantum sidecar:

- **Real Wire-Level FIPS 203 ML-KEM TLS 1.3**: Uses Node.js 22+ / OpenSSL 3.5+ native `X25519MLKEM768` (IANA `0x11ec`), `SecP384r1MLKEM1024` (IANA `0x11ed`), and `MLKEM1024` (IANA `0x0202`) with strict `minVersion: 'TLSv1.3'`.
- **FIPS 204 `ML-DSA-87` Hop Attestation**: Attaches cryptographically verifiable `X-Syzygy-Mesh-PQ` headers (`4,627`-byte ML-DSA-87 signature) to every proxied request and response.
- **Kubernetes Native**: Includes a production `Dockerfile`, Helm v2 chart (`helm/`), `MutatingWebhookConfiguration` generator, and **CycloneDX 1.6 CBOM** exporter.

---

## Quick Start

```bash
# Install
yarn add @syzygy-pqc/pq-sidecar

# Execute live loopback TLS 1.3 X25519MLKEM768 + HTTP proxy + ML-DSA-87 selftest
node bin/pq-sidecar.mjs selftest

# Test CNSA 2.0 Category 5 MLKEM1024 mode
node bin/pq-sidecar.mjs selftest --group=MLKEM1024 --mtls

# Generate Kubernetes sidecar Deployment + Service YAML
node bin/pq-sidecar.mjs helm --workload=payments-api --mesh=istio-envoy-fips --group=X25519MLKEM768

# Export CycloneDX 1.6 CBOM JSON
node bin/pq-sidecar.mjs cbom --workload=payments-api --group=ML-KEM-1024
```

### Programmatic Usage (ESM)

```js
import {
  startPqSidecarProxy,
  runLiveLoopbackPqHandshakeTest,
  generateKubernetesSidecarManifest,
  generateMutatingWebhookConfig,
  generateCycloneDxCbom,
} from '@syzygy-pqc/pq-sidecar';

const sidecar = await startPqSidecarProxy({
  host: '0.0.0.0',
  port: 8443,
  workloadName: 'payments-api',
  upstreamUrl: 'http://127.0.0.1:8080',
  ecdhCurve: 'X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:X25519:P-256',
  enableMtls: true,
});
```

---

## License

Apache License 2.0
