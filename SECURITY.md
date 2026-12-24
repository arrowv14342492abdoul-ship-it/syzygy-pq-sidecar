# Security Policy

## Supported Versions

`@syzygy-pqc/pq-sidecar` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.0.x` | Yes | Production release — TLS 1.3 Post-Quantum sidecar proxy (`X25519MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`), FIPS 204 `ML-DSA-87` attestation headers, Helm & MutatingWebhook generators, CycloneDX 1.6 CBOM |
| `< 1.0` | No | Upgrade to `1.0.0` or later |

## Cryptographic & Supply-Chain Guarantees

1. **Minimal Zero-Native-Build Dependency Surface**: Uses Node.js 22+ built-in OpenSSL 3.5+ (`node:tls`, `node:https`, `node:http`, `node:crypto`) plus `@noble/post-quantum` (audited pure-JS FIPS 204 `ML-DSA-87`). No C/C++ native addon compilation is required at install time.
2. **Real Wire-Level Post-Quantum Key Exchange**: Negotiates genuine TLS 1.3 FIPS 203 ML-KEM groups (`X25519MLKEM768` IANA `0x11ec`, `SecP384r1MLKEM1024` IANA `0x11ed`, `MLKEM1024` IANA `0x0202`) via OpenSSL 3.5+ with strict TLS 1.3 minimum protocol enforcement (`minVersion: 'TLSv1.3'`).
3. **Cryptographically Attested Hop Headers**: Every proxied request and response carries an `X-Syzygy-Mesh-PQ` header signed with FIPS 204 `ML-DSA-87` (4,627-byte signature) binding workload identity, negotiated TLS group, cipher suite, and timestamp.
4. **Zero Private-Key Telemetry & Ephemeral Safe Defaults**: Ephemeral keys stay strictly inside process memory; no private keys or plaintext traffic are transmitted outside the local proxy boundary.
5. **Non-Root Hardened Container & Helm Defaults**: Both the bundled `Dockerfile` and Helm chart enforce `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and `capabilities.drop: ["ALL"]`.

## Reporting a Vulnerability

If you discover a TLS downgrade vector, FIPS 204 `ML-DSA-87` attestation verification bypass, HTTP request smuggling issue, or Kubernetes RBAC/webhook flaw:

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syzygy-pq-sidecar/security/advisories/new`
3. Include:
   - Affected `@syzygy-pqc/pq-sidecar` version, Node.js version, and OpenSSL version (`process.versions.openssl`)
   - Minimal reproduction steps or TLS ClientHello/ServerHello capture (never include production private keys or customer data)
4. We aim to acknowledge critical vulnerability reports within **48 hours** and publish a verified fix with regression tests within **7 days**.
