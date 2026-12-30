# Security Policy

## Supported Versions

`@syzygy-pqc/pq-sidecar` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Independent Standalone US Entity)**.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.1.x` | Yes | Hardened production release — server-side wire-verified TLS 1.3 ML-KEM inspection, fail-closed `blockClassicalDowngrade`, dedicated non-mTLS health port, raw TCP mode, strict upstream TLS verification, TTL + replay-cached `ML-DSA-87` headers |
| `< 1.1` | No | Upgrade to `1.1.0` or later |

## Cryptographic & Supply-Chain Guarantees

1. **Audited Single Runtime Dependency**: Uses Node.js 22+ OpenSSL 3.5+ built-ins (`node:tls`, `node:https`, `node:http`, `node:net`, `node:crypto`) plus **1 runtime dependency**: `@noble/post-quantum` (pure-JS FIPS 204 `ML-DSA-87`). No native C/C++ addons required.
2. **Server-Side Wire-Verified PQ Negotiation**: Parses the actual RFC 8446 `ServerHello` `key_share` group on every connection before signing `X-Syzygy-Mesh-PQ`. Classical downgrades are accurately recorded as `postQuantum: false, cnsa2Ready: false` (or rejected outright when `blockClassicalDowngrade: true`).
3. **Strict Upstream TLS & Replay Protection**: Upstream `https://` connections enforce `rejectUnauthorized: true` by default; `X-Syzygy-Mesh-PQ` tokens carry `128-bit` nonces and `iat`/`exp` TTL bounds checked against a bounded replay cache.
4. **Separate Health Port & Non-Root Defaults**: `/_syzygy/healthz` runs on a dedicated non-mTLS port (`8081`) without expensive signing operations, preventing both Kubelet mTLS crash-loops and unauthenticated signing-oracle CPU DoS.

## Reporting a Vulnerability

Submit private reports via GitHub Security Advisories at `https://github.com/arrowv14342492abdoul-ship-it/syzygy-pq-sidecar/security/advisories/new` or `security@syzygy-pqc.eu`.
