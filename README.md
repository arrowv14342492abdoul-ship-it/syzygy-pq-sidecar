# `@syzygy-pqc/pq-sidecar`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fpq-sidecar?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/pq-sidecar)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=pq-sidecar&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 Drop-In Wire-Verified Transparent TLS 1.3 Post-Quantum Sidecar Proxy (`v1.1.0`, HTTP + Raw TCP, `X25519MLKEM768` / `SecP384r1MLKEM1024` / `MLKEM1024` + FIPS 204 `ML-DSA-87` Attestation Headers)** — built on Node.js 22+ OpenSSL 3.5+ built-ins with **1 audited runtime dependency (`@noble/post-quantum`)**.

Built by **Syzygy Holdings B.V.** (Standalone EU Entity · Netherlands) & **Syzygy Defense, Inc.** (Independent Standalone US Entity).

---

## Hardened `v1.1.0` Capabilities

- **True Server-Side Wire-Verified PQ Group Detection:** Inspects the actual RFC 8446 TLS 1.3 `ServerHello` `key_share` on every incoming connection (including HelloRetryRequest handling). Classical downgrades (`X25519` / `P-256`) are NEVER attested as ML-KEM or `cnsa2Ready: true`.
- **Fail-Closed Classical Downgrade Blocking (`--block-classical-downgrade`):** Strips classical groups from OpenSSL's `ecdhCurve` so non-PQC clients fail closed at the TLS handshake.
- **Dedicated Non-mTLS Health Port (`--health-port 8081`):** Separates Kubernetes `readinessProbe` / `livenessProbe` and Docker `HEALTHCHECK` (`/_syzygy/healthz`) from mTLS traffic port `8443` — eliminating Kubelet mTLS `CrashLoopBackOff`.
- **HTTP Reverse Proxy + Raw TCP Stream Proxy (`--mode tcp`):** Supports both hardened HTTP forwarding (RFC 9110 hop-by-hop header stripping, inbound `X-Syzygy-Mesh-PQ*` scrubbing, `rejectUnauthorized: true` HTTPS upstream verification, timeouts, body limits) AND raw TCP streaming (`tcp://127.0.0.1:5432`) for PostgreSQL / Oracle / binary database protocols.
- **Replay-Protected FIPS 204 `ML-DSA-87` Attestation (`4,627 B`):** Signs `X-Syzygy-Mesh-PQ` with `128-bit` nonce + `iat`/`exp` TTL; `verifyMeshPqAttestationHeader()` enforces expiry and bounded nonce replay protection.
- **Honest CycloneDX 1.6 CBOM + SARIF 2.1.0 + GitHub Action (`action.yml`):** Accurately reports only active runtime primitives (`ML-KEM`, `ML-DSA-87`, `AES-256-GCM`, `TLSv1.3`) and actual `crypto.getFips()` status (zero phantom `SLH-DSA` or uncertified FIPS claims).

---

## Quick Start (`yarn` / `node`)

```bash
# Install (1 audited runtime dependency: @noble/post-quantum)
yarn add @syzygy-pqc/pq-sidecar

# Execute live wire-verified loopback PQ TLS 1.3 + HTTP proxy + ML-DSA-87 selftest
yarn pq-sidecar selftest

# Test CNSA 2.0 Category 5 MLKEM1024 mTLS mode (supports --flag value or --flag=value)
yarn pq-sidecar selftest --group MLKEM1024 --mtls

# Emit SARIF 2.1.0 and honest CycloneDX 1.6 CBOM
yarn pq-sidecar selftest --sarif > pq-sidecar.sarif
yarn pq-sidecar cbom --workload payments-api --group ML-KEM-1024 > cbom.json

# Run hardened HTTP sidecar with real certificates & dedicated health port
yarn pq-sidecar proxy \
  --listen-port 8443 \
  --health-port 8081 \
  --upstream http://127.0.0.1:8080 \
  --group MLKEM1024:SecP384r1MLKEM1024 \
  --block-classical-downgrade \
  --mtls --cert ./server.pem --key ./server.key --ca ./ca.pem

# Run raw TCP PQ sidecar for PostgreSQL / Oracle databases
yarn pq-sidecar proxy --mode tcp --listen-port 8443 --health-port 8081 --upstream tcp://127.0.0.1:5432 --block-classical-downgrade
```

---

## License

Apache License 2.0 (`LICENSE` & `NOTICE`).

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions (`action.yml`), SARIF 2.1.0 & CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/pq-sidecar` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €349/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=pq-sidecar&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Enterprise Suite (`SYZ-MESH-PQ Enterprise`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=pq-sidecar&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/cbom-scan`) | **Micro-metered** | [`cbom-scan`](https://syzygy-pqc.eu/api/x402/invoke/cbom-scan) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
