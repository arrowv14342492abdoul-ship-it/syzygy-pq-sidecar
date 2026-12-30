#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'pq-sidecar', starterSkuId: 'syz-pqc-radar-mtc-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/pq-sidecar v1.1.0 CLI
 * Supports BOTH `--flag=value` and `--flag value` syntax cleanly.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_PQ_ECDH_CURVES,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  detectRuntimePqTlsCapabilities,
  generateCycloneDxCbom,
  generateKubernetesSidecarManifest,
  generateMutatingWebhookConfig,
  generateSarifReport,
  runLiveLoopbackPqHandshakeTest,
  startPqSidecarProxy,
} from '../src/index.mjs';

const BOOLEAN_FLAGS = new Set([
  'mtls',
  'json',
  'sarif',
  'quiet',
  'block-classical-downgrade',
  'insecure-upstream',
  'help',
  'version',
]);

function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const eqIdx = arg.indexOf('=');
    if (eqIdx > 2) {
      flags[arg.slice(2, eqIdx)] = arg.slice(eqIdx + 1);
    } else {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (!BOOLEAN_FLAGS.has(key) && next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    }
  }
  return flags;
}

function readOptionalPem(filePath) {
  if (!filePath || typeof filePath !== 'string') return undefined;
  return fs.readFileSync(path.resolve(filePath), 'utf8');
}

const args = process.argv.slice(2);
const cmd = args[0] || '--help';
const flags = parseFlags(args.slice(1));

if (cmd === '-v' || cmd === '--version') {
  console.log(PACKAGE_VERSION);
  process.exit(0);
}

if (cmd === 'selftest') {
  const group = typeof flags.group === 'string' ? flags.group : 'X25519MLKEM768';
  const enableMtls = flags.mtls === true || flags.mtls === 'true';
  const result = await runLiveLoopbackPqHandshakeTest({
    pqGroup: group,
    enableMtls,
    workloadName: typeof flags.workload === 'string' ? flags.workload : 'payments-api-selftest',
  });

  if (flags.sarif) {
    console.log(JSON.stringify(generateSarifReport(result), null, 2));
    process.exit(result.passed ? 0 : 1);
  }
  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.passed ? 0 : 1);
  }

  console.log(`=== ${PACKAGE_NAME} v${PACKAGE_VERSION} Live Loopback PQ TLS 1.3 Selftest ===`);
  console.log(`  Runtime:     Node ${result.nodeVersion} · OpenSSL ${result.opensslVersion}`);
  console.log(
    `  [${result.tlsProtocol === 'TLSv1.3' ? 'PASS' : 'FAIL'}] TLS 1.3 Handshake: ${result.tlsProtocol} (${result.tlsCipher}) in ${result.totalLatencyMs} ms`,
  );
  console.log(
    `  [${result.postQuantumNegotiated && result.wireVerified ? 'PASS' : 'FAIL'}] Wire-Verified PQ Group: ${result.negotiatedGroup} (IANA ${result.ianaGroupIdHex})`,
  );
  console.log(
    `  [${result.httpStatus === 200 ? 'PASS' : 'FAIL'}] Transparent HTTP Reverse Proxy: HTTP ${result.httpStatus} -> ${result.upstreamEcho?.backend}`,
  );
  console.log(
    `  [${result.attestation.clientHeaderVerified && result.attestation.upstreamHeaderVerified ? 'PASS' : 'FAIL'}] FIPS 204 ML-DSA-87 Header (${result.attestation.headerName}): ${result.attestation.signatureBytes} B verified (kid=${result.attestation.keyId})`,
  );

  if (result.passed) {
    console.log(`\n[PASS] ${PACKAGE_NAME} v${PACKAGE_VERSION} live Post-Quantum TLS 1.3 sidecar selftest PASSED!`);
    process.exit(0);
  }
  console.error(`\n[FAIL] ${PACKAGE_NAME} selftest failed!`);
  process.exit(1);
}

if (cmd === 'probe') {
  const caps = await detectRuntimePqTlsCapabilities();
  console.log(JSON.stringify(caps, null, 2));
  process.exit(caps.nativePqTlsSupported ? 0 : 1);
}

if (cmd === 'helm') {
  const yaml = generateKubernetesSidecarManifest({
    workloadName: typeof flags.workload === 'string' ? flags.workload : 'payments-api',
    namespace: typeof flags.namespace === 'string' ? flags.namespace : 'production-mesh',
    meshType: typeof flags.mesh === 'string' ? flags.mesh : 'istio-envoy-fips',
    pqGroup: typeof flags.group === 'string' ? flags.group : 'X25519MLKEM768',
    healthPort: flags['health-port'] ? Number(flags['health-port']) : 8081,
    enableMtls: flags.mtls !== 'false',
    blockClassicalDowngrade: flags['block-classical-downgrade'] !== 'false',
  });
  console.log(yaml);
  process.exit(0);
}

if (cmd === 'webhook') {
  const yaml = generateMutatingWebhookConfig({
    namespace: typeof flags.namespace === 'string' ? flags.namespace : 'syzygy-mesh-system',
    pqGroup: typeof flags.group === 'string' ? flags.group : 'X25519MLKEM768',
    failurePolicy: flags['failure-policy'] === 'Ignore' ? 'Ignore' : 'Fail',
    blockClassicalDowngrade: flags['block-classical-downgrade'] !== 'false',
  });
  console.log(yaml);
  process.exit(0);
}

if (cmd === 'cbom') {
  const cbom = generateCycloneDxCbom({
    workloadName: typeof flags.workload === 'string' ? flags.workload : 'payments-api',
    meshType: typeof flags.mesh === 'string' ? flags.mesh : 'istio-envoy-fips',
    pqGroup: typeof flags.group === 'string' ? flags.group : 'X25519MLKEM768',
    enableMtls: flags.mtls !== 'false',
  });
  console.log(JSON.stringify(cbom, null, 2));
  process.exit(0);
}

if (cmd === 'proxy') {
  const listenHost = typeof flags.host === 'string' ? flags.host : process.env.SYZYGY_PQ_LISTEN_HOST || '0.0.0.0';
  const listenPort = Number(flags['listen-port'] || process.env.SYZYGY_PQ_LISTEN_PORT || 8443);
  const healthPort = flags['health-port'] === 'none'
    ? null
    : Number(flags['health-port'] || process.env.SYZYGY_PQ_HEALTH_PORT || 8081);
  const upstreamUrl =
    typeof flags.upstream === 'string'
      ? flags.upstream
      : process.env.SYZYGY_PQ_UPSTREAM_URL || 'http://127.0.0.1:8080';
  const mode = typeof flags.mode === 'string' ? flags.mode : undefined;
  const pqGroup =
    typeof flags.group === 'string' ? flags.group : process.env.SYZYGY_PQ_GROUP || DEFAULT_PQ_ECDH_CURVES;
  const workloadName =
    typeof flags.workload === 'string' ? flags.workload : process.env.SYZYGY_PQ_WORKLOAD || 'mesh-workload';
  const enableMtls = flags.mtls === true || flags.mtls === 'true' || process.env.SYZYGY_PQ_MTLS === 'true';
  const blockClassicalDowngrade =
    flags['block-classical-downgrade'] === true ||
    flags['block-classical-downgrade'] === 'true' ||
    process.env.SYZYGY_PQ_BLOCK_CLASSICAL === 'true';
  const insecureUpstream =
    flags['insecure-upstream'] === true ||
    flags['insecure-upstream'] === 'true' ||
    process.env.SYZYGY_PQ_INSECURE_UPSTREAM === 'true';

  const proxy = await startPqSidecarProxy({
    host: listenHost,
    port: listenPort,
    healthPort,
    upstreamUrl,
    mode,
    ecdhCurve: pqGroup,
    workloadName,
    enableMtls,
    blockClassicalDowngrade,
    insecureUpstream,
    certPem: readOptionalPem(flags.cert || process.env.SYZYGY_PQ_CERT_PATH),
    keyPem: readOptionalPem(flags.key || process.env.SYZYGY_PQ_KEY_PATH),
    caPem: readOptionalPem(flags.ca || process.env.SYZYGY_PQ_CA_PATH),
    upstreamCaPem: readOptionalPem(flags['upstream-ca'] || process.env.SYZYGY_PQ_UPSTREAM_CA_PATH),
  });

  console.log(
    `[${PACKAGE_NAME} v${PACKAGE_VERSION}] Listening on ${proxy.url} -> ${upstreamUrl} (mode=${proxy.mode}) | health=${proxy.healthUrl || 'disabled'} | PQ groups=${proxy.ecdhCurve} | mTLS=${enableMtls} | blockClassical=${blockClassicalDowngrade} | ML-DSA-87 kid=${proxy.authority.keyId}`,
  );

  const shutdown = async () => {
    await proxy.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
} else {
  console.log(`${PACKAGE_NAME} v${PACKAGE_VERSION} (Apache-2.0 Transparent Post-Quantum TLS 1.3 Sidecar Proxy)

Usage:
  pq-sidecar selftest [--group X25519MLKEM768|MLKEM1024] [--mtls] [--json] [--sarif]
  pq-sidecar proxy [--mode http|tcp] [--listen-port 8443] [--health-port 8081]
                   [--upstream http://127.0.0.1:8080|tcp://127.0.0.1:5432]
                   [--group ...] [--block-classical-downgrade] [--mtls]
                   [--cert path.pem] [--key path.pem] [--ca ca.pem]
                   [--upstream-ca ca.pem] [--insecure-upstream]
  pq-sidecar helm [--workload payments-api] [--namespace production-mesh] [--mesh istio-envoy-fips|oracle-postgres-db]
  pq-sidecar webhook [--namespace syzygy-mesh-system] [--group X25519MLKEM768] [--failure-policy Fail|Ignore]
  pq-sidecar cbom [--workload payments-api] [--mesh istio-envoy-fips] [--group X25519MLKEM768]
  pq-sidecar probe
`);
}
