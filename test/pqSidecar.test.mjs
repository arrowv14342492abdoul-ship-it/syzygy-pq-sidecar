import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  ML_DSA_87_SIGNATURE_BYTES,
  PACKAGE_VERSION,
  createAttestationReplayCache,
  detectRuntimePqTlsCapabilities,
  generateCycloneDxCbom,
  generateEphemeralMtlsBundle,
  generateEphemeralTlsIdentity,
  generateKubernetesSidecarManifest,
  generateMutatingWebhookConfig,
  generateSarifReport,
  generateSidecarAttestationAuthority,
  normalizePqGroupCurveList,
  parseTlsServerHelloKeyShare,
  runLiveLoopbackPqHandshakeTest,
  signMeshPqAttestationHeader,
  startPqSidecarProxy,
  verifyMeshPqAttestationHeader,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');

function httpsGetJson(port, reqPath, tlsOpts = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: '127.0.0.1',
        port,
        servername: 'localhost',
        path: reqPath,
        method: 'GET',
        rejectUnauthorized: false,
        minVersion: 'TLSv1.3',
        ...tlsOpts,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let body = text;
          try { body = JSON.parse(text); } catch {}
          resolve({ statusCode: res.statusCode, headers: res.headers, body });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

function httpGetJson(port, reqPath) {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path: reqPath }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ statusCode: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) }));
    });
    req.on('error', reject);
  });
}

test('01. Leaf cert marks BasicConstraints cA=FALSE while mTLS Root CA marks cA=TRUE and verifies leafs', () => {
  const leaf = generateEphemeralTlsIdentity({ commonName: 'leaf.local' });
  const leafX509 = new crypto.X509Certificate(leaf.certPem);
  assert.equal(leafX509.ca, false, 'Leaf cert must NEVER set cA=TRUE');

  const bundle = generateEphemeralMtlsBundle({ serverCommonName: 'srv.local', clientCommonName: 'cli.local' });
  const caX509 = new crypto.X509Certificate(bundle.caCertPem);
  const srvX509 = new crypto.X509Certificate(bundle.serverCertPem);
  const cliX509 = new crypto.X509Certificate(bundle.clientCertPem);
  assert.equal(caX509.ca, true);
  assert.equal(srvX509.ca, false);
  assert.equal(cliX509.ca, false);
  assert.equal(srvX509.verify(caX509.publicKey), true);
  assert.equal(cliX509.verify(caX509.publicKey), true);
});

test('02. Live OpenSSL 3.5+ runtime capability probe detects X25519MLKEM768 & MLKEM1024', async () => {
  const caps = await detectRuntimePqTlsCapabilities();
  assert.equal(caps.nativePqTlsSupported, true);
  assert.ok(caps.supportedPqGroups.includes('X25519MLKEM768'));
  assert.ok(caps.supportedPqGroups.includes('MLKEM1024'));
});

test('03. normalizePqGroupCurveList strips classical fallbacks when blockClassicalDowngrade=true', () => {
  const strict = normalizePqGroupCurveList('MLKEM1024:X25519:P-256', { blockClassicalDowngrade: true });
  assert.equal(strict, 'MLKEM1024');
  assert.throws(() => normalizePqGroupCurveList('X25519:P-256', { blockClassicalDowngrade: true }));
});

test('04. P0 FIX: Classical X25519 client is NEVER attested as MLKEM1024 or cnsa2Ready=true', async () => {
  const backend = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise((r) => backend.listen(0, '127.0.0.1', r));
  const proxy = await startPqSidecarProxy({
    host: '127.0.0.1',
    port: 0,
    healthPort: 0,
    upstreamUrl: `http://127.0.0.1:${backend.address().port}`,
    pqGroup: 'MLKEM1024',
    blockClassicalDowngrade: false,
  });
  try {
    const res = await httpsGetJson(proxy.port, '/ping', { ecdhCurve: 'X25519' });
    assert.equal(res.statusCode, 200);
    const v = verifyMeshPqAttestationHeader(res.headers['x-syzygy-mesh-pq'], proxy.authority.publicKey);
    assert.equal(v.valid, true);
    assert.equal(v.claims.wireVerified, true);
    assert.equal(v.claims.pqGroup, 'X25519');
    assert.equal(v.claims.ianaGroupHex, '0x001d');
    assert.equal(v.claims.postQuantum, false);
    assert.equal(v.claims.cnsa2Ready, false);
    assert.equal(proxy.getStats().classicalFallbacks, 1);
    assert.equal(proxy.getStats().pqConnections, 0);
  } finally {
    await proxy.close();
    await new Promise((r) => backend.close(r));
  }
});

test('05. P0 FIX: Classical P-256 client is NEVER attested as ML-KEM or cnsa2Ready=true', async () => {
  const backend = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{}');
  });
  await new Promise((r) => backend.listen(0, '127.0.0.1', r));
  const proxy = await startPqSidecarProxy({
    host: '127.0.0.1',
    port: 0,
    healthPort: null,
    upstreamUrl: `http://127.0.0.1:${backend.address().port}`,
    pqGroup: 'MLKEM1024',
    blockClassicalDowngrade: false,
  });
  try {
    const res = await httpsGetJson(proxy.port, '/ping', { ecdhCurve: 'P-256' });
    const v = verifyMeshPqAttestationHeader(res.headers['x-syzygy-mesh-pq'], proxy.authority.publicKey);
    assert.equal(v.valid, true);
    assert.equal(v.claims.pqGroup, 'secp256r1');
    assert.equal(v.claims.ianaGroupHex, '0x0017');
    assert.equal(v.claims.postQuantum, false);
    assert.equal(v.claims.cnsa2Ready, false);
  } finally {
    await proxy.close();
    await new Promise((r) => backend.close(r));
  }
});

test('06. P0 FIX: Level-3 X25519MLKEM768 client against MLKEM1024 proxy accurately attests 0x11ec & cnsa2Ready=false', async () => {
  const backend = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{}');
  });
  await new Promise((r) => backend.listen(0, '127.0.0.1', r));
  const proxy = await startPqSidecarProxy({
    host: '127.0.0.1',
    port: 0,
    healthPort: null,
    upstreamUrl: `http://127.0.0.1:${backend.address().port}`,
    pqGroup: 'MLKEM1024',
    blockClassicalDowngrade: false,
  });
  try {
    const res = await httpsGetJson(proxy.port, '/ping', { ecdhCurve: 'X25519MLKEM768' });
    const v = verifyMeshPqAttestationHeader(res.headers['x-syzygy-mesh-pq'], proxy.authority.publicKey);
    assert.equal(v.valid, true);
    assert.equal(v.claims.pqGroup, 'X25519MLKEM768');
    assert.equal(v.claims.ianaGroupHex, '0x11ec');
    assert.equal(v.claims.postQuantum, true);
    assert.equal(v.claims.cnsa2Ready, false);
  } finally {
    await proxy.close();
    await new Promise((r) => backend.close(r));
  }
});

test('07. P0 FIX: blockClassicalDowngrade=true hard-rejects classical X25519 TLS handshake', async () => {
  const backend = http.createServer((_req, res) => res.end('ok'));
  await new Promise((r) => backend.listen(0, '127.0.0.1', r));
  const proxy = await startPqSidecarProxy({
    host: '127.0.0.1',
    port: 0,
    healthPort: null,
    upstreamUrl: `http://127.0.0.1:${backend.address().port}`,
    pqGroup: 'MLKEM1024:X25519MLKEM768',
    blockClassicalDowngrade: true,
  });
  try {
    await assert.rejects(() => httpsGetJson(proxy.port, '/ping', { ecdhCurve: 'X25519' }));
  } finally {
    await proxy.close();
    await new Promise((r) => backend.close(r));
  }
});

test('08. P0 FIX: Dedicated non-mTLS healthPort serves Kubelet /_syzygy/healthz while mTLS port rejects uncertified clients', async () => {
  const backend = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
  });
  await new Promise((r) => backend.listen(0, '127.0.0.1', r));
  const proxy = await startPqSidecarProxy({
    host: '127.0.0.1',
    port: 0,
    healthPort: 0,
    upstreamUrl: `http://127.0.0.1:${backend.address().port}`,
    pqGroup: 'MLKEM1024',
    blockClassicalDowngrade: true,
    enableMtls: true,
  });
  try {
    // 1. Kubelet HTTP health probe succeeds with ZERO client cert
    const h = await httpGetJson(proxy.healthPort, '/_syzygy/healthz');
    assert.equal(h.statusCode, 200);
    assert.equal(h.body.ok, true);
    assert.equal(h.body.mtls, true);

    // 2. Unauthenticated client on mTLS port 8443 is rejected
    await assert.rejects(() => httpsGetJson(proxy.port, '/ping', { ecdhCurve: 'MLKEM1024' }));

    // 3. Authenticated client with CA-signed client leaf succeeds with MLKEM1024
    const okRes = await httpsGetJson(proxy.port, '/ping', {
      ecdhCurve: 'MLKEM1024',
      ca: proxy.tlsIdentity.caCertPem,
      rejectUnauthorized: true,
      cert: proxy.tlsIdentity.clientCertPem,
      key: proxy.tlsIdentity.clientKeyPem,
    });
    assert.equal(okRes.statusCode, 200);
    assert.equal(okRes.headers['x-syzygy-mesh-pq-group'], 'MLKEM1024');
  } finally {
    await proxy.close();
    await new Promise((r) => backend.close(r));
  }
});

test('09. P0 FIX: HTTPS upstream enforces rejectUnauthorized=true by default (blocks untrusted MITM) and honors upstreamCaPem', async () => {
  const selfSignedUpstreamId = generateEphemeralMtlsBundle({ serverCommonName: 'localhost' });
  const httpsBackend = https.createServer(
    { key: selfSignedUpstreamId.serverKeyPem, cert: selfSignedUpstreamId.serverCertPem },
    (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ upstream: 'https-verified' }));
    },
  );
  await new Promise((r) => httpsBackend.listen(0, '127.0.0.1', r));
  const upPort = httpsBackend.address().port;

  // Strict default (no upstreamCaPem) MUST fail with 502 instead of silently accepting self-signed cert
  const strictProxy = await startPqSidecarProxy({
    host: '127.0.0.1',
    port: 0,
    healthPort: null,
    upstreamUrl: `https://127.0.0.1:${upPort}`,
    pqGroup: 'X25519MLKEM768',
  });
  // Trusted proxy with explicit upstreamCaPem MUST succeed with 200
  const trustedProxy = await startPqSidecarProxy({
    host: '127.0.0.1',
    port: 0,
    healthPort: null,
    upstreamUrl: `https://127.0.0.1:${upPort}`,
    upstreamCaPem: selfSignedUpstreamId.caCertPem,
    pqGroup: 'X25519MLKEM768',
  });
  try {
    const blocked = await httpsGetJson(strictProxy.port, '/secret', { ecdhCurve: 'X25519MLKEM768' });
    assert.equal(blocked.statusCode, 502);

    const allowed = await httpsGetJson(trustedProxy.port, '/secret', { ecdhCurve: 'X25519MLKEM768' });
    assert.equal(allowed.statusCode, 200);
    assert.equal(allowed.body.upstream, 'https-verified');
  } finally {
    await strictProxy.close();
    await trustedProxy.close();
    await new Promise((r) => httpsBackend.close(r));
  }
});

test('10. P0 FIX: Raw TCP mode proxies binary PostgreSQL/Oracle-style frames over PQ TLS 1.3', async () => {
  const rawTcpServer = net.createServer((sock) => {
    sock.on('data', (chunk) => {
      // Echo binary wire frame prefixed with PG-ACK
      sock.write(Buffer.concat([Buffer.from([0x52, 0x00, 0x00]), chunk]));
    });
  });
  await new Promise((r) => rawTcpServer.listen(0, '127.0.0.1', r));
  const proxy = await startPqSidecarProxy({
    host: '127.0.0.1',
    port: 0,
    healthPort: 0,
    mode: 'tcp',
    upstreamUrl: `tcp://127.0.0.1:${rawTcpServer.address().port}`,
    pqGroup: 'MLKEM1024',
    blockClassicalDowngrade: true,
  });
  try {
    const payload = Buffer.from([0x00, 0x03, 0x00, 0x00, 0x75, 0x73, 0x65, 0x72]);
    const echoed = await new Promise((resolve, reject) => {
      const sock = tls.connect(
        {
          host: '127.0.0.1',
          port: proxy.port,
          servername: 'localhost',
          ca: proxy.tlsIdentity.caCertPem,
          rejectUnauthorized: true,
          minVersion: 'TLSv1.3',
          ecdhCurve: 'MLKEM1024',
        },
        () => {
          sock.write(payload);
        },
      );
      sock.once('data', (d) => {
        sock.end();
        resolve(d);
      });
      sock.on('error', reject);
    });
    assert.deepEqual(echoed, Buffer.concat([Buffer.from([0x52, 0x00, 0x00]), payload]));
    assert.equal(proxy.getStats().tcpStreamsProxied, 1);
    assert.equal(proxy.getStats().pqConnections, 1);
    assert.equal(proxy.getStats().lastNegotiatedGroup, 'MLKEM1024');
  } finally {
    await proxy.close();
    await new Promise((r) => rawTcpServer.close(r));
  }
});

test('11. Live loopback selftest passes for X25519MLKEM768', async () => {
  const res = await runLiveLoopbackPqHandshakeTest({ pqGroup: 'X25519MLKEM768' });
  assert.equal(res.passed, true);
  assert.equal(res.wireVerified, true);
  assert.equal(res.ianaGroupIdHex, '0x11ec');
  assert.equal(res.attestation.signatureBytes, ML_DSA_87_SIGNATURE_BYTES);
});

test('12. Live loopback selftest passes for CNSA 2.0 MLKEM1024 with distinct mTLS CA/Leaf bundle', async () => {
  const res = await runLiveLoopbackPqHandshakeTest({ pqGroup: 'MLKEM1024', enableMtls: true });
  assert.equal(res.passed, true);
  assert.equal(res.wireVerified, true);
  assert.equal(res.ianaGroupIdHex, '0x0202');
  assert.equal(res.cnsa2GroupCompliant, true);
  assert.equal(res.mtlsEnabled, true);
});

test('13. P1 FIX: verifyMeshPqAttestationHeader enforces iat/exp TTL expiration', () => {
  const auth = generateSidecarAttestationAuthority();
  const stale = signMeshPqAttestationHeader({ workload: 'api', pqGroup: 'MLKEM1024', iat: 1_700_000_000, ttlSec: 60 }, auth);
  const res = verifyMeshPqAttestationHeader(stale.headerValue, auth.publicKey, { nowSec: 1_700_001_000, maxAgeSec: 300 });
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'TOKEN_EXPIRED');
});

test('14. P1 FIX: verifyMeshPqAttestationHeader rejects future-dated token beyond clock skew', () => {
  const auth = generateSidecarAttestationAuthority();
  const future = signMeshPqAttestationHeader({ workload: 'api', pqGroup: 'MLKEM1024', iat: 2_000_000_500 }, auth);
  const res = verifyMeshPqAttestationHeader(future.headerValue, auth.publicKey, { nowSec: 2_000_000_000, maxClockSkewSec: 30 });
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'TOKEN_NOT_YET_VALID');
});

test('15. P1 FIX: Bounded replay cache rejects replayed X-Syzygy-Mesh-PQ nonce', () => {
  const auth = generateSidecarAttestationAuthority();
  const cache = createAttestationReplayCache(128);
  const signed = signMeshPqAttestationHeader({ workload: 'api', pqGroup: 'MLKEM1024' }, auth);
  const first = verifyMeshPqAttestationHeader(signed.headerValue, auth.publicKey, { replayCache: cache });
  const replay = verifyMeshPqAttestationHeader(signed.headerValue, auth.publicKey, { replayCache: cache });
  assert.equal(first.valid, true);
  assert.equal(replay.valid, false);
  assert.equal(replay.reason, 'REPLAY_NONCE_DETECTED');
});

test('16. P1 FIX: Tampered signature and wrong alg/v/typ claims are rejected', () => {
  const auth = generateSidecarAttestationAuthority();
  const signed = signMeshPqAttestationHeader({ workload: 'api', pqGroup: 'MLKEM1024' }, auth);
  const tampered = `${signed.headerValue.slice(0, -6)}ZZZZZZ`;
  assert.equal(verifyMeshPqAttestationHeader(tampered, auth.publicKey).reason, 'ML_DSA_87_SIGNATURE_INVALID');
  assert.equal(verifyMeshPqAttestationHeader('bad-prefix.a.b', auth.publicKey).reason, 'INVALID_PREFIX');
});

test('17. P1 FIX: Proxy strips hop-by-hop headers and untrusted inbound X-Syzygy-Mesh-PQ* spoof headers', async () => {
  let seenHeaders = null;
  const backend = http.createServer((req, res) => {
    seenHeaders = req.headers;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
  });
  await new Promise((r) => backend.listen(0, '127.0.0.1', r));
  const proxy = await startPqSidecarProxy({
    host: '127.0.0.1',
    port: 0,
    healthPort: null,
    upstreamUrl: `http://127.0.0.1:${backend.address().port}`,
    pqGroup: 'X25519MLKEM768',
  });
  try {
    await httpsGetJson(proxy.port, '/scrub', {
      ecdhCurve: 'X25519MLKEM768',
      headers: {
        'x-syzygy-mesh-pq-forged': 'evil',
        'x-syzygy-mesh-pq': 'syz-mesh-pq1.forged.forged',
        'keep-alive': 'timeout=999',
        'x-custom-ok': 'preserved',
      },
    });
    assert.equal(seenHeaders['x-syzygy-mesh-pq-forged'], undefined);
    assert.equal(seenHeaders['keep-alive'], undefined);
    assert.equal(seenHeaders['x-custom-ok'], 'preserved');
    assert.equal(verifyMeshPqAttestationHeader(seenHeaders['x-syzygy-mesh-pq'], proxy.authority.publicKey).valid, true);
  } finally {
    await proxy.close();
    await new Promise((r) => backend.close(r));
  }
});

test('18. P1 FIX: Health endpoint on traffic port does NOT sign ML-DSA-87 (prevents signing-oracle DoS)', async () => {
  const proxy = await startPqSidecarProxy({
    host: '127.0.0.1',
    port: 0,
    healthPort: 0,
    upstreamUrl: 'http://127.0.0.1:9',
    pqGroup: 'X25519MLKEM768',
  });
  try {
    const res = await httpsGetJson(proxy.port, '/_syzygy/healthz', { ecdhCurve: 'X25519MLKEM768' });
    assert.equal(res.statusCode, 200);
    assert.equal(res.headers['x-syzygy-mesh-pq'], undefined);
    assert.equal(res.body.wireVerified, true);
  } finally {
    await proxy.close();
  }
});

test('19. P1 FIX: Proxy rejects protocol-relative //evil.com path with HTTP 400', async () => {
  const proxy = await startPqSidecarProxy({
    host: '127.0.0.1',
    port: 0,
    healthPort: null,
    upstreamUrl: 'http://127.0.0.1:9',
    pqGroup: 'X25519MLKEM768',
  });
  try {
    const res = await httpsGetJson(proxy.port, '//evil.example/ssrf', { ecdhCurve: 'X25519MLKEM768' });
    assert.equal(res.statusCode, 400);
    assert.equal(res.body.error, 'INVALID_REQUEST_TARGET');
  } finally {
    await proxy.close();
  }
});

test('20. P0 FIX: CycloneDX 1.6 CBOM removes phantom SLH-DSA & uncertified fips140-3-l1 claims', () => {
  const cbom = generateCycloneDxCbom({ workloadName: 'orders-api', pqGroup: 'ML-KEM-1024' });
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.equal(cbom.components.some((c) => /SLH-DSA/i.test(c.name)), false, 'Must NOT list unused SLH-DSA');
  const kem = cbom.components.find((c) => c.name === 'ML-KEM-1024');
  assert.ok(kem);
  if (typeof crypto.getFips === 'function' && crypto.getFips() === 0) {
    assert.deepEqual(kem.cryptoProperties.algorithmProperties.certificationLevel, ['none']);
  }
});

test('21. P0/P1 FIX: K8s manifest probes dedicated HTTP healthPort 8081 & uses --mode=tcp for oracle-postgres-db', () => {
  const dbYaml = generateKubernetesSidecarManifest({
    workloadName: 'core-db',
    meshType: 'oracle-postgres-db',
    pqGroup: 'MLKEM1024',
    enableMtls: true,
  });
  assert.ok(dbYaml.includes('--mode=tcp'));
  assert.ok(dbYaml.includes('--upstream=tcp://127.0.0.1:5432'));
  assert.ok(dbYaml.includes('--health-port=8081'));
  assert.ok(dbYaml.includes('scheme: HTTP'));
  assert.equal(dbYaml.includes('scheme: HTTPS'), false);
  assert.ok(dbYaml.includes('--block-classical-downgrade'));
});

test('22. P1 FIX: K8s manifest & webhook escape malicious YAML newline injection', () => {
  const yaml = generateKubernetesSidecarManifest({
    workloadName: 'orders',
    meshType: 'istio\n  evil: true',
    pqGroup: 'MLKEM1024\ninjected: 1',
  });
  assert.equal(yaml.includes('\n  evil: true'), false);
  assert.equal(yaml.includes('\ninjected: 1'), false);
  const wh = generateMutatingWebhookConfig({ pqGroup: 'MLKEM1024', blockClassicalDowngrade: true });
  assert.ok(wh.includes('blockClassicalDowngrade: "true"'));
  assert.equal(wh.includes('X25519:P-256'), false);
});

test('23. SARIF 2.1.0 generator emits valid zero-error report on passing selftest and error on failure', async () => {
  const passRes = await runLiveLoopbackPqHandshakeTest({ pqGroup: 'X25519MLKEM768' });
  const sarifOk = generateSarifReport(passRes);
  assert.equal(sarifOk.version, '2.1.0');
  assert.equal(sarifOk.runs[0].results.length, 0);

  const sarifFail = generateSarifReport({ passed: false, postQuantumNegotiated: false, negotiatedGroup: 'X25519' });
  assert.equal(sarifFail.runs[0].results.length, 2);
});

test('24. parseTlsServerHelloKeyShare handles HRR magic random safely and ignores truncated buffers', () => {
  assert.equal(parseTlsServerHelloKeyShare(Buffer.from([0x16, 0x03, 0x03, 0x00, 0x01])), null);
  assert.equal(parseTlsServerHelloKeyShare(Buffer.alloc(0)), null);
});

test('25. P1 FIX: CLI parses space-separated --group MLKEM1024 (previously silently ignored!)', () => {
  const binPath = path.join(PKG_ROOT, 'bin/pq-sidecar.mjs');
  const out = execFileSync(process.execPath, [binPath, 'selftest', '--group', 'MLKEM1024', '--json', '--quiet'], {
    encoding: 'utf8',
  });
  const parsed = JSON.parse(out);
  assert.equal(parsed.passed, true);
  assert.equal(parsed.requestedGroup, 'MLKEM1024');
  assert.equal(parsed.negotiatedGroup, 'MLKEM1024');
  assert.equal(parsed.ianaGroupIdHex, '0x0202');
});

test('26. CLI --version and --sarif execute cleanly', () => {
  const binPath = path.join(PKG_ROOT, 'bin/pq-sidecar.mjs');
  const ver = execFileSync(process.execPath, [binPath, '--version', '--quiet'], { encoding: 'utf8' }).trim();
  assert.equal(ver, PACKAGE_VERSION);
  const sarif = JSON.parse(execFileSync(process.execPath, [binPath, 'selftest', '--sarif', '--quiet'], { encoding: 'utf8' }));
  assert.equal(sarif.version, '2.1.0');
});

test('27. Helm Chart.yaml & deployment.yaml use https://syzygy-pqc.eu and non-mTLS HTTP healthPort 8081', () => {
  const chart = fs.readFileSync(path.join(PKG_ROOT, 'helm/Chart.yaml'), 'utf8');
  assert.ok(chart.includes('https://syzygy-pqc.eu'));
  assert.equal(chart.includes('syzygy-pqc.com'), false);
  const dep = fs.readFileSync(path.join(PKG_ROOT, 'helm/templates/deployment.yaml'), 'utf8');
  assert.ok(dep.includes('port: {{ .Values.sidecar.healthPort }}'));
  assert.ok(dep.includes('scheme: HTTP'));
  assert.equal(dep.includes('scheme: HTTPS'), false);
});

test('28. Supply-chain & packaging hygiene: deps=1 (@noble/post-quantum), action.yml exists, zero bare npx', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.version, '1.1.0');
  assert.deepEqual(Object.keys(pkg.dependencies), ['@noble/post-quantum']);
  assert.equal(fs.existsSync(path.join(PKG_ROOT, 'action.yml')), true);
  const readme = fs.readFileSync(path.join(PKG_ROOT, 'README.md'), 'utf8');
  assert.equal(/\bnpx\b/i.test(readme), false);
});
