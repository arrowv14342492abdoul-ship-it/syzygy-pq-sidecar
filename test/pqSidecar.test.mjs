import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ML_DSA_87_SIGNATURE_BYTES,
  detectRuntimePqTlsCapabilities,
  generateCycloneDxCbom,
  generateEphemeralTlsIdentity,
  generateKubernetesSidecarManifest,
  generateMutatingWebhookConfig,
  generateSidecarAttestationAuthority,
  runLiveLoopbackPqHandshakeTest,
  signMeshPqAttestationHeader,
  verifyMeshPqAttestationHeader,
} from '../src/index.mjs';

test('Pure-Node X.509 v3 cert generation and live OpenSSL 3.5+ PQ TLS group capability probe', async () => {
  const id = generateEphemeralTlsIdentity({ commonName: 'mesh-unit.local' });
  assert.ok(id.certPem.includes('BEGIN CERTIFICATE'));
  assert.ok(id.keyPem.includes('BEGIN PRIVATE KEY'));
  assert.equal(id.fingerprintSha256.length, 64);

  const caps = await detectRuntimePqTlsCapabilities();
  assert.equal(caps.nativePqTlsSupported, true);
  assert.ok(caps.supportedPqGroups.includes('X25519MLKEM768'));
  assert.ok(caps.supportedPqGroups.includes('MLKEM1024'));
});

test('Live loopback TLS 1.3 X25519MLKEM768 sidecar proxy handshake, HTTP forwarding, and ML-DSA-87 attestation', async () => {
  const res = await runLiveLoopbackPqHandshakeTest({
    pqGroup: 'X25519MLKEM768',
    workloadName: 'istio-payments-test',
  });
  assert.equal(res.passed, true);
  assert.equal(res.tlsProtocol, 'TLSv1.3');
  assert.equal(res.postQuantumNegotiated, true);
  assert.equal(res.negotiatedGroup, 'X25519MLKEM768');
  assert.equal(res.ianaGroupIdHex, '0x11ec');
  assert.equal(res.serverKeyShareBytes, 1120);
  assert.equal(res.httpStatus, 200);
  assert.equal(res.attestation.signatureBytes, ML_DSA_87_SIGNATURE_BYTES);
  assert.equal(res.attestation.clientHeaderVerified, true);
  assert.equal(res.attestation.upstreamHeaderVerified, true);
});

test('Live loopback TLS 1.3 CNSA 2.0 MLKEM1024 sidecar proxy with mTLS enabled', async () => {
  const res = await runLiveLoopbackPqHandshakeTest({
    pqGroup: 'MLKEM1024',
    workloadName: 'cnsa2-core-ledger',
    enableMtls: true,
  });
  assert.equal(res.passed, true);
  assert.equal(res.tlsProtocol, 'TLSv1.3');
  assert.equal(res.postQuantumNegotiated, true);
  assert.equal(res.negotiatedGroup, 'MLKEM1024');
  assert.equal(res.ianaGroupIdHex, '0x0202');
  assert.equal(res.serverKeyShareBytes, 1568);
  assert.equal(res.cnsa2GroupCompliant, true);
  assert.equal(res.mtlsEnabled, true);
  assert.equal(res.attestation.clientHeaderVerified, true);
});

test('FIPS 204 ML-DSA-87 X-Syzygy-Mesh-PQ header rejects tampered signatures', () => {
  const authority = generateSidecarAttestationAuthority();
  const signed = signMeshPqAttestationHeader(
    { workload: 'ledger-api', pqGroup: 'X25519MLKEM768', cipher: 'TLS_AES_256_GCM_SHA384', mtls: true },
    authority,
  );
  assert.equal(signed.signatureBytes, ML_DSA_87_SIGNATURE_BYTES);
  const ok = verifyMeshPqAttestationHeader(signed.headerValue, authority.publicKey);
  assert.equal(ok.valid, true);
  assert.equal(ok.claims.workload, 'ledger-api');

  const tampered = `${signed.headerValue.slice(0, -6)}ZZZZZZ`;
  const bad = verifyMeshPqAttestationHeader(tampered, authority.publicKey);
  assert.equal(bad.valid, false);
  assert.equal(bad.reason, 'ML_DSA_87_SIGNATURE_INVALID');
});

test('Generates valid Kubernetes sidecar manifest, MutatingWebhookConfiguration, and CycloneDX 1.6 CBOM', () => {
  const k8sYaml = generateKubernetesSidecarManifest({
    workloadName: 'orders-gateway',
    namespace: 'prod-eu',
    meshType: 'istio-envoy-fips',
    pqGroup: 'X25519MLKEM768',
    enableMtls: true,
  });
  assert.ok(k8sYaml.includes('kind: Deployment'));
  assert.ok(k8sYaml.includes('syzygy-pq-sidecar'));
  assert.ok(k8sYaml.includes('X25519MLKEM768'));
  assert.ok(k8sYaml.includes('--mtls'));

  const webhookYaml = generateMutatingWebhookConfig({
    namespace: 'syzygy-mesh-system',
    pqGroup: 'ML-KEM-1024',
  });
  assert.ok(webhookYaml.includes('kind: MutatingWebhookConfiguration'));
  assert.ok(webhookYaml.includes('syzygy-pqc.io/mesh-pq-inject'));
  assert.ok(webhookYaml.includes('MLKEM1024'));

  const cbom = generateCycloneDxCbom({
    workloadName: 'orders-gateway',
    meshType: 'istio-envoy-fips',
    pqGroup: 'ML-KEM-1024',
    enableMtls: true,
  });
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.ok(cbom.components.some((c) => c.name === 'ML-KEM-1024' && c.cryptoProperties?.oid === '2.16.840.1.101.3.4.4.3'));
  assert.ok(cbom.components.some((c) => c.name === 'ML-DSA-87'));
  assert.ok(cbom.components.some((c) => c.name === 'TLSv1.3'));
});
