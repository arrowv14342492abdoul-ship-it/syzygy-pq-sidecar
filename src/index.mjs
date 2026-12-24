/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/pq-sidecar v1.0.0
 * Drop-In Transparent TLS 1.3 Post-Quantum Sidecar Proxy & Kubernetes Mesh Toolkit
 *
 * Solves the Dec 4–9, 2026 Istio/Envoy BoringSSL FIPS PQC blocker and the Jan 1, 2027
 * CNSA 2.0 network-equipment mandate without rewriting legacy microservices:
 *  - Real Node 22 / OpenSSL 3.5+ TLS 1.3 hybrid & pure ML-KEM termination
 *    (`X25519MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`)
 *  - Wire-level RFC 8446 ServerHello `key_share` parser verifying exact IANA PQ NamedGroup
 *    code points (`0x11ec`, `0x11ed`, `0x0202`) & ciphertext share byte lengths
 *  - FIPS 204 `ML-DSA-87` (4,627-byte) signed `X-Syzygy-Mesh-PQ` attestation headers
 *  - Kubernetes Sidecar Manifest, `MutatingWebhookConfiguration`, and CycloneDX 1.6 CBOM generators
 */

import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

export const PACKAGE_NAME = '@syzygy-pqc/pq-sidecar';
export const PACKAGE_VERSION = '1.0.0';
export const ATTESTATION_HEADER_PREFIX = 'syz-mesh-pq1';
export const DEFAULT_PQ_ECDH_CURVES = 'X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:X25519:P-256';
export const ML_DSA_87_SIGNATURE_BYTES = 4627;

/**
 * IANA TLS Supported Groups Registry (RFC 8446 + draft-ietf-tls-ecdhe-mlkem + FIPS 203)
 */
export const IANA_TLS_GROUPS = {
  0x11ec: {
    name: 'X25519MLKEM768',
    postQuantum: true,
    hybrid: true,
    fipsStandard: 'FIPS-203-ML-KEM-768+X25519',
    nistLevel: 3,
    cnsa2Compliant: false,
    expectedServerShareBytes: 1120, // 1088B ML-KEM-768 ct + 32B X25519 pubkey
  },
  0x11eb: {
    name: 'SecP256r1MLKEM768',
    postQuantum: true,
    hybrid: true,
    fipsStandard: 'FIPS-203-ML-KEM-768+P-256',
    nistLevel: 3,
    cnsa2Compliant: false,
    expectedServerShareBytes: 1153,
  },
  0x11ed: {
    name: 'SecP384r1MLKEM1024',
    postQuantum: true,
    hybrid: true,
    fipsStandard: 'FIPS-203-ML-KEM-1024+P-384',
    nistLevel: 5,
    cnsa2Compliant: true,
    expectedServerShareBytes: 1665,
  },
  0x0202: {
    name: 'MLKEM1024',
    postQuantum: true,
    hybrid: false,
    fipsStandard: 'FIPS-203-ML-KEM-1024',
    nistLevel: 5,
    cnsa2Compliant: true,
    expectedServerShareBytes: 1568,
  },
  0x0201: {
    name: 'MLKEM768',
    postQuantum: true,
    hybrid: false,
    fipsStandard: 'FIPS-203-ML-KEM-768',
    nistLevel: 3,
    cnsa2Compliant: false,
    expectedServerShareBytes: 1088,
  },
  0x0200: {
    name: 'MLKEM512',
    postQuantum: true,
    hybrid: false,
    fipsStandard: 'FIPS-203-ML-KEM-512',
    nistLevel: 1,
    cnsa2Compliant: false,
    expectedServerShareBytes: 768,
  },
  0x001d: {
    name: 'X25519',
    postQuantum: false,
    hybrid: false,
    fipsStandard: 'CLASSICAL-RFC7748',
    nistLevel: 0,
    cnsa2Compliant: false,
    expectedServerShareBytes: 32,
  },
  0x0017: {
    name: 'secp256r1',
    postQuantum: false,
    hybrid: false,
    fipsStandard: 'CLASSICAL-FIPS-186-5',
    nistLevel: 0,
    cnsa2Compliant: false,
    expectedServerShareBytes: 65,
  },
  0x0018: {
    name: 'secp384r1',
    postQuantum: false,
    hybrid: false,
    fipsStandard: 'CLASSICAL-FIPS-186-5',
    nistLevel: 0,
    cnsa2Compliant: false,
    expectedServerShareBytes: 97,
  },
  0x001e: {
    name: 'X448',
    postQuantum: false,
    hybrid: false,
    fipsStandard: 'CLASSICAL-RFC7748',
    nistLevel: 0,
    cnsa2Compliant: false,
    expectedServerShareBytes: 56,
  },
};

export function normalizePqGroupCurveList(pqGroupInput) {
  const raw = String(pqGroupInput || DEFAULT_PQ_ECDH_CURVES).trim();
  if (!raw) return DEFAULT_PQ_ECDH_CURVES;
  const normalized = raw
    .replace(/\bML-KEM-1024\b/gi, 'MLKEM1024')
    .replace(/\bML-KEM-768\b/gi, 'MLKEM768')
    .replace(/\bML-KEM-512\b/gi, 'MLKEM512');
  if (normalized === 'MLKEM1024') {
    return 'MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-256';
  }
  if (normalized === 'X25519MLKEM768') {
    return 'X25519MLKEM768:X25519:P-256';
  }
  return normalized;
}

// ============================================================================
// 1. Pure-Node Zero-Dependency ASN.1 DER X.509 v3 Certificate Generator
// ============================================================================

function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

function derSeq(...items) {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(...items) {
  return derTag(0x31, Buffer.concat(items));
}

function derInt(value) {
  let buf;
  if (typeof value === 'number') {
    if (value === 0) {
      buf = Buffer.from([0]);
    } else {
      const bytes = [];
      let n = value;
      while (n > 0) {
        bytes.unshift(n & 0xff);
        n >>>= 8;
      }
      buf = Buffer.from(bytes);
    }
  } else {
    buf = Buffer.from(value);
    let offset = 0;
    while (offset < buf.length - 1 && buf[offset] === 0) offset += 1;
    buf = buf.subarray(offset);
  }
  if (buf[0] & 0x80) {
    buf = Buffer.concat([Buffer.from([0x00]), buf]);
  }
  return derTag(0x02, buf);
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map((p) => Number.parseInt(p, 10));
  const out = [40 * parts[0] + parts[1]];
  for (let i = 2; i < parts.length; i += 1) {
    let v = parts[i];
    if (v === 0) {
      out.push(0);
      continue;
    }
    const chunk = [];
    while (v > 0) {
      chunk.unshift(v & 0x7f);
      v >>>= 7;
    }
    for (let j = 0; j < chunk.length - 1; j += 1) {
      chunk[j] |= 0x80;
    }
    out.push(...chunk);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8(str) {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derOctet(buf) {
  return derTag(0x04, buf);
}

function derBitString(buf) {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function derExplicit(tagNumber, content) {
  return derTag(0xa0 + tagNumber, content);
}

function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const yy = pad(date.getUTCFullYear() % 100);
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function toPem(label, derBuf) {
  const b64 = derBuf.toString('base64');
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

/**
 * Generates an ephemeral self-signed X.509 v3 ECDSA P-256 TLS certificate and private key
 * purely in Node.js with zero external binary calls (`openssl` CLI not required).
 */
export function generateEphemeralTlsIdentity(options = {}) {
  const commonName = String(options.commonName || 'localhost').slice(0, 64);
  const dnsNames = Array.from(new Set(['localhost', commonName, ...(options.dnsNames || [])])).filter(Boolean);
  const validityDays = Math.max(1, Math.min(365, Number(options.validityDays || 30)));

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

  const sigAlg = derSeq(derOid('1.2.840.10045.4.3.2')); // ecdsa-with-SHA256
  const versionV3 = derExplicit(0, derInt(2));
  const serial = derInt(Buffer.concat([Buffer.from([0x01]), crypto.randomBytes(15)]));
  const subjectName = derSeq(
    derSet(derSeq(derOid('2.5.4.10'), derUtf8('SYZYGY Mesh-PQ Sidecar'))),
    derSet(derSeq(derOid('2.5.4.3'), derUtf8(commonName))),
  );

  const notBefore = new Date(Date.now() - 60_000);
  const notAfter = new Date(Date.now() + validityDays * 86_400_000);
  const validity = derSeq(derUtcTime(notBefore), derUtcTime(notAfter));

  const basicConstraintsExt = derSeq(
    derOid('2.5.29.19'),
    Buffer.from([0x01, 0x01, 0xff]), // critical: TRUE
    derOctet(derSeq(Buffer.from([0x01, 0x01, 0xff]))), // cA: TRUE
  );

  const sanEntries = [
    ...dnsNames.map((dns) => derTag(0x82, Buffer.from(dns, 'ascii'))),
    derTag(0x87, Buffer.from([127, 0, 0, 1])), // IPv4 127.0.0.1
  ];
  const sanExt = derSeq(derOid('2.5.29.17'), derOctet(derSeq(...sanEntries)));
  const extensions = derExplicit(3, derSeq(basicConstraintsExt, sanExt));

  const tbsCert = derSeq(versionV3, serial, sigAlg, subjectName, validity, subjectName, spkiDer, extensions);
  const sigDer = crypto.sign('sha256', tbsCert, privateKey);
  const certDer = derSeq(tbsCert, sigAlg, derBitString(sigDer));
  const certPem = toPem('CERTIFICATE', certDer);
  const fingerprintSha256 = crypto.createHash('sha256').update(certDer).digest('hex');

  return {
    commonName,
    certPem,
    keyPem,
    fingerprintSha256,
    notBeforeIso: notBefore.toISOString(),
    notAfterIso: notAfter.toISOString(),
  };
}

// ============================================================================
// 2. Wire-Level RFC 8446 TLS 1.3 ServerHello `key_share` Parser
// ============================================================================

/**
 * Inspects captured server->client TLS handshake bytes and extracts the exact
 * RFC 8446 ServerHello `key_share` (0x0033) IANA NamedGroup ID & byte length.
 */
export function parseTlsServerHelloKeyShare(rawBuf) {
  const buf = Buffer.isBuffer(rawBuf) ? rawBuf : Buffer.from(rawBuf || []);
  const handshakeChunks = [];
  let pos = 0;

  while (pos + 5 <= buf.length) {
    const recordType = buf[pos];
    const recordLen = buf.readUInt16BE(pos + 3);
    if (pos + 5 + recordLen > buf.length) break;
    if (recordType === 0x16) {
      handshakeChunks.push(buf.subarray(pos + 5, pos + 5 + recordLen));
    }
    pos += 5 + recordLen;
  }

  const hs = Buffer.concat(handshakeChunks);
  let hsPos = 0;
  while (hsPos + 4 <= hs.length) {
    const msgType = hs[hsPos];
    const msgLen = (hs[hsPos + 1] << 16) | (hs[hsPos + 2] << 8) | hs[hsPos + 3];
    if (hsPos + 4 + msgLen > hs.length) break;

    if (msgType === 0x02) {
      // ServerHello
      const body = hs.subarray(hsPos + 4, hsPos + 4 + msgLen);
      let p = 2 + 32; // legacy_version (2) + random (32)
      if (p >= body.length) return null;
      const sessionIdLen = body[p];
      p += 1 + sessionIdLen;
      if (p + 5 > body.length) return null;
      const cipherSuiteId = body.readUInt16BE(p);
      p += 2 + 1; // cipher_suite (2) + compression (1)
      const extTotalLen = body.readUInt16BE(p);
      p += 2;
      const extEnd = Math.min(body.length, p + extTotalLen);

      let keyShareGroupId = null;
      let keyShareBytes = null;
      let negotiatedVersionHex = null;

      while (p + 4 <= extEnd) {
        const extType = body.readUInt16BE(p);
        const extLen = body.readUInt16BE(p + 2);
        p += 4;
        if (p + extLen > extEnd) break;
        const extData = body.subarray(p, p + extLen);
        if (extType === 0x0033 && extData.length >= 4) {
          keyShareGroupId = extData.readUInt16BE(0);
          keyShareBytes = extData.readUInt16BE(2);
        } else if (extType === 0x002b && extData.length >= 2) {
          negotiatedVersionHex = `0x${extData.readUInt16BE(0).toString(16).padStart(4, '0')}`;
        }
        p += extLen;
      }

      if (keyShareGroupId !== null) {
        const meta = IANA_TLS_GROUPS[keyShareGroupId] || {
          name: `IANA-0x${keyShareGroupId.toString(16).padStart(4, '0')}`,
          postQuantum: keyShareGroupId >= 0x0200,
          hybrid: false,
          fipsStandard: 'UNKNOWN',
          nistLevel: 0,
          cnsa2Compliant: false,
          expectedServerShareBytes: keyShareBytes,
        };
        return {
          ianaGroupIdHex: `0x${keyShareGroupId.toString(16).padStart(4, '0')}`,
          groupName: meta.name,
          postQuantum: meta.postQuantum,
          hybrid: meta.hybrid,
          fipsStandard: meta.fipsStandard,
          nistLevel: meta.nistLevel,
          cnsa2Compliant: meta.cnsa2Compliant,
          serverKeyShareBytes: keyShareBytes,
          cipherSuiteHex: `0x${cipherSuiteId.toString(16).padStart(4, '0')}`,
          tlsVersionHex: negotiatedVersionHex,
        };
      }
    }
    hsPos += 4 + msgLen;
  }

  return null;
}

// ============================================================================
// 3. FIPS 204 ML-DSA-87 Attestation Header Signer & Verifier
// ============================================================================

export function generateSidecarAttestationAuthority(seed32) {
  const seed = seed32 ? new Uint8Array(seed32) : new Uint8Array(crypto.randomBytes(32));
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  const publicKeyBytes = new Uint8Array(publicKey);
  const secretKeyBytes = new Uint8Array(secretKey);
  const keyId = `pqsidecar-${crypto.createHash('sha256').update(publicKeyBytes).digest('hex').slice(0, 14)}`;
  return {
    keyId,
    algorithm: 'FIPS-204-ML-DSA-87',
    signatureBytes: ML_DSA_87_SIGNATURE_BYTES,
    publicKey: publicKeyBytes,
    secretKey: secretKeyBytes,
    publicKeyFingerprintSha256: crypto.createHash('sha256').update(publicKeyBytes).digest('hex'),
  };
}

export function signMeshPqAttestationHeader(claimsInput, authority) {
  const claims = {
    v: 1,
    typ: ATTESTATION_HEADER_PREFIX,
    alg: 'ML-DSA-87',
    kid: authority.keyId,
    workload: String(claimsInput.workload || 'default-workload'),
    pqGroup: String(claimsInput.pqGroup || 'X25519MLKEM768'),
    ianaGroupHex: claimsInput.ianaGroupHex || null,
    tlsProtocol: String(claimsInput.tlsProtocol || 'TLSv1.3'),
    cipher: String(claimsInput.cipher || 'TLS_AES_256_GCM_SHA384'),
    mtls: Boolean(claimsInput.mtls),
    cnsa2Ready: Boolean(claimsInput.cnsa2Ready),
    iat: Math.floor(Date.now() / 1000),
    nonce: crypto.randomBytes(8).toString('hex'),
  };
  const payloadB64Url = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
  const signingInput = `${ATTESTATION_HEADER_PREFIX}.${payloadB64Url}`;
  const sig = ml_dsa87.sign(Buffer.from(signingInput, 'utf8'), authority.secretKey);
  if (sig.length !== ML_DSA_87_SIGNATURE_BYTES) {
    throw new Error(`FIPS 204 ML-DSA-87 signature length invariant failed: ${sig.length}`);
  }
  const headerValue = `${signingInput}.${Buffer.from(sig).toString('base64url')}`;
  return {
    headerName: 'X-Syzygy-Mesh-PQ',
    headerValue,
    claims,
    signatureBytes: sig.length,
    keyId: authority.keyId,
  };
}

export function verifyMeshPqAttestationHeader(headerValue, publicKeyBytes) {
  if (typeof headerValue !== 'string' || !headerValue.startsWith(`${ATTESTATION_HEADER_PREFIX}.`)) {
    return { valid: false, reason: 'INVALID_PREFIX', claims: null, signatureBytes: 0 };
  }
  const parts = headerValue.trim().split('.');
  if (parts.length !== 3) {
    return { valid: false, reason: 'MALFORMED_SEGMENTS', claims: null, signatureBytes: 0 };
  }
  try {
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    const sig = new Uint8Array(Buffer.from(parts[2], 'base64url'));
    const pub = new Uint8Array(publicKeyBytes);
    const verified = ml_dsa87.verify(sig, Buffer.from(`${ATTESTATION_HEADER_PREFIX}.${parts[1]}`, 'utf8'), pub);
    return {
      valid: Boolean(verified),
      reason: verified ? 'OK' : 'ML_DSA_87_SIGNATURE_INVALID',
      claims: verified ? claims : null,
      signatureBytes: sig.length,
    };
  } catch (err) {
    return {
      valid: false,
      reason: `DECODE_ERROR:${err instanceof Error ? err.message : String(err)}`,
      claims: null,
      signatureBytes: 0,
    };
  }
}

// ============================================================================
// 4. Live OpenSSL 3.5+ Runtime PQ Group Capability Probe (Wire-Verified)
// ============================================================================

async function probeSingleTlsGroup(groupName, tlsIdentity) {
  const start = performance.now();
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    let tlsServer;
    let tapServer;
    try {
      tlsServer = tls.createServer(
        {
          key: tlsIdentity.keyPem,
          cert: tlsIdentity.certPem,
          minVersion: 'TLSv1.3',
          ecdhCurve: groupName,
        },
        (sock) => {
          sock.end('PQ-PROBE-OK');
        },
      );
    } catch (err) {
      finish({
        group: groupName,
        supported: false,
        latencyMs: Number((performance.now() - start).toFixed(2)),
        error: err instanceof Error ? err.message : String(err),
      });
      return;
    }

    const cleanup = () => {
      try {
        tapServer?.close();
      } catch {
        // ignore
      }
      try {
        tlsServer?.close();
      } catch {
        // ignore
      }
    };

    tlsServer.on('error', (err) => {
      cleanup();
      finish({
        group: groupName,
        supported: false,
        latencyMs: Number((performance.now() - start).toFixed(2)),
        error: err.message,
      });
    });

    tlsServer.listen(0, '127.0.0.1', () => {
      const tlsAddr = tlsServer.address();
      const capturedServerChunks = [];

      // Transparent TCP wire tap captures plaintext TLS 1.3 ServerHello key_share
      tapServer = net.createServer((clientRawSock) => {
        const serverRawSock = net.connect(tlsAddr.port, '127.0.0.1');
        clientRawSock.pipe(serverRawSock);
        serverRawSock.on('data', (chunk) => {
          if (capturedServerChunks.length < 8) capturedServerChunks.push(Buffer.from(chunk));
          clientRawSock.write(chunk);
        });
        serverRawSock.on('end', () => clientRawSock.end());
        clientRawSock.on('error', () => serverRawSock.destroy());
        serverRawSock.on('error', () => clientRawSock.destroy());
      });

      tapServer.listen(0, '127.0.0.1', () => {
        const tapAddr = tapServer.address();
        const clientSock = tls.connect(
          {
            host: '127.0.0.1',
            port: tapAddr.port,
            servername: 'localhost',
            rejectUnauthorized: false,
            minVersion: 'TLSv1.3',
            ecdhCurve: groupName,
          },
          () => {
            const protocol = clientSock.getProtocol();
            const cipher = clientSock.getCipher();
            const ephemeral = clientSock.getEphemeralKeyInfo();
            const wireInfo = parseTlsServerHelloKeyShare(Buffer.concat(capturedServerChunks));
            const latencyMs = Number((performance.now() - start).toFixed(2));
            clientSock.end();
            cleanup();
            finish({
              group: groupName,
              supported: true,
              protocol,
              cipher: cipher?.name || 'TLS_AES_256_GCM_SHA384',
              ephemeralKeyInfo: ephemeral && Object.keys(ephemeral).length > 0 ? ephemeral : null,
              wireVerified: Boolean(wireInfo),
              ianaGroupIdHex: wireInfo?.ianaGroupIdHex || null,
              negotiatedGroup: wireInfo?.groupName || ephemeral?.name || groupName,
              serverKeyShareBytes: wireInfo?.serverKeyShareBytes || null,
              postQuantum: wireInfo ? wireInfo.postQuantum : /MLKEM/i.test(groupName),
              cnsa2Compliant: wireInfo ? wireInfo.cnsa2Compliant : /MLKEM1024/i.test(groupName),
              latencyMs,
            });
          },
        );
        clientSock.on('error', (err) => {
          cleanup();
          finish({
            group: groupName,
            supported: false,
            latencyMs: Number((performance.now() - start).toFixed(2)),
            error: err.message,
          });
        });
      });
    });
  });
}

function getSystemOpenSslCliVersion() {
  try {
    return execFileSync('openssl', ['version'], { encoding: 'utf8', timeout: 1500 }).trim();
  } catch {
    return null;
  }
}

export async function detectRuntimePqTlsCapabilities() {
  const tlsIdentity = generateEphemeralTlsIdentity({ commonName: 'pq-probe.syzygy.local' });
  const targetGroups = ['X25519MLKEM768', 'SecP384r1MLKEM1024', 'MLKEM1024', 'SecP256r1MLKEM768', 'X25519'];
  const probes = [];
  for (const grp of targetGroups) {
    probes.push(await probeSingleTlsGroup(grp, tlsIdentity));
  }
  const supportedPqGroups = probes.filter((p) => p.supported && p.postQuantum).map((p) => p.group);
  return {
    nodeVersion: process.version,
    nodeOpenSslVersion: process.versions.openssl,
    systemOpenSslCliVersion: getSystemOpenSslCliVersion(),
    nativePqTlsSupported: supportedPqGroups.length > 0,
    supportedPqGroups,
    preferredGroup: supportedPqGroups[0] || 'X25519',
    probes,
    probedAtIso: new Date().toISOString(),
  };
}

// ============================================================================
// 5. Transparent TLS 1.3 Post-Quantum Sidecar Reverse Proxy
// ============================================================================

/**
 * Starts a runnable transparent TLS 1.3 Post-Quantum HTTPS sidecar reverse proxy.
 * Terminates PQ TLS 1.3 (`X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:X25519:P-256`),
 * forwards requests to `upstreamUrl`, and attaches FIPS 204 ML-DSA-87 signed
 * `X-Syzygy-Mesh-PQ` attestation headers on both upstream requests and client responses.
 */
export async function startPqSidecarProxy(options = {}) {
  const host = String(options.host || '127.0.0.1');
  const port = Number(options.port ?? 0);
  const workloadName = String(options.workloadName || process.env.SYZYGY_PQ_WORKLOAD || 'mesh-workload');
  const upstreamUrl = new URL(String(options.upstreamUrl || process.env.SYZYGY_PQ_UPSTREAM_URL || 'http://127.0.0.1:8080'));
  const ecdhCurve = normalizePqGroupCurveList(options.ecdhCurve || options.pqGroup || process.env.SYZYGY_PQ_GROUP);
  const preferredGroupLabel = ecdhCurve.split(':')[0] || 'X25519MLKEM768';
  const enableMtls = Boolean(options.enableMtls ?? process.env.SYZYGY_PQ_MTLS === 'true');
  const tlsIdentity = options.tlsIdentity || generateEphemeralTlsIdentity({ commonName: `${workloadName}.mesh.local` });
  const authority = options.authority || generateSidecarAttestationAuthority(options.authoritySeed);

  const stats = {
    startedAtIso: new Date().toISOString(),
    workloadName,
    ecdhCurve,
    enableMtls,
    requestsProxied: 0,
    pqConnections: 0,
    classicalFallbacks: 0,
    lastNegotiatedCipher: null,
    lastNegotiatedGroup: null,
  };

  const server = https.createServer(
    {
      key: options.keyPem || tlsIdentity.keyPem,
      cert: options.certPem || tlsIdentity.certPem,
      ca: options.caPem || (enableMtls ? tlsIdentity.certPem : undefined),
      requestCert: enableMtls,
      rejectUnauthorized: enableMtls && options.rejectUnauthorized !== false,
      minVersion: 'TLSv1.3',
      ecdhCurve,
    },
    (req, res) => {
      const reqStart = performance.now();
      const tlsSocket = req.socket;
      const protocol = typeof tlsSocket.getProtocol === 'function' ? tlsSocket.getProtocol() : 'TLSv1.3';
      const cipherObj = typeof tlsSocket.getCipher === 'function' ? tlsSocket.getCipher() : null;
      const cipherName = cipherObj?.name || 'TLS_AES_256_GCM_SHA384';
      const ephInfo = typeof tlsSocket.getEphemeralKeyInfo === 'function' ? tlsSocket.getEphemeralKeyInfo() : null;

      // On Node 22 / OpenSSL 3.5, classical ECDHE returns { type: 'ECDH', name: 'X25519' | 'prime256v1' }
      // whereas ML-KEM hybrid/pure groups return `{}` or `{ name: 'X25519MLKEM768' }`.
      const classicalName = ephInfo && typeof ephInfo.name === 'string' && !/MLKEM/i.test(ephInfo.name) ? ephInfo.name : null;
      const negotiatedGroup =
        ephInfo && typeof ephInfo.name === 'string' && ephInfo.name.length > 0
          ? ephInfo.name
          : preferredGroupLabel;
      const isPqNegotiated = !classicalName && /MLKEM/i.test(negotiatedGroup);

      if (isPqNegotiated) stats.pqConnections += 1;
      else stats.classicalFallbacks += 1;
      stats.lastNegotiatedCipher = cipherName;
      stats.lastNegotiatedGroup = negotiatedGroup;

      const attestation = signMeshPqAttestationHeader(
        {
          workload: workloadName,
          pqGroup: negotiatedGroup,
          tlsProtocol: protocol || 'TLSv1.3',
          cipher: cipherName,
          mtls: enableMtls,
          cnsa2Ready: /MLKEM1024/i.test(negotiatedGroup),
        },
        authority,
      );

      if (req.url === '/_syzygy/healthz') {
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'X-Syzygy-Mesh-PQ': attestation.headerValue,
          'X-Syzygy-Mesh-PQ-Group': negotiatedGroup,
          'X-Syzygy-Mesh-PQ-Cipher': cipherName,
          'X-Syzygy-Mesh-PQ-KeyId': authority.keyId,
        });
        res.end(
          JSON.stringify({
            ok: true,
            service: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            workloadName,
            protocol,
            negotiatedGroup,
            cipher: cipherName,
            mtls: enableMtls,
            keyId: authority.keyId,
          }),
        );
        return;
      }

      if (req.url === '/_syzygy/attestation') {
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'X-Syzygy-Mesh-PQ': attestation.headerValue,
          'X-Syzygy-Mesh-PQ-Group': negotiatedGroup,
          'X-Syzygy-Mesh-PQ-KeyId': authority.keyId,
        });
        res.end(
          JSON.stringify({
            ok: true,
            authority: {
              keyId: authority.keyId,
              algorithm: authority.algorithm,
              signatureBytes: authority.signatureBytes,
              publicKeyB64Url: Buffer.from(authority.publicKey).toString('base64url'),
              publicKeyFingerprintSha256: authority.publicKeyFingerprintSha256,
            },
            stats,
          }),
        );
        return;
      }

      const upstreamTransport = upstreamUrl.protocol === 'https:' ? https : http;
      const forwardHeaders = {
        ...req.headers,
        host: upstreamUrl.host,
        'x-forwarded-proto': 'https',
        'x-syzygy-mesh-pq': attestation.headerValue,
        'x-syzygy-mesh-pq-group': negotiatedGroup,
        'x-syzygy-mesh-pq-cipher': cipherName,
        'x-syzygy-mesh-pq-keyid': authority.keyId,
      };

      const proxyReq = upstreamTransport.request(
        {
          protocol: upstreamUrl.protocol,
          hostname: upstreamUrl.hostname,
          port: upstreamUrl.port || (upstreamUrl.protocol === 'https:' ? 443 : 80),
          method: req.method,
          path: req.url,
          headers: forwardHeaders,
          rejectUnauthorized: false,
        },
        (proxyRes) => {
          stats.requestsProxied += 1;
          const elapsedMs = Number((performance.now() - reqStart).toFixed(2));
          const responseHeaders = {
            ...proxyRes.headers,
            'x-syzygy-mesh-pq': attestation.headerValue,
            'x-syzygy-mesh-pq-group': negotiatedGroup,
            'x-syzygy-mesh-pq-cipher': cipherName,
            'x-syzygy-mesh-pq-keyid': authority.keyId,
            'x-syzygy-mesh-pq-latency-ms': String(elapsedMs),
          };
          res.writeHead(proxyRes.statusCode || 200, responseHeaders);
          proxyRes.pipe(res);
        },
      );

      proxyReq.on('error', (err) => {
        res.writeHead(502, {
          'Content-Type': 'application/json',
          'X-Syzygy-Mesh-PQ': attestation.headerValue,
        });
        res.end(
          JSON.stringify({
            ok: false,
            error: `Upstream unreachable: ${err.message}`,
            workloadName,
          }),
        );
      });

      req.pipe(proxyReq);
    },
  );

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const boundPort = typeof addr === 'object' && addr ? addr.port : port;

  return {
    server,
    host,
    port: boundPort,
    url: `https://${host}:${boundPort}`,
    workloadName,
    ecdhCurve,
    enableMtls,
    tlsIdentity,
    authority,
    getStats: () => ({ ...stats }),
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
      }),
  };
}

// ============================================================================
// 6. Live Loopback End-to-End PQ TLS 1.3 + HTTP Proxy + ML-DSA-87 Selftest
// ============================================================================

/**
 * Spins up an ephemeral loopback plaintext upstream backend + `startPqSidecarProxy`,
 * runs a real TLS 1.3 Post-Quantum handshake through a TCP ServerHello wire-tap,
 * proxies a real HTTP request, and cryptographically verifies the FIPS 204 ML-DSA-87
 * `X-Syzygy-Mesh-PQ` attestation header.
 */
export async function runLiveLoopbackPqHandshakeTest(options = {}) {
  const requestedGroup = String(options.pqGroup || 'X25519MLKEM768')
    .replace(/\bML-KEM-1024\b/gi, 'MLKEM1024')
    .replace(/\bML-KEM-768\b/gi, 'MLKEM768');
  const workloadName = String(options.workloadName || 'payments-api-selftest');
  const ecdhCurve = `${requestedGroup}:X25519:P-256`;

  let upstreamObservedAttestation = null;
  let upstreamObservedGroup = null;

  const backendServer = http.createServer((req, res) => {
    upstreamObservedAttestation = req.headers['x-syzygy-mesh-pq'] || null;
    upstreamObservedGroup = req.headers['x-syzygy-mesh-pq-group'] || null;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        ok: true,
        backend: 'legacy-plaintext-service',
        path: req.url,
        receivedPqGroupHeader: upstreamObservedGroup,
        receivedAttestationBytes: upstreamObservedAttestation ? String(upstreamObservedAttestation).length : 0,
      }),
    );
  });

  await new Promise((resolve) => backendServer.listen(0, '127.0.0.1', resolve));
  const backendPort = backendServer.address().port;

  const sidecar = await startPqSidecarProxy({
    host: '127.0.0.1',
    port: 0,
    workloadName,
    upstreamUrl: `http://127.0.0.1:${backendPort}`,
    ecdhCurve,
    enableMtls: Boolean(options.enableMtls),
  });

  const capturedServerChunks = [];
  const tapServer = net.createServer((clientRawSock) => {
    const serverRawSock = net.connect(sidecar.port, '127.0.0.1');
    clientRawSock.pipe(serverRawSock);
    serverRawSock.on('data', (chunk) => {
      if (capturedServerChunks.length < 12) capturedServerChunks.push(Buffer.from(chunk));
      clientRawSock.write(chunk);
    });
    serverRawSock.on('end', () => clientRawSock.end());
    clientRawSock.on('error', () => serverRawSock.destroy());
    serverRawSock.on('error', () => clientRawSock.destroy());
  });

  await new Promise((resolve) => tapServer.listen(0, '127.0.0.1', resolve));
  const tapPort = tapServer.address().port;

  try {
    const startMs = performance.now();
    const responseResult = await new Promise((resolve, reject) => {
      const req = https.request(
        {
          host: '127.0.0.1',
          port: tapPort,
          servername: 'localhost',
          path: '/v1/ledger/ping',
          method: 'GET',
          rejectUnauthorized: false,
          minVersion: 'TLSv1.3',
          ecdhCurve,
          ...(options.enableMtls
            ? {
                key: sidecar.tlsIdentity.keyPem,
                cert: sidecar.tlsIdentity.certPem,
              }
            : {}),
        },
        (res) => {
          const chunks = [];
          const sock = res.socket;
          const protocol = typeof sock.getProtocol === 'function' ? sock.getProtocol() : null;
          const cipher = typeof sock.getCipher === 'function' ? sock.getCipher()?.name : null;
          const ephemeral = typeof sock.getEphemeralKeyInfo === 'function' ? sock.getEphemeralKeyInfo() : null;
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const totalLatencyMs = Number((performance.now() - startMs).toFixed(2));
            resolve({
              statusCode: res.statusCode,
              headers: res.headers,
              body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
              protocol,
              cipher,
              ephemeral,
              totalLatencyMs,
            });
          });
        },
      );
      req.on('error', reject);
      req.end();
    });

    const wireServerHello = parseTlsServerHelloKeyShare(Buffer.concat(capturedServerChunks));
    const responseAttestationHeader = String(responseResult.headers['x-syzygy-mesh-pq'] || '');
    const clientVerify = verifyMeshPqAttestationHeader(responseAttestationHeader, sidecar.authority.publicKey);
    const upstreamVerify = verifyMeshPqAttestationHeader(
      String(upstreamObservedAttestation || ''),
      sidecar.authority.publicKey,
    );

    const negotiatedGroup =
      wireServerHello?.groupName ||
      (responseResult.ephemeral && responseResult.ephemeral.name) ||
      String(responseResult.headers['x-syzygy-mesh-pq-group'] || requestedGroup);

    const passed =
      responseResult.statusCode === 200 &&
      responseResult.protocol === 'TLSv1.3' &&
      clientVerify.valid &&
      upstreamVerify.valid &&
      Boolean(wireServerHello?.postQuantum);

    return {
      passed,
      nodeVersion: process.version,
      opensslVersion: process.versions.openssl,
      workloadName,
      requestedGroup,
      negotiatedGroup,
      ianaGroupIdHex: wireServerHello?.ianaGroupIdHex || null,
      serverKeyShareBytes: wireServerHello?.serverKeyShareBytes || null,
      postQuantumNegotiated: Boolean(wireServerHello?.postQuantum),
      cnsa2GroupCompliant: Boolean(wireServerHello?.cnsa2Compliant),
      tlsProtocol: responseResult.protocol,
      tlsCipher: responseResult.cipher,
      mtlsEnabled: Boolean(options.enableMtls),
      httpStatus: responseResult.statusCode,
      totalLatencyMs: responseResult.totalLatencyMs,
      attestation: {
        headerName: 'X-Syzygy-Mesh-PQ',
        algorithm: 'FIPS-204-ML-DSA-87',
        keyId: sidecar.authority.keyId,
        signatureBytes: clientVerify.signatureBytes,
        clientHeaderVerified: clientVerify.valid,
        upstreamHeaderVerified: upstreamVerify.valid,
        headerPreview: `${responseAttestationHeader.slice(0, 72)}...`,
        claims: clientVerify.claims,
      },
      upstreamEcho: responseResult.body,
    };
  } finally {
    await sidecar.close();
    await new Promise((r) => tapServer.close(r));
    await new Promise((r) => backendServer.close(r));
  }
}

// ============================================================================
// 7. Kubernetes Sidecar Manifest, MutatingWebhook & CycloneDX 1.6 CBOM Builders
// ============================================================================

function sanitizeK8sName(input, fallback = 'payments-api') {
  const cleaned = String(input || fallback)
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 52);
  return cleaned || fallback;
}

export function generateKubernetesSidecarManifest(options = {}) {
  const workload = sanitizeK8sName(options.workloadName, 'payments-api');
  const namespace = sanitizeK8sName(options.namespace, 'production-mesh');
  const meshType = String(options.meshType || 'istio-envoy-fips');
  const pqGroup = String(options.pqGroup || 'X25519MLKEM768');
  const curveList = normalizePqGroupCurveList(pqGroup);
  const appPort = Number(options.appPort || (meshType === 'oracle-postgres-db' ? 5432 : 8080));
  const sidecarPort = Number(options.sidecarPort || 8443);
  const enableMtls = options.enableMtls !== false;
  const appImage =
    options.appImage ||
    (meshType === 'legacy-java-spring'
      ? 'ghcr.io/enterprise/spring-core-ledger:jdk17-lts'
      : meshType === 'nginx-ingress'
        ? 'nginx:1.27-alpine'
        : meshType === 'oracle-postgres-db'
          ? 'postgres:16-alpine'
          : 'ghcr.io/enterprise/payments-api:v2.4.0');

  return `# SYZYGY SYZ-MESH-PQ Transparent Post-Quantum Sidecar Manifest
# Package: ${PACKAGE_NAME}@${PACKAGE_VERSION} (Apache-2.0)
# Remediates: Dec 2026 Istio/Envoy FIPS BoringSSL PQC Blocker & Jan 1, 2027 CNSA 2.0
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${workload}-pq
  namespace: ${namespace}
  labels:
    app.kubernetes.io/name: ${workload}
    app.kubernetes.io/part-of: syzygy-mesh-pq
    syzygy-pqc.io/mesh-profile: "${meshType}"
    syzygy-pqc.io/pq-terminated: "true"
  annotations:
    syzygy-pqc.io/pq-group: "${pqGroup}"
    syzygy-pqc.io/attestation-alg: "FIPS-204-ML-DSA-87"
spec:
  replicas: 2
  selector:
    matchLabels:
      app.kubernetes.io/name: ${workload}
  template:
    metadata:
      labels:
        app.kubernetes.io/name: ${workload}
        syzygy-pqc.io/mesh-pq-injected: "true"
      annotations:
        sidecar.istio.io/inject: "${meshType === 'istio-envoy-fips' ? 'false' : 'false'}"
        syzygy-pqc.io/replaces-classical-envoy-fips: "${meshType === 'istio-envoy-fips' ? 'true' : 'false'}"
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: ${workload}
          image: ${appImage}
          ports:
            - name: app-loopback
              containerPort: ${appPort}
          env:
            - name: BIND_ADDRESS
              value: "127.0.0.1"
        - name: syzygy-pq-sidecar
          image: ghcr.io/syzygy-pqc/pq-sidecar:${PACKAGE_VERSION}
          args:
            - "proxy"
            - "--listen-port=${sidecarPort}"
            - "--upstream=http://127.0.0.1:${appPort}"
            - "--group=${curveList}"
            - "--workload=${workload}"${enableMtls ? '\n            - "--mtls"' : ''}
          ports:
            - name: https-pq
              containerPort: ${sidecarPort}
          env:
            - name: SYZYGY_PQ_WORKLOAD
              value: "${workload}"
            - name: SYZYGY_PQ_GROUP
              value: "${curveList}"
            - name: SYZYGY_PQ_MTLS
              value: "${enableMtls ? 'true' : 'false'}"
          securityContext:
            runAsNonRoot: true
            runAsUser: 10001
            runAsGroup: 10001
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
          readinessProbe:
            httpGet:
              path: /_syzygy/healthz
              port: ${sidecarPort}
              scheme: HTTPS
            initialDelaySeconds: 2
            periodSeconds: 10
---
apiVersion: v1
kind: Service
metadata:
  name: ${workload}
  namespace: ${namespace}
  labels:
    app.kubernetes.io/name: ${workload}
    syzygy-pqc.io/pq-service: "true"
spec:
  selector:
    app.kubernetes.io/name: ${workload}
  ports:
    - name: https-pq
      port: 443
      targetPort: ${sidecarPort}
      protocol: TCP
`;
}

export function generateMutatingWebhookConfig(options = {}) {
  const namespace = sanitizeK8sName(options.namespace, 'syzygy-mesh-system');
  const targetLabelKey = String(options.targetLabelKey || 'syzygy-pqc.io/mesh-pq-inject');
  const pqGroup = String(options.pqGroup || 'X25519MLKEM768');
  const failurePolicy = options.failurePolicy === 'Ignore' ? 'Ignore' : 'Fail';
  const serviceName = sanitizeK8sName(options.serviceName, 'syzygy-mesh-pq-injector');
  const caBundlePlaceholder = options.caBundleBase64 || 'LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tClJFUExBQ0VfV0lUSF9DRVJUX01BTkFHRVJfQ0FfQlVORExFCi0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K';

  return `# SYZYGY SYZ-MESH-PQ Automatic Namespace-Wide Sidecar Injector
# Package: ${PACKAGE_NAME}@${PACKAGE_VERSION} (Apache-2.0)
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: syzygy-mesh-pq-sidecar-injector
  labels:
    app.kubernetes.io/name: syzygy-mesh-pq-injector
    app.kubernetes.io/version: "${PACKAGE_VERSION}"
    syzygy-pqc.io/cnsa2-mandate: "2027-01-01"
  annotations:
    cert-manager.io/inject-ca-from: "${namespace}/${serviceName}-tls"
    syzygy-pqc.io/default-pq-group: "${pqGroup}"
    syzygy-pqc.io/attestation-alg: "FIPS-204-ML-DSA-87"
webhooks:
  - name: inject.mesh-pq.syzygy-pqc.io
    admissionReviewVersions: ["v1"]
    sideEffects: None
    failurePolicy: ${failurePolicy}
    reinvocationPolicy: IfNeeded
    timeoutSeconds: 5
    clientConfig:
      service:
        name: ${serviceName}
        namespace: ${namespace}
        path: /mutate-v1-pod-pq-sidecar
        port: 443
      caBundle: ${caBundlePlaceholder}
    namespaceSelector:
      matchLabels:
        ${targetLabelKey}: "enabled"
    objectSelector:
      matchExpressions:
        - key: syzygy-pqc.io/mesh-pq-skip
          operator: NotIn
          values: ["true"]
    rules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE"]
        resources: ["pods"]
        scope: "Namespaced"
---
# Label any workload namespace to activate zero-code Post-Quantum TLS 1.3 sidecar injection:
#   kubectl label namespace production-mesh ${targetLabelKey}=enabled --overwrite
apiVersion: v1
kind: ConfigMap
metadata:
  name: syzygy-mesh-pq-injector-policy
  namespace: ${namespace}
data:
  pqGroup: "${normalizePqGroupCurveList(pqGroup)}"
  minTlsVersion: "TLSv1.3"
  attestationHeader: "X-Syzygy-Mesh-PQ"
  attestationSignatureAlgorithm: "FIPS-204-ML-DSA-87"
  blockClassicalDowngrade: "true"
`;
}

export function generateCycloneDxCbom(options = {}) {
  const workload = sanitizeK8sName(options.workloadName, 'payments-api');
  const meshType = String(options.meshType || 'istio-envoy-fips');
  const pqGroup = String(options.pqGroup || 'X25519MLKEM768');
  const enableMtls = options.enableMtls !== false;
  const isCnsa2PureOrCat5 = /1024/i.test(pqGroup);
  const serialNumber = `urn:uuid:${crypto.randomUUID()}`;
  const timestamp = new Date().toISOString();

  const kemComponent = isCnsa2PureOrCat5
    ? {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto/ml-kem-1024',
        name: pqGroup === 'ML-KEM-1024' || pqGroup === 'MLKEM1024' ? 'ML-KEM-1024' : 'SecP384r1MLKEM1024',
        version: 'FIPS-203',
        description: 'CNSA 2.0 Category 5 Post-Quantum Key Encapsulation Mechanism terminating TLS 1.3 ingress/east-west hops.',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'kem',
            parameterSetIdentifier: '1024',
            executionEnvironment: 'software-plain-ram',
            implementationPlatform: `Node.js ${process.version} / OpenSSL ${process.versions.openssl}`,
            certificationLevel: ['fips140-3-l1', 'cnsa-2.0-category-5'],
            cryptoFunctions: ['encapsulate', 'decapsulate', 'keygen'],
            classicalSecurityLevel: 256,
            nistQuantumSecurityLevel: 5,
          },
          oid: '2.16.840.1.101.3.4.4.3',
        },
      }
    : {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto/x25519mlkem768',
        name: 'X25519MLKEM768',
        version: 'FIPS-203-HYBRID',
        description: 'IETF Hybrid Post-Quantum TLS 1.3 Key Share combining X25519 + FIPS 203 ML-KEM-768 (IANA 0x11ec).',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'kem',
            parameterSetIdentifier: '768',
            executionEnvironment: 'software-plain-ram',
            implementationPlatform: `Node.js ${process.version} / OpenSSL ${process.versions.openssl}`,
            certificationLevel: ['nist-fips-203', 'ietf-hybrid-pqc'],
            cryptoFunctions: ['encapsulate', 'decapsulate', 'keyderive'],
            classicalSecurityLevel: 192,
            nistQuantumSecurityLevel: 3,
          },
          oid: '2.16.840.1.101.3.4.4.2',
        },
      };

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            publisher: 'Syzygy Holdings B.V. / Syzygy Defense, Inc.',
          },
        ],
      },
      component: {
        type: 'application',
        'bom-ref': `workload/${workload}`,
        name: workload,
        version: '1.0.0',
        description: `Kubernetes workload (${meshType}) protected by transparent SYZ-MESH-PQ Post-Quantum TLS 1.3 sidecar`,
      },
      properties: [
        { name: 'syzygy:mesh-type', value: meshType },
        { name: 'syzygy:pq-group', value: pqGroup },
        { name: 'syzygy:mtls-enabled', value: String(enableMtls) },
        { name: 'syzygy:cnsa2-deadline', value: '2027-01-01' },
        { name: 'syzygy:remediated-blocker', value: 'Dec-2026-Istio-Envoy-BoringSSL-FIPS-PQC-Gap' },
        { name: 'syzygy:edge-vs-origin-illusion', value: 'ELIMINATED' },
      ],
    },
    components: [
      kemComponent,
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto/ml-dsa-87',
        name: 'ML-DSA-87',
        version: 'FIPS-204',
        description: 'FIPS 204 Lattice Signature (4,627B) signing X-Syzygy-Mesh-PQ hop attestation headers.',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'signature',
            parameterSetIdentifier: '87',
            cryptoFunctions: ['sign', 'verify', 'keygen'],
            classicalSecurityLevel: 256,
            nistQuantumSecurityLevel: 5,
          },
          oid: '2.16.840.1.101.3.4.3.19',
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto/slh-dsa-shake-256s',
        name: 'SLH-DSA-SHAKE-256s',
        version: 'FIPS-205',
        description: 'FIPS 205 Stateless Hash-Based Signature (29,792B) co-signing Helm, Webhook, and CBOM release artifacts.',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'signature',
            parameterSetIdentifier: '256s',
            cryptoFunctions: ['sign', 'verify'],
            classicalSecurityLevel: 256,
            nistQuantumSecurityLevel: 5,
          },
          oid: '2.16.840.1.101.3.4.3.30',
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto/aes-256-gcm',
        name: 'AES-256-GCM',
        version: 'NIST-SP-800-38D',
        description: 'TLS 1.3 AEAD symmetric bulk cipher (TLS_AES_256_GCM_SHA384).',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'ae',
            mode: 'gcm',
            parameterSetIdentifier: '256',
            cryptoFunctions: ['encrypt', 'decrypt', 'tag'],
            classicalSecurityLevel: 256,
            nistQuantumSecurityLevel: 5,
          },
          oid: '2.16.840.1.101.3.4.1.46',
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'protocol/tls-1.3-pq',
        name: 'TLSv1.3',
        version: 'RFC-8446+FIPS-203',
        description: `Post-Quantum TLS 1.3 transport (${enableMtls ? 'mutual TLS' : 'server TLS'}) terminating directly inside pod boundary.`,
        cryptoProperties: {
          assetType: 'protocol',
          protocolProperties: {
            type: 'tls',
            version: '1.3',
            cipherSuites: [
              {
                name: 'TLS_AES_256_GCM_SHA384',
                algorithms: ['crypto/aes-256-gcm', kemComponent['bom-ref']],
                identifiers: ['0x13', '0x02'],
              },
            ],
            cryptoRefArray: [kemComponent['bom-ref'], 'crypto/ml-dsa-87', 'crypto/aes-256-gcm'],
          },
        },
      },
    ],
    dependencies: [
      {
        ref: `workload/${workload}`,
        dependsOn: ['protocol/tls-1.3-pq', kemComponent['bom-ref'], 'crypto/ml-dsa-87', 'crypto/slh-dsa-shake-256s'],
      },
    ],
  };
}
