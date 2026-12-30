/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/pq-sidecar v1.1.0
 * Drop-In Transparent TLS 1.3 Post-Quantum Sidecar Proxy (HTTP + Raw TCP) & Kubernetes Mesh Toolkit
 *
 * Hardened v1.1.0 Cryptographic & Operational Guarantees:
 *  - Wire-verified RFC 8446 ServerHello `key_share` inspection on EVERY incoming TLS connection
 *    via an in-process TCP wire-tap bridge (skipping HelloRetryRequest magic randoms, detecting
 *    exact negotiated IANA NamedGroup `0x11EC`/`0x11ED`/`0x0202` vs classical `0x001D`/`0x0017`
 *    vs session resumption — NEVER forging `cnsa2Ready: true` or `MLKEM1024` on classical fallbacks!)
 *  - Strict `blockClassicalDowngrade: true` option strips classical curves so OpenSSL fails closed
 *  - Dedicated non-mTLS `healthPort` (default 8081) for Kubernetes readiness/liveness probes so
 *    mTLS on traffic port 8443 never triggers Day-1 Kubelet CrashLoopBackOff
 *  - Raw TCP stream proxy mode (`mode: 'tcp'`) for PostgreSQL / Oracle / gRPC / arbitrary TCP upstreams
 *  - Upstream HTTPS TLS validation enforced (`rejectUnauthorized: true` by default; explicit opt-in only)
 *  - FIPS 204 `ML-DSA-87` (4,627 B) signed `X-Syzygy-Mesh-PQ` headers with 128-bit nonce, `iat` TTL,
 *    and bounded replay cache in `verifyMeshPqAttestationHeader()`
 *  - Separate Root CA (`cA: TRUE`) + Leaf (`cA: FALSE`) X.509 v3 mTLS certificate generator
 *  - Honest CycloneDX 1.6 CBOM (zero phantom SLH-DSA / uncertified FIPS-140-3 claims) + SARIF 2.1.0
 */

import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

export const PACKAGE_NAME = '@syzygy-pqc/pq-sidecar';
export const PACKAGE_VERSION = '1.1.0';
export const ATTESTATION_HEADER_PREFIX = 'syz-mesh-pq1';
export const DEFAULT_PQ_ECDH_CURVES = 'X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:X25519:P-256';
export const STRICT_PQ_ONLY_ECDH_CURVES = 'MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768';
export const ML_DSA_87_SIGNATURE_BYTES = 4627;

// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic random
const HRR_MAGIC_RANDOM_HEX = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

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
    expectedServerShareBytes: 1120,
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

export function normalizePqGroupCurveList(pqGroupInput, options = {}) {
  const blockClassical = Boolean(options.blockClassicalDowngrade);
  const raw = String(pqGroupInput || (blockClassical ? STRICT_PQ_ONLY_ECDH_CURVES : DEFAULT_PQ_ECDH_CURVES)).trim();
  if (!raw) return blockClassical ? STRICT_PQ_ONLY_ECDH_CURVES : DEFAULT_PQ_ECDH_CURVES;

  const normalized = raw
    .replace(/\bML-KEM-1024\b/gi, 'MLKEM1024')
    .replace(/\bML-KEM-768\b/gi, 'MLKEM768')
    .replace(/\bML-KEM-512\b/gi, 'MLKEM512');

  if (blockClassical) {
    const tokens = normalized
      .split(':')
      .map((t) => t.trim())
      .filter((t) => t.length > 0 && /MLKEM/i.test(t));
    if (tokens.length === 0) {
      throw new Error(
        `blockClassicalDowngrade=true requires at least one FIPS 203 ML-KEM group (received "${pqGroupInput}").`,
      );
    }
    return Array.from(new Set(tokens)).join(':');
  }

  if (normalized === 'MLKEM1024') {
    return 'MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-256';
  }
  if (normalized === 'X25519MLKEM768') {
    return 'X25519MLKEM768:X25519:P-256';
  }
  return normalized;
}

// ============================================================================
// 1. Pure-Node ASN.1 DER X.509 v3 CA & Leaf Certificate Generator (cA: FALSE on leafs!)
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

function derBitString(buf, unusedBits = 0) {
  return derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), buf]));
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

function buildX509Cert({ commonName, organization, dnsNames, isCa, validityDays, subjectPublicKey, issuerNameDer, issuerKey }) {
  const spkiDer = subjectPublicKey.export({ type: 'spki', format: 'der' });
  const sigAlg = derSeq(derOid('1.2.840.10045.4.3.2')); // ecdsa-with-SHA256
  const versionV3 = derExplicit(0, derInt(2));
  const serial = derInt(Buffer.concat([Buffer.from([0x01]), crypto.randomBytes(15)]));
  const subjectName = derSeq(
    derSet(derSeq(derOid('2.5.4.10'), derUtf8(organization || 'SYZYGY Mesh-PQ Sidecar'))),
    derSet(derSeq(derOid('2.5.4.3'), derUtf8(commonName))),
  );
  const effectiveIssuerName = issuerNameDer || subjectName;

  const notBefore = new Date(Date.now() - 60_000);
  const notAfter = new Date(Date.now() + validityDays * 86_400_000);
  const validity = derSeq(derUtcTime(notBefore), derUtcTime(notAfter));

  // BasicConstraints: cA=TRUE ONLY for CA certificates, cA=FALSE for leaf certificates!
  const basicConstraintsVal = isCa ? derSeq(Buffer.from([0x01, 0x01, 0xff])) : derSeq();
  const basicConstraintsExt = derSeq(
    derOid('2.5.29.19'),
    Buffer.from([0x01, 0x01, 0xff]), // critical: TRUE
    derOctet(basicConstraintsVal),
  );

  // KeyUsage: keyCertSign+cRLSign (0x06) for CA; digitalSignature+keyEncipherment (0xa0) for leaf
  const keyUsageExt = derSeq(
    derOid('2.5.29.15'),
    Buffer.from([0x01, 0x01, 0xff]),
    derOctet(isCa ? derBitString(Buffer.from([0x06]), 1) : derBitString(Buffer.from([0xa0]), 5)),
  );

  const extList = [basicConstraintsExt, keyUsageExt];
  if (!isCa) {
    // ExtendedKeyUsage: serverAuth + clientAuth
    const ekuExt = derSeq(
      derOid('2.5.29.37'),
      derOctet(derSeq(derOid('1.3.6.1.5.5.7.3.1'), derOid('1.3.6.1.5.5.7.3.2'))),
    );
    const sanEntries = [
      ...dnsNames.map((dns) => derTag(0x82, Buffer.from(dns, 'ascii'))),
      derTag(0x87, Buffer.from([127, 0, 0, 1])),
    ];
    const sanExt = derSeq(derOid('2.5.29.17'), derOctet(derSeq(...sanEntries)));
    extList.push(ekuExt, sanExt);
  }

  const extensions = derExplicit(3, derSeq(...extList));
  const tbsCert = derSeq(versionV3, serial, sigAlg, effectiveIssuerName, validity, subjectName, spkiDer, extensions);
  const sigDer = crypto.sign('sha256', tbsCert, issuerKey);
  const certDer = derSeq(tbsCert, sigAlg, derBitString(sigDer));
  return {
    certDer,
    certPem: toPem('CERTIFICATE', certDer),
    subjectNameDer: subjectName,
    fingerprintSha256: crypto.createHash('sha256').update(certDer).digest('hex'),
    notBeforeIso: notBefore.toISOString(),
    notAfterIso: notAfter.toISOString(),
  };
}

/**
 * Generates an ephemeral X.509 v3 ECDSA P-256 leaf identity with `BasicConstraints: cA: FALSE`.
 * Pass `isCa: true` explicitly only when minting a CA certificate.
 */
export function generateEphemeralTlsIdentity(options = {}) {
  const commonName = String(options.commonName || 'localhost').slice(0, 64);
  const dnsNames = Array.from(new Set(['localhost', commonName, ...(options.dnsNames || [])])).filter(Boolean);
  const validityDays = Math.max(1, Math.min(365, Number(options.validityDays || 30)));
  const isCa = options.isCa === true;

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const built = buildX509Cert({
    commonName,
    organization: options.organization || 'SYZYGY Mesh-PQ Sidecar',
    dnsNames,
    isCa,
    validityDays,
    subjectPublicKey: publicKey,
    issuerNameDer: options.issuerNameDer,
    issuerKey: options.issuerKey || privateKey,
  });

  return {
    commonName,
    isCa,
    certPem: built.certPem,
    keyPem,
    fingerprintSha256: built.fingerprintSha256,
    notBeforeIso: built.notBeforeIso,
    notAfterIso: built.notAfterIso,
    subjectNameDer: built.subjectNameDer,
    privateKeyObj: privateKey,
  };
}

/**
 * Generates a proper ephemeral mTLS PKI bundle: distinct Root CA (`cA: TRUE`) signing
 * separate Server Leaf (`cA: FALSE`) and Client Leaf (`cA: FALSE`) certificates.
 */
export function generateEphemeralMtlsBundle(options = {}) {
  const serverCn = String(options.serverCommonName || 'localhost').slice(0, 64);
  const clientCn = String(options.clientCommonName || 'mesh-client.local').slice(0, 64);
  const validityDays = Math.max(1, Math.min(365, Number(options.validityDays || 30)));

  const ca = generateEphemeralTlsIdentity({
    commonName: 'SYZYGY Ephemeral Mesh Root CA',
    isCa: true,
    validityDays,
  });
  const server = generateEphemeralTlsIdentity({
    commonName: serverCn,
    dnsNames: ['localhost', serverCn, ...(options.dnsNames || [])],
    isCa: false,
    validityDays,
    issuerNameDer: ca.subjectNameDer,
    issuerKey: ca.privateKeyObj,
  });
  const client = generateEphemeralTlsIdentity({
    commonName: clientCn,
    dnsNames: [clientCn],
    isCa: false,
    validityDays,
    issuerNameDer: ca.subjectNameDer,
    issuerKey: ca.privateKeyObj,
  });

  return {
    caCertPem: ca.certPem,
    caFingerprintSha256: ca.fingerprintSha256,
    serverCertPem: server.certPem,
    serverKeyPem: server.keyPem,
    serverFingerprintSha256: server.fingerprintSha256,
    clientCertPem: client.certPem,
    clientKeyPem: client.keyPem,
    clientFingerprintSha256: client.fingerprintSha256,
  };
}

// ============================================================================
// 2. Wire-Level RFC 8446 TLS 1.3 ServerHello `key_share` Parser (HRR-Aware!)
// ============================================================================

/**
 * Inspects captured server->client TLS handshake bytes and extracts the exact
 * RFC 8446 ServerHello `key_share` (0x0033) IANA NamedGroup ID & byte length.
 * Skips HelloRetryRequest messages (RFC 8446 §4.1.3 magic random) so 2-RTT ML-KEM
 * retries resolve to the real negotiated ServerHello!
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
  let sawHelloRetryRequest = false;
  let sawResumedServerHello = false;

  while (hsPos + 4 <= hs.length) {
    const msgType = hs[hsPos];
    const msgLen = (hs[hsPos + 1] << 16) | (hs[hsPos + 2] << 8) | hs[hsPos + 3];
    if (hsPos + 4 + msgLen > hs.length) break;

    if (msgType === 0x02) {
      const body = hs.subarray(hsPos + 4, hsPos + 4 + msgLen);
      if (body.length < 35) break;
      const randomHex = body.subarray(2, 34).toString('hex');
      if (randomHex === HRR_MAGIC_RANDOM_HEX) {
        sawHelloRetryRequest = true;
        hsPos += 4 + msgLen;
        continue;
      }

      let p = 34;
      const sessionIdLen = body[p];
      p += 1 + sessionIdLen;
      if (p + 5 > body.length) return null;
      const cipherSuiteId = body.readUInt16BE(p);
      p += 3;
      const extTotalLen = body.readUInt16BE(p);
      p += 2;
      const extEnd = Math.min(body.length, p + extTotalLen);

      let keyShareGroupId = null;
      let keyShareBytes = null;
      let negotiatedVersionHex = null;
      let hasPreSharedKey = false;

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
        } else if (extType === 0x0029) {
          hasPreSharedKey = true;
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
          helloRetryRequest: sawHelloRetryRequest,
          sessionResumedPsk: hasPreSharedKey,
        };
      }

      if (hasPreSharedKey) {
        sawResumedServerHello = true;
      }
    }
    hsPos += 4 + msgLen;
  }

  if (sawResumedServerHello) {
    return {
      ianaGroupIdHex: null,
      groupName: 'SESSION_RESUMED_PSK_NO_KEYSHARE',
      postQuantum: false,
      hybrid: false,
      fipsStandard: 'PSK-NO-KEYSHARE',
      nistLevel: 0,
      cnsa2Compliant: false,
      serverKeyShareBytes: 0,
      cipherSuiteHex: null,
      tlsVersionHex: '0x0304',
      helloRetryRequest: sawHelloRetryRequest,
      sessionResumedPsk: true,
    };
  }

  return null;
}

// ============================================================================
// 3. FIPS 204 ML-DSA-87 Attestation Header Signer & Hardened Verifier (TTL + Replay Cache)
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

export function createAttestationReplayCache(maxEntries = 10_000) {
  const cap = Math.max(64, Number(maxEntries || 10_000));
  const seen = new Map();
  return {
    checkAndRecord(nonce, nowSec, ttlSec = 300) {
      if (typeof nonce !== 'string' || nonce.length < 16) return false;
      const existingExp = seen.get(nonce);
      if (existingExp !== undefined && existingExp >= nowSec) {
        return false; // Replay detected!
      }
      if (seen.size >= cap) {
        for (const [k, exp] of seen) {
          if (exp < nowSec || seen.size >= cap) {
            seen.delete(k);
            if (seen.size < cap) break;
          }
        }
      }
      seen.set(nonce, nowSec + ttlSec);
      return true;
    },
    size: () => seen.size,
    clear: () => seen.clear(),
  };
}

export function signMeshPqAttestationHeader(claimsInput, authority) {
  const iat = Number.isFinite(claimsInput.iat) ? Math.floor(claimsInput.iat) : Math.floor(Date.now() / 1000);
  const ttlSec = Math.max(5, Math.min(3600, Number(claimsInput.ttlSec ?? 300)));
  const claims = {
    v: 1,
    typ: ATTESTATION_HEADER_PREFIX,
    alg: 'ML-DSA-87',
    kid: authority.keyId,
    workload: String(claimsInput.workload || 'default-workload'),
    pqGroup: String(claimsInput.pqGroup || 'UNKNOWN'),
    ianaGroupHex: claimsInput.ianaGroupHex || null,
    wireVerified: Boolean(claimsInput.wireVerified),
    postQuantum: Boolean(claimsInput.postQuantum),
    tlsProtocol: String(claimsInput.tlsProtocol || 'TLSv1.3'),
    cipher: String(claimsInput.cipher || 'TLS_AES_256_GCM_SHA384'),
    mtls: Boolean(claimsInput.mtls),
    cnsa2Ready: Boolean(claimsInput.cnsa2Ready),
    iat,
    exp: iat + ttlSec,
    nonce: typeof claimsInput.nonce === 'string' && claimsInput.nonce.length >= 16
      ? claimsInput.nonce
      : crypto.randomBytes(16).toString('hex'),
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

export function verifyMeshPqAttestationHeader(headerValue, publicKeyBytes, options = {}) {
  if (typeof headerValue !== 'string' || !headerValue.startsWith(`${ATTESTATION_HEADER_PREFIX}.`)) {
    return { valid: false, reason: 'INVALID_PREFIX', claims: null, signatureBytes: 0 };
  }
  const parts = headerValue.trim().split('.');
  if (parts.length !== 3) {
    return { valid: false, reason: 'MALFORMED_SEGMENTS', claims: null, signatureBytes: 0 };
  }
  try {
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    if (!claims || typeof claims !== 'object') {
      return { valid: false, reason: 'INVALID_CLAIMS_OBJECT', claims: null, signatureBytes: 0 };
    }
    if (claims.v !== 1 || claims.typ !== ATTESTATION_HEADER_PREFIX || claims.alg !== 'ML-DSA-87') {
      return { valid: false, reason: 'INVALID_HEADER_CLAIMS', claims: null, signatureBytes: 0 };
    }

    const sig = new Uint8Array(Buffer.from(parts[2], 'base64url'));
    const pub = new Uint8Array(publicKeyBytes);
    const verified = ml_dsa87.verify(sig, Buffer.from(`${ATTESTATION_HEADER_PREFIX}.${parts[1]}`, 'utf8'), pub);
    if (!verified) {
      return { valid: false, reason: 'ML_DSA_87_SIGNATURE_INVALID', claims: null, signatureBytes: sig.length };
    }

    // Enforce iat/exp freshness window
    const nowSec = Number.isFinite(options.nowSec) ? Math.floor(options.nowSec) : Math.floor(Date.now() / 1000);
    const maxAgeSec = Math.max(1, Number(options.maxAgeSec ?? 300));
    const maxClockSkewSec = Math.max(0, Number(options.maxClockSkewSec ?? 30));
    if (!Number.isFinite(claims.iat)) {
      return { valid: false, reason: 'MISSING_IAT', claims: null, signatureBytes: sig.length };
    }
    if (claims.iat > nowSec + maxClockSkewSec) {
      return { valid: false, reason: 'TOKEN_NOT_YET_VALID', claims: null, signatureBytes: sig.length };
    }
    if (nowSec - claims.iat > maxAgeSec || (Number.isFinite(claims.exp) && nowSec > claims.exp + maxClockSkewSec)) {
      return { valid: false, reason: 'TOKEN_EXPIRED', claims: null, signatureBytes: sig.length };
    }
    if (typeof claims.nonce !== 'string' || claims.nonce.length < 16) {
      return { valid: false, reason: 'WEAK_OR_MISSING_NONCE', claims: null, signatureBytes: sig.length };
    }

    if (options.replayCache && typeof options.replayCache.checkAndRecord === 'function') {
      const fresh = options.replayCache.checkAndRecord(claims.nonce, nowSec, maxAgeSec);
      if (!fresh) {
        return { valid: false, reason: 'REPLAY_NONCE_DETECTED', claims: null, signatureBytes: sig.length };
      }
    }

    return {
      valid: true,
      reason: 'OK',
      claims,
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
      try { tapServer?.close(); } catch {}
      try { tlsServer?.close(); } catch {}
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

      tapServer = net.createServer((clientRawSock) => {
        const serverRawSock = net.connect(tlsAddr.port, '127.0.0.1');
        clientRawSock.pipe(serverRawSock);
        serverRawSock.on('data', (chunk) => {
          if (capturedServerChunks.length < 12) capturedServerChunks.push(Buffer.from(chunk));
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
// 5. Hardened Wire-Verified TLS 1.3 Post-Quantum Sidecar Reverse Proxy (HTTP + Raw TCP)
// ============================================================================

function sanitizeForwardHeaders(rawHeaders, upstreamHost) {
  const out = {};
  const dynamicHopByHop = new Set(HOP_BY_HOP_HEADERS);
  const connHdr = rawHeaders?.connection;
  if (typeof connHdr === 'string') {
    for (const token of connHdr.split(',')) {
      const cleaned = token.trim().toLowerCase();
      if (cleaned) dynamicHopByHop.add(cleaned);
    }
  }
  for (const [k, v] of Object.entries(rawHeaders || {})) {
    const lower = k.toLowerCase();
    if (dynamicHopByHop.has(lower)) continue;
    if (lower.startsWith('x-syzygy-mesh-pq')) continue; // Strip untrusted client-supplied attestation headers!
    if (lower === 'x-forwarded-proto' || lower === 'x-forwarded-host') continue;
    out[lower] = v;
  }
  out.host = upstreamHost;
  out['x-forwarded-proto'] = 'https';
  return out;
}

function isSafeProxyPath(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.startsWith('/')) return false;
  if (rawUrl.startsWith('//') || /[\r\n\0]/.test(rawUrl)) return false;
  return true;
}

/**
 * Starts a hardened, wire-verified TLS 1.3 Post-Quantum sidecar reverse proxy.
 *
 * Security Invariants (v1.1.0):
 *  - Every incoming connection passes through an in-process wire-peeking TCP bridge that parses
 *    the ACTUAL RFC 8446 ServerHello `key_share` before signing `X-Syzygy-Mesh-PQ`. Classical
 *    downgrades (`X25519` / `P-256`) are NEVER attested as ML-KEM or `cnsa2Ready: true`!
 *  - Setting `blockClassicalDowngrade: true` strips classical groups from OpenSSL's `ecdhCurve`.
 *  - Dedicated non-mTLS `healthPort` (`healthServer`) serves `/_syzygy/healthz` & `/_syzygy/readyz`
 *    separately from traffic port `8443`, preventing Kubernetes Kubelet mTLS `CrashLoopBackOff`.
 *  - Supports `mode: 'http'` (default HTTP reverse proxy) AND `mode: 'tcp'` (raw TLS-to-TCP stream
 *    proxy for PostgreSQL / Oracle / binary wire protocols).
 *  - Enforces `rejectUnauthorized: true` on `https://` upstreams unless `insecureUpstream: true`.
 */
export async function startPqSidecarProxy(options = {}) {
  const host = String(options.host || '127.0.0.1');
  const port = Number(options.port ?? 0);
  const workloadName = String(options.workloadName || process.env.SYZYGY_PQ_WORKLOAD || 'mesh-workload');
  const rawUpstream = String(options.upstreamUrl || process.env.SYZYGY_PQ_UPSTREAM_URL || 'http://127.0.0.1:8080');
  const upstreamUrl = new URL(rawUpstream);
  const mode =
    options.mode === 'tcp' || upstreamUrl.protocol === 'tcp:'
      ? 'tcp'
      : 'http';
  const blockClassicalDowngrade = Boolean(
    options.blockClassicalDowngrade ?? process.env.SYZYGY_PQ_BLOCK_CLASSICAL === 'true',
  );
  const ecdhCurve = normalizePqGroupCurveList(
    options.ecdhCurve || options.pqGroup || process.env.SYZYGY_PQ_GROUP,
    { blockClassicalDowngrade },
  );
  const enableMtls = Boolean(options.enableMtls ?? process.env.SYZYGY_PQ_MTLS === 'true');
  const insecureUpstream = Boolean(options.insecureUpstream ?? process.env.SYZYGY_PQ_INSECURE_UPSTREAM === 'true');
  const upstreamTimeoutMs = Math.max(500, Number(options.upstreamTimeoutMs ?? 30_000));
  const maxBodyBytes = Math.max(1024, Number(options.maxBodyBytes ?? 10 * 1024 * 1024));
  const healthHost = String(options.healthHost || '127.0.0.1');
  const healthPortOpt = options.healthPort === undefined ? 0 : options.healthPort;

  // Proper distinct CA (cA: TRUE) + Leaf (cA: FALSE) bundle when caller omits PEM files
  const generatedBundle = (!options.certPem || !options.keyPem)
    ? generateEphemeralMtlsBundle({ serverCommonName: `${workloadName}.mesh.local` })
    : null;
  const tlsIdentity = options.tlsIdentity || (generatedBundle
    ? {
        commonName: `${workloadName}.mesh.local`,
        certPem: generatedBundle.serverCertPem,
        keyPem: generatedBundle.serverKeyPem,
        caCertPem: generatedBundle.caCertPem,
        clientCertPem: generatedBundle.clientCertPem,
        clientKeyPem: generatedBundle.clientKeyPem,
        fingerprintSha256: generatedBundle.serverFingerprintSha256,
        isCa: false,
      }
    : {
        commonName: `${workloadName}.mesh.local`,
        certPem: options.certPem,
        keyPem: options.keyPem,
        caCertPem: options.caPem || null,
        fingerprintSha256: crypto.createHash('sha256').update(String(options.certPem)).digest('hex'),
        isCa: false,
      });

  const authority = options.authority || generateSidecarAttestationAuthority(options.authoritySeed);

  const stats = {
    startedAtIso: new Date().toISOString(),
    workloadName,
    mode,
    ecdhCurve,
    blockClassicalDowngrade,
    enableMtls,
    requestsProxied: 0,
    tcpStreamsProxied: 0,
    pqConnections: 0,
    classicalFallbacks: 0,
    lastNegotiatedCipher: null,
    lastNegotiatedGroup: null,
    lastWireVerified: false,
  };

  // Map keyed by internal loopback client port -> wire-parsed ServerHello key_share metadata
  const wireConnMap = new Map();

  function lookupWireInfo(tlsSocket) {
    const rPort = tlsSocket?.remotePort;
    const entry = rPort !== undefined ? wireConnMap.get(rPort) : null;
    if (!entry) return null;
    if (!entry.parsed && entry.serverChunks.length > 0) {
      entry.parsed = parseTlsServerHelloKeyShare(Buffer.concat(entry.serverChunks));
    }
    return entry.parsed || null;
  }

  const tlsServerOptions = {
    key: options.keyPem || tlsIdentity.keyPem,
    cert: options.certPem || tlsIdentity.certPem,
    ca: options.caPem || (enableMtls ? tlsIdentity.caCertPem || tlsIdentity.certPem : undefined),
    requestCert: enableMtls,
    rejectUnauthorized: enableMtls && options.rejectUnauthorized !== false,
    minVersion: 'TLSv1.3',
    ecdhCurve,
    sessionTimeout: 0,
  };

  let innerServer;
  if (mode === 'tcp') {
    innerServer = tls.createServer(tlsServerOptions, (tlsSocket) => {
      const wireInfo = lookupWireInfo(tlsSocket);
      const negotiatedGroup = wireInfo?.groupName || 'UNVERIFIED_CLASSICAL_OR_UNKNOWN';
      const isPq = Boolean(wireInfo?.postQuantum);
      const cipherName = tlsSocket.getCipher()?.name || 'TLS_AES_256_GCM_SHA384';

      if (isPq) stats.pqConnections += 1;
      else stats.classicalFallbacks += 1;
      stats.lastNegotiatedCipher = cipherName;
      stats.lastNegotiatedGroup = negotiatedGroup;
      stats.lastWireVerified = Boolean(wireInfo);

      if (blockClassicalDowngrade && !isPq) {
        tlsSocket.destroy(new Error(`Classical downgrade blocked (negotiated=${negotiatedGroup})`));
        return;
      }

      const upstreamSock = net.connect({
        host: upstreamUrl.hostname,
        port: Number(upstreamUrl.port || 5432),
      });
      upstreamSock.setTimeout(upstreamTimeoutMs);
      tlsSocket.setTimeout(upstreamTimeoutMs);
      stats.tcpStreamsProxied += 1;

      tlsSocket.pipe(upstreamSock);
      upstreamSock.pipe(tlsSocket);

      const teardown = () => {
        if (!tlsSocket.destroyed) tlsSocket.destroy();
        if (!upstreamSock.destroyed) upstreamSock.destroy();
      };
      upstreamSock.on('timeout', teardown);
      tlsSocket.on('timeout', teardown);
      upstreamSock.on('error', teardown);
      tlsSocket.on('error', teardown);
    });
  } else {
    innerServer = https.createServer(tlsServerOptions, (req, res) => {
      const reqStart = performance.now();
      const tlsSocket = req.socket;
      const protocol = typeof tlsSocket.getProtocol === 'function' ? tlsSocket.getProtocol() : 'TLSv1.3';
      const cipherObj = typeof tlsSocket.getCipher === 'function' ? tlsSocket.getCipher() : null;
      const cipherName = cipherObj?.name || 'TLS_AES_256_GCM_SHA384';

      // REAL wire-verified ServerHello key_share lookup (NEVER blindly assumes preferredGroupLabel!)
      const wireInfo = lookupWireInfo(tlsSocket);
      const negotiatedGroup = wireInfo?.groupName || 'UNVERIFIED_TLS_GROUP';
      const ianaGroupHex = wireInfo?.ianaGroupIdHex || null;
      const isPqNegotiated = Boolean(wireInfo?.postQuantum);
      const isCnsa2Ready = Boolean(wireInfo?.cnsa2Compliant);

      if (isPqNegotiated) stats.pqConnections += 1;
      else stats.classicalFallbacks += 1;
      stats.lastNegotiatedCipher = cipherName;
      stats.lastNegotiatedGroup = negotiatedGroup;
      stats.lastWireVerified = Boolean(wireInfo);

      if (blockClassicalDowngrade && !isPqNegotiated) {
        res.writeHead(426, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: false,
            error: 'CLASSICAL_TLS_DOWNGRADE_BLOCKED',
            negotiatedGroup,
            ianaGroupHex,
          }),
        );
        return;
      }

      if (!isSafeProxyPath(req.url)) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'INVALID_REQUEST_TARGET' }));
        return;
      }

      // Note: Do NOT sign ML-DSA-87 on unauthenticated health endpoints (eliminates CPU DoS oracle!)
      if (req.url === '/_syzygy/healthz' || req.url === '/_syzygy/readyz') {
        res.writeHead(200, {
          'Content-Type': 'application/json',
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
            ianaGroupHex,
            postQuantum: isPqNegotiated,
            cnsa2Ready: isCnsa2Ready,
            wireVerified: Boolean(wireInfo),
            mtls: enableMtls,
            keyId: authority.keyId,
          }),
        );
        return;
      }

      const attestation = signMeshPqAttestationHeader(
        {
          workload: workloadName,
          pqGroup: negotiatedGroup,
          ianaGroupHex,
          wireVerified: Boolean(wireInfo),
          postQuantum: isPqNegotiated,
          tlsProtocol: protocol || 'TLSv1.3',
          cipher: cipherName,
          mtls: enableMtls,
          cnsa2Ready: isCnsa2Ready,
        },
        authority,
      );

      const upstreamTransport = upstreamUrl.protocol === 'https:' ? https : http;
      const forwardHeaders = {
        ...sanitizeForwardHeaders(req.headers, upstreamUrl.host),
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
          timeout: upstreamTimeoutMs,
          ...(upstreamUrl.protocol === 'https:'
            ? {
                rejectUnauthorized: !insecureUpstream,
                ...(options.upstreamCaPem ? { ca: options.upstreamCaPem } : {}),
              }
            : {}),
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
          if (!res.headersSent) {
            res.writeHead(proxyRes.statusCode || 200, responseHeaders);
          }
          proxyRes.pipe(res);
        },
      );

      proxyReq.on('timeout', () => {
        proxyReq.destroy(new Error(`Upstream timeout after ${upstreamTimeoutMs} ms`));
      });

      proxyReq.on('error', (err) => {
        if (!res.headersSent) {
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
        }
      });

      let bodyBytes = 0;
      req.on('data', (chunk) => {
        bodyBytes += chunk.length;
        if (bodyBytes > maxBodyBytes) {
          req.destroy();
          proxyReq.destroy();
          if (!res.headersSent) {
            res.writeHead(413, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: 'PAYLOAD_TOO_LARGE', maxBodyBytes }));
          }
        }
      });
      req.on('error', () => proxyReq.destroy());
      req.pipe(proxyReq);
    });
  }

  await new Promise((resolve, reject) => {
    innerServer.once('error', reject);
    innerServer.listen(0, '127.0.0.1', () => {
      innerServer.removeListener('error', reject);
      resolve();
    });
  });
  const innerPort = innerServer.address().port;

  // Outer transparent TCP wire-tap capturing exact RFC 8446 ServerHello bytes per connection!
  const activeSockets = new Set();
  const outerServer = net.createServer((clientRawSock) => {
    const serverRawSock = net.connect(innerPort, '127.0.0.1');
    activeSockets.add(clientRawSock);
    activeSockets.add(serverRawSock);
    let connPort = null;
    const entry = { serverChunks: [], capturedBytes: 0, parsed: null };

    serverRawSock.on('connect', () => {
      connPort = serverRawSock.localPort;
      if (connPort !== undefined) {
        wireConnMap.set(connPort, entry);
      }
    });

    clientRawSock.pipe(serverRawSock);
    serverRawSock.on('data', (chunk) => {
      if (!entry.parsed && entry.capturedBytes < 16_384) {
        entry.serverChunks.push(Buffer.from(chunk));
        entry.capturedBytes += chunk.length;
        entry.parsed = parseTlsServerHelloKeyShare(Buffer.concat(entry.serverChunks));
      }
      if (!clientRawSock.destroyed) clientRawSock.write(chunk);
    });

    const cleanupConn = () => {
      activeSockets.delete(clientRawSock);
      activeSockets.delete(serverRawSock);
      if (connPort !== undefined) {
        setTimeout(() => wireConnMap.delete(connPort), 250).unref();
      }
    };
    serverRawSock.on('end', () => {
      if (!clientRawSock.destroyed) clientRawSock.end();
    });
    serverRawSock.on('close', cleanupConn);
    clientRawSock.on('close', cleanupConn);
    clientRawSock.on('error', () => serverRawSock.destroy());
    serverRawSock.on('error', () => clientRawSock.destroy());
  });

  await new Promise((resolve, reject) => {
    outerServer.once('error', reject);
    outerServer.listen(port, host, () => {
      outerServer.removeListener('error', reject);
      resolve();
    });
  });

  const addr = outerServer.address();
  const boundPort = typeof addr === 'object' && addr ? addr.port : port;

  // Dedicated non-mTLS HTTP health server (default port 8081 in K8s/Helm/CLI, prevents Kubelet mTLS CrashLoopBackOff!)
  let healthServer = null;
  let boundHealthPort = null;
  if (healthPortOpt !== null && healthPortOpt !== false) {
    healthServer = http.createServer((req, res) => {
      if (req.url === '/_syzygy/healthz' || req.url === '/_syzygy/readyz' || req.url === '/healthz') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            service: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            workloadName,
            mode,
            trafficPort: boundPort,
            mtls: enableMtls,
            blockClassicalDowngrade,
            keyId: authority.keyId,
          }),
        );
        return;
      }
      if (req.url === '/_syzygy/attestation') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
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
            stats: { ...stats },
          }),
        );
        return;
      }
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'NOT_FOUND' }));
    });

    await new Promise((resolve, reject) => {
      healthServer.once('error', reject);
      healthServer.listen(Number(healthPortOpt), healthHost, () => {
        healthServer.removeListener('error', reject);
        resolve();
      });
    });
    boundHealthPort = healthServer.address().port;
  }

  return {
    server: outerServer,
    innerServer,
    healthServer,
    host,
    port: boundPort,
    healthPort: boundHealthPort,
    healthUrl: boundHealthPort !== null ? `http://${healthHost}:${boundHealthPort}/_syzygy/healthz` : null,
    url: `${mode === 'tcp' ? 'tls' : 'https'}://${host}:${boundPort}`,
    mode,
    workloadName,
    ecdhCurve,
    blockClassicalDowngrade,
    enableMtls,
    tlsIdentity,
    authority,
    getStats: () => ({ ...stats }),
    close: async () => {
      for (const s of activeSockets) {
        try { s.destroy(); } catch {}
      }
      activeSockets.clear();
      if (typeof innerServer.closeAllConnections === 'function') innerServer.closeAllConnections();
      if (healthServer && typeof healthServer.closeAllConnections === 'function') healthServer.closeAllConnections();
      await new Promise((resolve) => outerServer.close(() => resolve()));
      await new Promise((resolve) => innerServer.close(() => resolve()));
      if (healthServer) {
        await new Promise((resolve) => healthServer.close(() => resolve()));
      }
    },
  };
}

// ============================================================================
// 6. Live Loopback End-to-End PQ TLS 1.3 + HTTP Proxy + ML-DSA-87 Selftest
// ============================================================================

export async function runLiveLoopbackPqHandshakeTest(options = {}) {
  const requestedGroup = String(options.pqGroup || 'X25519MLKEM768')
    .replace(/\bML-KEM-1024\b/gi, 'MLKEM1024')
    .replace(/\bML-KEM-768\b/gi, 'MLKEM768');
  const workloadName = String(options.workloadName || 'payments-api-selftest');
  const blockClassicalDowngrade = options.blockClassicalDowngrade !== false;
  const ecdhCurve = blockClassicalDowngrade ? requestedGroup : `${requestedGroup}:X25519:P-256`;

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
    healthPort: 0,
    workloadName,
    upstreamUrl: `http://127.0.0.1:${backendPort}`,
    ecdhCurve,
    blockClassicalDowngrade,
    enableMtls: Boolean(options.enableMtls),
  });

  try {
    const startMs = performance.now();
    const responseResult = await new Promise((resolve, reject) => {
      const req = https.request(
        {
          host: '127.0.0.1',
          port: sidecar.port,
          servername: 'localhost',
          path: '/v1/ledger/ping',
          method: 'GET',
          ca: sidecar.tlsIdentity.caCertPem || undefined,
          rejectUnauthorized: Boolean(sidecar.tlsIdentity.caCertPem),
          minVersion: 'TLSv1.3',
          ecdhCurve,
          ...(options.enableMtls
            ? {
                key: sidecar.tlsIdentity.clientKeyPem || sidecar.tlsIdentity.keyPem,
                cert: sidecar.tlsIdentity.clientCertPem || sidecar.tlsIdentity.certPem,
              }
            : {}),
        },
        (res) => {
          const chunks = [];
          const sock = res.socket;
          const protocol = typeof sock?.getProtocol === 'function' ? sock.getProtocol() : null;
          const cipher = typeof sock?.getCipher === 'function' ? sock.getCipher()?.name : null;
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const totalLatencyMs = Number((performance.now() - startMs).toFixed(2));
            resolve({
              statusCode: res.statusCode,
              headers: res.headers,
              body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
              protocol,
              cipher,
              totalLatencyMs,
            });
          });
        },
      );
      req.on('error', reject);
      req.end();
    });

    const responseAttestationHeader = String(responseResult.headers['x-syzygy-mesh-pq'] || '');
    const clientVerify = verifyMeshPqAttestationHeader(responseAttestationHeader, sidecar.authority.publicKey);
    const upstreamVerify = verifyMeshPqAttestationHeader(
      String(upstreamObservedAttestation || ''),
      sidecar.authority.publicKey,
    );
    const claims = clientVerify.claims || {};

    const passed =
      responseResult.statusCode === 200 &&
      responseResult.protocol === 'TLSv1.3' &&
      clientVerify.valid &&
      upstreamVerify.valid &&
      Boolean(claims.wireVerified) &&
      Boolean(claims.postQuantum);

    return {
      passed,
      nodeVersion: process.version,
      opensslVersion: process.versions.openssl,
      workloadName,
      requestedGroup,
      negotiatedGroup: claims.pqGroup || 'UNKNOWN',
      ianaGroupIdHex: claims.ianaGroupHex || null,
      wireVerified: Boolean(claims.wireVerified),
      postQuantumNegotiated: Boolean(claims.postQuantum),
      cnsa2GroupCompliant: Boolean(claims.cnsa2Ready),
      tlsProtocol: responseResult.protocol,
      tlsCipher: responseResult.cipher,
      mtlsEnabled: Boolean(options.enableMtls),
      healthUrl: sidecar.healthUrl,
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
        claims,
      },
      upstreamEcho: responseResult.body,
    };
  } finally {
    await sidecar.close();
    await new Promise((r) => backendServer.close(r));
  }
}

// ============================================================================
// 7. Kubernetes Sidecar Manifest, MutatingWebhook, CycloneDX 1.6 CBOM & SARIF 2.1.0
// ============================================================================

function sanitizeK8sName(input, fallback = 'payments-api') {
  const cleaned = String(input || fallback)
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 52);
  return cleaned || fallback;
}

function yamlQuoted(input) {
  return JSON.stringify(String(input ?? '').replace(/[\r\n\0]/g, ' ').trim());
}

export function generateKubernetesSidecarManifest(options = {}) {
  const workload = sanitizeK8sName(options.workloadName, 'payments-api');
  const namespace = sanitizeK8sName(options.namespace, 'production-mesh');
  const meshType = String(options.meshType || 'istio-envoy-fips').replace(/[^a-zA-Z0-9._-]/g, '-');
  const blockClassicalDowngrade = options.blockClassicalDowngrade !== false;
  const pqGroup = String(options.pqGroup || 'X25519MLKEM768').replace(/[^a-zA-Z0-9:_-]/g, '');
  const curveList = normalizePqGroupCurveList(pqGroup, { blockClassicalDowngrade });
  const isDbTcp = meshType === 'oracle-postgres-db';
  const appPort = Math.max(1, Math.min(65535, Number(options.appPort || (isDbTcp ? 5432 : 8080))));
  const sidecarPort = Math.max(1, Math.min(65535, Number(options.sidecarPort || 8443)));
  const healthPort = Math.max(1, Math.min(65535, Number(options.healthPort || 8081)));
  const enableMtls = options.enableMtls !== false;
  const sidecarImage = String(options.sidecarImage || `syzygy-pq-sidecar:${PACKAGE_VERSION}`).replace(/[\r\n\s]/g, '');
  const appImage = String(
    options.appImage ||
      (meshType === 'legacy-java-spring'
        ? 'ghcr.io/enterprise/spring-core-ledger:jdk17-lts'
        : meshType === 'nginx-ingress'
          ? 'nginx:1.27-alpine'
          : isDbTcp
            ? 'postgres:16-alpine'
            : 'ghcr.io/enterprise/payments-api:v2.4.0'),
  ).replace(/[\r\n\s]/g, '');
  const upstreamSpec = isDbTcp ? `tcp://127.0.0.1:${appPort}` : `http://127.0.0.1:${appPort}`;

  return `# SYZYGY SYZ-MESH-PQ Transparent Post-Quantum Sidecar Manifest
# Package: ${PACKAGE_NAME}@${PACKAGE_VERSION} (Apache-2.0)
# Dedicated non-mTLS health port (${healthPort}) prevents Kubelet mTLS CrashLoopBackOff.
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${workload}-pq
  namespace: ${namespace}
  labels:
    app.kubernetes.io/name: ${workload}
    app.kubernetes.io/part-of: syzygy-mesh-pq
    syzygy-pqc.io/mesh-profile: ${yamlQuoted(meshType)}
    syzygy-pqc.io/pq-terminated: "true"
  annotations:
    syzygy-pqc.io/pq-group: ${yamlQuoted(pqGroup)}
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
        sidecar.istio.io/inject: "false"
        syzygy-pqc.io/replaces-classical-envoy-fips: ${yamlQuoted(meshType === 'istio-envoy-fips' ? 'true' : 'false')}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: ${workload}
          image: ${yamlQuoted(appImage)}
          ports:
            - name: app-loopback
              containerPort: ${appPort}
          env:
            - name: BIND_ADDRESS
              value: "127.0.0.1"
        - name: syzygy-pq-sidecar
          image: ${yamlQuoted(sidecarImage)}
          args:
            - "proxy"
            - "--mode=${isDbTcp ? 'tcp' : 'http'}"
            - "--listen-port=${sidecarPort}"
            - "--health-port=${healthPort}"
            - "--upstream=${upstreamSpec}"
            - "--group=${curveList}"
            - "--workload=${workload}"${blockClassicalDowngrade ? '\n            - "--block-classical-downgrade"' : ''}${enableMtls ? '\n            - "--mtls"' : ''}
          ports:
            - name: ${isDbTcp ? 'tls-pq-tcp' : 'https-pq'}
              containerPort: ${sidecarPort}
            - name: health-http
              containerPort: ${healthPort}
          env:
            - name: SYZYGY_PQ_WORKLOAD
              value: ${yamlQuoted(workload)}
            - name: SYZYGY_PQ_GROUP
              value: ${yamlQuoted(curveList)}
            - name: SYZYGY_PQ_MTLS
              value: ${yamlQuoted(enableMtls ? 'true' : 'false')}
            - name: SYZYGY_PQ_BLOCK_CLASSICAL
              value: ${yamlQuoted(blockClassicalDowngrade ? 'true' : 'false')}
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
              port: ${healthPort}
              scheme: HTTP
            initialDelaySeconds: 2
            periodSeconds: 10
          livenessProbe:
            httpGet:
              path: /_syzygy/healthz
              port: ${healthPort}
              scheme: HTTP
            initialDelaySeconds: 5
            periodSeconds: 20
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
    - name: ${isDbTcp ? 'tls-pq-tcp' : 'https-pq'}
      port: ${isDbTcp ? appPort : 443}
      targetPort: ${sidecarPort}
      protocol: TCP
`;
}

export function generateMutatingWebhookConfig(options = {}) {
  const namespace = sanitizeK8sName(options.namespace, 'syzygy-mesh-system');
  const targetLabelKey = String(options.targetLabelKey || 'syzygy-pqc.io/mesh-pq-inject').replace(
    /[^a-zA-Z0-9._/-]/g,
    '',
  );
  const blockClassicalDowngrade = options.blockClassicalDowngrade !== false;
  const pqGroup = String(options.pqGroup || 'X25519MLKEM768').replace(/[^a-zA-Z0-9:_-]/g, '');
  const curveList = normalizePqGroupCurveList(pqGroup, { blockClassicalDowngrade });
  const failurePolicy = options.failurePolicy === 'Ignore' ? 'Ignore' : 'Fail';
  const serviceName = sanitizeK8sName(options.serviceName, 'syzygy-mesh-pq-injector');
  const caBundlePlaceholder = String(
    options.caBundleBase64 ||
      'LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tClJFUExBQ0VfV0lUSF9DRVJUX01BTkFHRVJfQ0FfQlVORExFCi0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K',
  ).replace(/[^A-Za-z0-9+/=]/g, '');

  return `# SYZYGY SYZ-MESH-PQ Automatic Namespace-Wide Sidecar Injector
# Package: ${PACKAGE_NAME}@${PACKAGE_VERSION} (Apache-2.0)
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: syzygy-mesh-pq-sidecar-injector
  labels:
    app.kubernetes.io/name: syzygy-mesh-pq-injector
    app.kubernetes.io/version: ${yamlQuoted(PACKAGE_VERSION)}
    syzygy-pqc.io/cnsa2-mandate: "2027-01-01"
  annotations:
    cert-manager.io/inject-ca-from: ${yamlQuoted(`${namespace}/${serviceName}-tls`)}
    syzygy-pqc.io/default-pq-group: ${yamlQuoted(pqGroup)}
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
        ${yamlQuoted(targetLabelKey)}: "enabled"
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
apiVersion: v1
kind: ConfigMap
metadata:
  name: syzygy-mesh-pq-injector-policy
  namespace: ${namespace}
data:
  pqGroup: ${yamlQuoted(curveList)}
  minTlsVersion: "TLSv1.3"
  healthPort: "8081"
  attestationHeader: "X-Syzygy-Mesh-PQ"
  attestationSignatureAlgorithm: "FIPS-204-ML-DSA-87"
  blockClassicalDowngrade: ${yamlQuoted(blockClassicalDowngrade ? 'true' : 'false')}
`;
}

export function generateCycloneDxCbom(options = {}) {
  const workload = sanitizeK8sName(options.workloadName, 'payments-api');
  const meshType = String(options.meshType || 'istio-envoy-fips');
  const pqGroup = String(options.pqGroup || 'X25519MLKEM768');
  const enableMtls = options.enableMtls !== false;
  const isCnsa2PureOrCat5 = /1024/i.test(pqGroup);
  const fipsActive = typeof crypto.getFips === 'function' ? crypto.getFips() === 1 : false;
  const serialNumber = `urn:uuid:${crypto.randomUUID()}`;
  const timestamp = new Date().toISOString();

  const kemComponent = isCnsa2PureOrCat5
    ? {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto/ml-kem-1024',
        name: pqGroup === 'ML-KEM-1024' || pqGroup === 'MLKEM1024' ? 'ML-KEM-1024' : 'SecP384r1MLKEM1024',
        version: 'FIPS-203',
        description: 'NIST FIPS 203 Category 5 Key Encapsulation Mechanism terminating TLS 1.3 ingress/east-west hops.',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'kem',
            parameterSetIdentifier: '1024',
            executionEnvironment: 'software-plain-ram',
            implementationPlatform: `Node.js ${process.version} / OpenSSL ${process.versions.openssl}`,
            certificationLevel: fipsActive ? ['fips140-3-l1'] : ['none'],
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
            certificationLevel: fipsActive ? ['fips140-3-l1'] : ['none'],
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
            publisher: 'Syzygy Holdings B.V.',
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
        { name: 'syzygy:openssl-fips-active', value: String(fipsActive) },
        { name: 'syzygy:cnsa2-deadline', value: '2027-01-01' },
      ],
    },
    components: [
      kemComponent,
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto/ml-dsa-87',
        name: 'ML-DSA-87',
        version: 'FIPS-204',
        description: 'FIPS 204 Lattice Signature (4,627 B via @noble/post-quantum) signing X-Syzygy-Mesh-PQ hop attestation headers.',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'signature',
            parameterSetIdentifier: '87',
            certificationLevel: ['none'],
            cryptoFunctions: ['sign', 'verify', 'keygen'],
            classicalSecurityLevel: 256,
            nistQuantumSecurityLevel: 5,
          },
          oid: '2.16.840.1.101.3.4.3.19',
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
        dependsOn: ['protocol/tls-1.3-pq', kemComponent['bom-ref'], 'crypto/ml-dsa-87'],
      },
    ],
  };
}

export function generateSarifReport(selftestResult) {
  const results = [];
  if (!selftestResult?.postQuantumNegotiated) {
    results.push({
      ruleId: 'PQ-SIDECAR-001',
      level: 'error',
      message: {
        text: `Post-quantum TLS 1.3 key exchange was NOT wire-verified (negotiated=${selftestResult?.negotiatedGroup || 'UNKNOWN'}).`,
      },
    });
  }
  if (!selftestResult?.attestation?.clientHeaderVerified || !selftestResult?.attestation?.upstreamHeaderVerified) {
    results.push({
      ruleId: 'PQ-SIDECAR-002',
      level: 'error',
      message: { text: 'FIPS 204 ML-DSA-87 X-Syzygy-Mesh-PQ hop attestation verification failed.' },
    });
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            organization: 'Syzygy Holdings B.V.',
            informationUri: 'https://github.com/arrowv14342492abdoul-ship-it/syzygy-pq-sidecar',
            rules: [
              {
                id: 'PQ-SIDECAR-001',
                shortDescription: { text: 'Wire-Verified TLS 1.3 FIPS 203 ML-KEM Key Share Required' },
              },
              {
                id: 'PQ-SIDECAR-002',
                shortDescription: { text: 'FIPS 204 ML-DSA-87 Hop Attestation Header Integrity' },
              },
            ],
          },
        },
        invocations: [
          {
            executionSuccessful: Boolean(selftestResult?.passed),
            properties: {
              negotiatedGroup: selftestResult?.negotiatedGroup || null,
              ianaGroupIdHex: selftestResult?.ianaGroupIdHex || null,
              wireVerified: Boolean(selftestResult?.wireVerified),
            },
          },
        ],
        results,
      },
    ],
  };
}
