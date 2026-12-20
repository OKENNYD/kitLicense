'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { generate, verify, generateKeyPair, generateEncryptionKey } = require('../../src');
const {
  verifyBrowser,
  importEd25519PublicKey,
  BrowserLicenseError,
} = require('../../react/browser-verify');
const { encodeNumericLicense } = require('../../src/utils/formatter');
const {
  FORMAT_VERSION_V2,
  V2_FLAG_COMPRESSED,
  signV2Envelope,
} = require('../../src/crypto/envelope');
const { normalizePrivateKey } = require('../../src/crypto/keys');

describe('@okennyd/kisense/react browser-verify (Web Crypto Ed25519)', () => {
  const { publicKey, privateKey } = generateKeyPair();
  const otherKeys = generateKeyPair();

  it('verifies a Node-generated v2 license using pure Web Crypto Ed25519 (PEM, DER Uint8Array, and CryptoKey)', async () => {
    const data = {
      product: 'vensale',
      customer: 'acme-corp',
      plan: 'enterprise',
      features: ['pos', 'analytics'],
      machineId: 'web-browser-1',
      org: 'Vensale',
      seats: 30,
      unicode: '日本語 🚀',
    };
    const key = generate(data, {
      privateKey,
      licenseId: 'lic-web-001',
      expiry: '2029-12-31T23:59:59Z',
    });

    // 1. SPKI PEM string
    const resPem = await verifyBrowser(key, {
      publicKey,
      licenseId: 'lic-web-001',
    });
    assert.equal(resPem.valid, true);
    assert.equal(resPem.status, 'valid');
    assert.equal(resPem.version, 2);
    assert.equal(resPem.licenseId, 'lic-web-001');
    assert.deepEqual(resPem.data, data);

    // 2. Web Crypto CryptoKey
    const cryptoKey = await importEd25519PublicKey(publicKey);
    const resCryptoKey = await verifyBrowser(key, { publicKey: cryptoKey });
    assert.equal(resCryptoKey.valid, true);

    // 3. SPKI DER Uint8Array
    const derPair = generateKeyPair({ format: 'der' });
    const derKey = generate({ ok: true }, { privateKey: derPair.privateKey });
    const resDer = await verifyBrowser(derKey, {
      publicKey: new Uint8Array(derPair.publicKey),
    });
    assert.equal(resDer.valid, true);
    assert.deepEqual(resDer.data, { ok: true });
  });

  it('decompresses compressed payloads via DecompressionStream and blocks decompression bombs', async () => {
    const largeData = {
      product: 'vensale',
      permissions: Array.from({ length: 120 }, (_, i) => `vensale.module.access_${i}`),
    };
    const key = generate(largeData, { privateKey });
    const res = await verifyBrowser(key, { publicKey });
    assert.equal(res.valid, true);
    assert.deepEqual(res.data, largeData);

    // Decompression bomb expanding to 200 KiB exceeds 64 KiB default maxPayloadBytes
    const hugeJson = Buffer.from(JSON.stringify({ v: 1, d: { pad: 'A'.repeat(200 * 1024) } }), 'utf8');
    const compressed = zlib.deflateRawSync(hugeJson, { level: zlib.constants.Z_BEST_COMPRESSION });
    const idBuf = Buffer.from('web-bomb', 'utf8');
    const header = Buffer.alloc(1 + 1 + 8 + 1 + idBuf.length);
    let offset = 0;
    header.writeUInt8(FORMAT_VERSION_V2, offset++);
    header.writeUInt8(V2_FLAG_COMPRESSED, offset++);
    header.writeBigInt64BE(BigInt(Date.now()), offset);
    offset += 8;
    header.writeUInt8(idBuf.length, offset++);
    idBuf.copy(header, offset);
    const bodyLen = Buffer.alloc(4);
    bodyLen.writeUInt32BE(compressed.length, 0);
    const padLen = Buffer.alloc(2);
    const bombKey = encodeNumericLicense(
      signV2Envelope(Buffer.concat([header, bodyLen, compressed, padLen]), normalizePrivateKey(privateKey))
    );

    const bombRes = await verifyBrowser(bombKey, { publicKey });
    assert.equal(bombRes.valid, false);
    assert.equal(bombRes.status, 'invalid');
    assert.equal(bombRes.errorCode, 'LICENSE_DECRYPTION_ERROR');
  });

  it('verifies encrypted v2 licenses using only publicKey without exposing confidential data', async () => {
    const key = generate(
      { product: 'vensale', secretField: 'server-only' },
      { privateKey, encryptionKey: generateEncryptionKey() }
    );
    const res = await verifyBrowser(key, { publicKey });
    assert.equal(res.valid, true);
    assert.equal(res.encrypted, true);
    assert.equal(res.data, null);
  });

  it('detects expiration, tampered keys, untrusted keys, licenseId mismatches, revocation, and clock rollback', async () => {
    const key = generate(
      { ok: true, product: 'vensale' },
      {
        privateKey,
        licenseId: 'lic-exp-1',
        issuedAt: '2027-01-01T00:00:00Z',
        expiry: '2027-06-01T00:00:00Z',
      }
    );

    // Expired
    const expired = await verifyBrowser(key, {
      publicKey,
      now: Date.parse('2027-06-02T00:00:00Z'),
    });
    assert.equal(expired.valid, false);
    assert.equal(expired.status, 'expired');
    assert.equal(expired.expired, true);

    // Clock rollback
    const rollback = await verifyBrowser(key, {
      publicKey,
      now: Date.parse('2026-01-01T00:00:00Z'),
    });
    assert.equal(rollback.valid, false);
    assert.equal(rollback.errorCode, 'LICENSE_CLOCK_ERROR');

    // Wrong public key
    const untrusted = await verifyBrowser(key, {
      publicKey: otherKeys.publicKey,
      now: Date.parse('2027-02-01T00:00:00Z'),
    });
    assert.equal(untrusted.valid, false);
    assert.equal(untrusted.errorCode, 'LICENSE_SIGNATURE_ERROR');

    // Misplaced application-specific option rejected
    await assert.rejects(
      () => verifyBrowser(key, { publicKey, product: 'other-app' }),
      (err) => err instanceof BrowserLicenseError && err.code === 'LICENSE_VALIDATION_ERROR'
    );

    // licenseId mismatch
    const wrongId = await verifyBrowser(key, {
      publicKey,
      licenseId: 'other-id',
      now: Date.parse('2027-02-01T00:00:00Z'),
    });
    assert.equal(wrongId.valid, false);
    assert.equal(wrongId.errorCode, 'LICENSE_METADATA_ERROR');

    // Revoked
    const revoked = await verifyBrowser(key, {
      publicKey,
      revokedLicenseIds: ['lic-exp-1'],
      now: Date.parse('2027-02-01T00:00:00Z'),
    });
    assert.equal(revoked.valid, false);
    assert.equal(revoked.errorCode, 'LICENSE_METADATA_ERROR');
  });

  it('supports key rotation maps and rejects mismatched keyIds', async () => {
    const k1 = generateKeyPair();
    const k2 = generateKeyPair();
    const good = generate({ ok: true }, { privateKey: k2.privateKey, keyId: 'k2' });
    const bad = generate({ ok: true }, { privateKey: k1.privateKey, keyId: 'k2' });

    const okRes = await verifyBrowser(good, { publicKeys: { k1: k1.publicKey, k2: k2.publicKey } });
    assert.equal(okRes.valid, true);

    const badRes = await verifyBrowser(bad, { publicKeys: { k1: k1.publicKey, k2: k2.publicKey } });
    assert.equal(badRes.valid, false);
    assert.equal(badRes.errorCode, 'LICENSE_SIGNATURE_ERROR');
  });

  it('forbids private keys and legacy symmetric secrets in browser code and rejects v1 keys', async () => {
    const v1Key = generate({ legacy: true }, { secret: 'legacy-secret-123' });

    await assert.rejects(
      () => verifyBrowser(v1Key, { privateKey }),
      (err) => err instanceof BrowserLicenseError && err.code === 'LICENSE_KEY_ERROR'
    );
    await assert.rejects(
      () => verifyBrowser(v1Key, { secret: 'legacy-secret-123' }),
      (err) => err instanceof BrowserLicenseError && err.code === 'LICENSE_KEY_ERROR'
    );
    await assert.rejects(
      () => verifyBrowser(v1Key, { publicKey: privateKey }),
      (err) => err instanceof BrowserLicenseError && err.code === 'LICENSE_KEY_ERROR'
    );

    // v1 key presented to v2 browser verifier returns invalid with LICENSE_VERSION_ERROR
    const v1Res = await verifyBrowser(v1Key, { publicKey });
    assert.equal(v1Res.valid, false);
    assert.equal(v1Res.version, 1);
    assert.equal(v1Res.errorCode, 'LICENSE_VERSION_ERROR');
  });

  it('supports optional server-side verification via verifyUrl and custom verifier, surfacing infra errors', async () => {
    const key = generate({ ok: true }, { privateKey });

    // Custom verifier success
    const customRes = await verifyBrowser(key, {
      verifier: async () => ({
        valid: true,
        status: 'valid',
        version: 2,
        expired: false,
        encrypted: false,
        licenseId: 'srv-1',
        issuedAt: null,
        issuedAtMs: null,
        expiry: null,
        expiresAt: null,
        remainingMs: null,
        metadata: null,
        data: { fromServer: true },
        reason: null,
      }),
    });
    assert.equal(customRes.valid, true);
    assert.deepEqual(customRes.data, { fromServer: true });

    // verifyUrl with mock fetch returning 200
    const mockFetchOk = async (url, init) => {
      assert.equal(url, '/api/license/verify');
      assert.equal(init.method, 'POST');
      assert.deepEqual(JSON.parse(init.body), { license: key });
      return {
        ok: true,
        status: 200,
        json: async () => ({ valid: true, status: 'valid', expired: false }),
      };
    };
    const urlRes = await verifyBrowser(key, {
      verifyUrl: '/api/license/verify',
      fetch: mockFetchOk,
    });
    assert.equal(urlRes.valid, true);

    // verifyUrl returning 503 throws LICENSE_VERIFICATION_UNAVAILABLE (distinct from invalid/expired!)
    await assert.rejects(
      () =>
        verifyBrowser(key, {
          verifyUrl: '/api/license/verify',
          fetch: async () => ({ ok: false, status: 503 }),
        }),
      (err) => err instanceof BrowserLicenseError && err.code === 'LICENSE_VERIFICATION_UNAVAILABLE'
    );
  });

  it('produces identical verification semantics to Node.js verify() across the full compatibility matrix', async () => {
    const now = Date.parse('2027-03-01T00:00:00Z');
    const k1 = generateKeyPair();
    const k2 = generateKeyPair();

    const validKey = generate(
      {
        product: 'vensale',
        customer: 'acme-corp',
        plan: 'enterprise',
        features: ['pos', 'reports'],
        seats: 15,
      },
      {
        privateKey,
        licenseId: 'parity-1',
        issuedAt: '2027-01-01T00:00:00Z',
        expiry: '2027-12-31T23:59:59Z',
      }
    );

    const encryptedKey = generate(
      { secret: 'hidden-in-browser' },
      {
        privateKey,
        encryptionKey: generateEncryptionKey(),
        licenseId: 'parity-enc',
        issuedAt: '2027-01-01T00:00:00Z',
        expiry: '2027-12-31T23:59:59Z',
      }
    );

    const rotatedKey = generate(
      { rotated: true },
      {
        privateKey: k2.privateKey,
        licenseId: 'parity-rot',
        issuedAt: '2027-01-01T00:00:00Z',
        expiry: '2027-12-31T23:59:59Z',
        keyId: 'k2',
      }
    );

    const mismatchedKeyIdKey = generate(
      { rotated: false },
      {
        privateKey: k1.privateKey,
        licenseId: 'parity-bad-rot',
        issuedAt: '2027-01-01T00:00:00Z',
        keyId: 'k2',
      }
    );

    // Crafted unsupported envelope version 0x09
    const unsupportedEnvelope = Buffer.alloc(100, 0xaa);
    unsupportedEnvelope[0] = 0x09;
    const unsupportedVersionKey = encodeNumericLicense(unsupportedEnvelope);

    const cases = [
      // 1. Valid license
      { key: validKey, opts: { publicKey, licenseId: 'parity-1', now } },
      // 2. Expired license
      { key: validKey, opts: { publicKey, now: Date.parse('2028-01-01T00:00:00Z') } },
      // 3. Invalid signature (untrusted public key)
      { key: validKey, opts: { publicKey: otherKeys.publicKey, now } },
      // 4. Malformed license format
      { key: '1234-5678-9012-3456', opts: { publicKey, now } },
      { key: '1234--5678-9012', opts: { publicKey, now } },
      // 5. Revoked license
      { key: validKey, opts: { publicKey, revokedLicenseIds: ['parity-1'], now } },
      // 6. licenseId mismatch
      { key: validKey, opts: { publicKey, licenseId: 'wrong-id', now } },
      // 7. Encrypted v2 verified with publicKey only
      { key: encryptedKey, opts: { publicKey, now } },
      // 8. Clock rollback
      { key: validKey, opts: { publicKey, now: Date.parse('2026-01-01T00:00:00Z') } },
      // 9. Public-key rotation (valid & mismatched keyId)
      { key: rotatedKey, opts: { publicKeys: { k1: k1.publicKey, k2: k2.publicKey }, now } },
      { key: mismatchedKeyIdKey, opts: { publicKeys: { k1: k1.publicKey, k2: k2.publicKey }, now } },
      // 10. Unsupported envelope version
      { key: unsupportedVersionKey, opts: { publicKey, now } },
    ];

    for (const c of cases) {
      const nodeRes = verify(c.key, c.opts);
      const webRes = await verifyBrowser(c.key, c.opts);
      assert.deepEqual(webRes, nodeRes);
    }
  });

  it('throws clear LICENSE_CRYPTO_UNAVAILABLE error when Web Crypto or DecompressionStream is unavailable', async () => {
    const key = generate(
      { permissions: Array.from({ length: 80 }, (_, i) => `perm.item.${i}`) },
      { privateKey }
    );

    // Simulate missing DecompressionStream
    const origDecompression = globalThis.DecompressionStream;
    try {
      globalThis.DecompressionStream = undefined;
      await assert.rejects(
        () => verifyBrowser(key, { publicKey }),
        (err) => err instanceof BrowserLicenseError && err.code === 'LICENSE_CRYPTO_UNAVAILABLE'
      );
    } finally {
      globalThis.DecompressionStream = origDecompression;
    }
  });

  it('contains zero Node.js built-in imports or Buffer usage anywhere in react/ runtime modules', () => {
    const reactDir = path.resolve(__dirname, '../../react');
    const jsFiles = fs.readdirSync(reactDir).filter((f) => f.endsWith('.js') || f.endsWith('.mjs'));
    const forbiddenPatterns = [
      /node:crypto/,
      /node:zlib/,
      /node:events/,
      /node:fs/,
      /node:path/,
      /require\(['"](?:crypto|zlib|events|fs|path|buffer)['"]\)/,
      /\bBuffer\b/,
    ];

    for (const file of jsFiles) {
      const rawSrc = fs.readFileSync(path.join(reactDir, file), 'utf8');
      // Strip block and line comments before scanning executable source code
      const codeOnly = rawSrc
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/\/\/[^\n]*/g, '');

      for (const pattern of forbiddenPatterns) {
        assert.equal(
          pattern.test(codeOnly),
          false,
          `react/${file} must not reference Node-only module or Buffer (${pattern})`
        );
      }
    }
  });
});
