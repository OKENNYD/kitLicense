'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const {
  generate,
  verify,
  dcrypt,
  generateKeyPair,
  derivePublicKey,
  LicenseKeyError,
  LicenseFormatError,
  LicenseVersionError,
  LicenseDecryptionError,
  LicenseValidationError,
} = require('../src');
const { encodeNumericLicense } = require('../src/utils/formatter');
const {
  FORMAT_VERSION_V2,
  V2_FLAG_COMPRESSED,
  signV2Envelope,
} = require('../src/crypto/envelope');
const { normalizePrivateKey } = require('../src/crypto/keys');

describe('Security, Key Management, and Hardening', () => {
  it('supports PEM, DER, and KeyObject Ed25519 key formats and derivePublicKey()', () => {
    for (const format of ['pem', 'der', 'keyObject']) {
      const pair = generateKeyPair({ format });
      assert.equal(pair.algorithm, 'ed25519');

      const key = generate({ format }, { privateKey: pair.privateKey });
      const res = verify(key, { publicKey: pair.publicKey });
      assert.equal(res.valid, true);
      assert.deepEqual(res.data, { format });

      const derivedPub = derivePublicKey(pair.privateKey, format);
      assert.equal(verify(key, { publicKey: derivedPub }).valid, true);
    }
  });

  it('rejects private keys passed into publicKey verification options', () => {
    const { privateKey } = generateKeyPair();
    const key = generate({ ok: true }, { privateKey });

    assert.throws(() => verify(key, { publicKey: privateKey }), LicenseKeyError);
    assert.throws(() => dcrypt(key, { publicKey: privateKey }), LicenseKeyError);
    assert.throws(
      () => verify(key, { publicKey: crypto.createPrivateKey(privateKey) }),
      LicenseKeyError
    );
  });

  it('rejects non-Ed25519 asymmetric keys (e.g., RSA or ECDSA)', () => {
    const ec = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    assert.throws(() => generate({ ok: true }, { privateKey: ec.privateKey }), LicenseKeyError);
    assert.throws(() => verify('1234-5678', { publicKey: ec.publicKey }), LicenseKeyError);
  });

  it('rejects unsupported license envelope format versions', () => {
    const { publicKey } = generateKeyPair();
    // Craft a syntactically valid numeric key with version byte 0x09
    const fakeEnvelope = Buffer.alloc(100, 0xaa);
    fakeEnvelope[0] = 0x09;
    const key = encodeNumericLicense(fakeEnvelope);

    const res = verify(key, { publicKey });
    assert.equal(res.valid, false);
    assert.equal(res.status, 'invalid');
    assert.equal(res.errorCode, 'LICENSE_VERSION_ERROR');

    assert.throws(() => dcrypt(key, { publicKey }), LicenseVersionError);
  });

  it('prevents decompression bomb attacks by enforcing maxPayloadBytes on inflate', () => {
    const { publicKey, privateKey } = generateKeyPair();
    // Create a legitimately signed v2 envelope whose compressed payload expands to 200 KiB
    const hugeJson = Buffer.from(JSON.stringify({ pad: 'A'.repeat(200 * 1024) }), 'utf8');
    const compressed = zlib.deflateRawSync(hugeJson, { level: zlib.constants.Z_BEST_COMPRESSION });
    assert.ok(compressed.length < 1024, 'Compressed payload should be tiny');

    const licenseIdBuf = Buffer.from('bomb-test', 'utf8');
    const header = Buffer.alloc(1 + 1 + 8 + 1 + licenseIdBuf.length);
    let offset = 0;
    header.writeUInt8(FORMAT_VERSION_V2, offset++);
    header.writeUInt8(V2_FLAG_COMPRESSED, offset++);
    header.writeBigInt64BE(BigInt(Date.now()), offset);
    offset += 8;
    header.writeUInt8(licenseIdBuf.length, offset++);
    licenseIdBuf.copy(header, offset);

    const bodyLenBuf = Buffer.alloc(4);
    bodyLenBuf.writeUInt32BE(compressed.length, 0);
    const padLenBuf = Buffer.alloc(2); // 0 padding bytes

    const unsignedPrefix = Buffer.concat([header, bodyLenBuf, compressed, padLenBuf]);
    const envelope = signV2Envelope(unsignedPrefix, normalizePrivateKey(privateKey));
    const bombKey = encodeNumericLicense(envelope);

    // Default maxPayloadBytes is 64 KiB -> MUST reject decompression!
    const res = verify(bombKey, { publicKey });
    assert.equal(res.valid, false);
    assert.equal(res.status, 'invalid');
    assert.equal(res.errorCode, 'LICENSE_DECRYPTION_ERROR');

    assert.throws(() => dcrypt(bombKey, { publicKey }), LicenseDecryptionError);
  });

  it('rejects unsupported payload schema versions and trailing-padding mismatches', () => {
    const { publicKey, privateKey } = generateKeyPair();
    const privObj = normalizePrivateKey(privateKey);

    // 1. Legitimately signed v2 envelope with unknown schema version `{ v: 99, d: {} }`
    const badSchemaBody = Buffer.from(JSON.stringify({ v: 99, d: {} }), 'utf8');
    const licenseIdBuf = Buffer.from('schema-test', 'utf8');
    const header = Buffer.alloc(1 + 1 + 8 + 1 + licenseIdBuf.length);
    let offset = 0;
    header.writeUInt8(FORMAT_VERSION_V2, offset++);
    header.writeUInt8(0, offset++);
    header.writeBigInt64BE(BigInt(Date.now()), offset);
    offset += 8;
    header.writeUInt8(licenseIdBuf.length, offset++);
    licenseIdBuf.copy(header, offset);

    const bodyLenBuf = Buffer.alloc(4);
    bodyLenBuf.writeUInt32BE(badSchemaBody.length, 0);
    const padLenBuf = Buffer.alloc(2);

    const badSchemaKey = encodeNumericLicense(
      signV2Envelope(Buffer.concat([header, bodyLenBuf, badSchemaBody, padLenBuf]), privObj)
    );
    assert.equal(verify(badSchemaKey, { publicKey }).errorCode, 'LICENSE_VERSION_ERROR');
    assert.throws(() => dcrypt(badSchemaKey, { publicKey }), LicenseVersionError);

    // 2. Legitimately signed v2 envelope with unexpected trailing bytes beyond declared padLen
    const okSchemaBody = Buffer.from(JSON.stringify({ v: 1, d: { ok: true } }), 'utf8');
    const okBodyLen = Buffer.alloc(4);
    okBodyLen.writeUInt32BE(okSchemaBody.length, 0);
    const badTrailingKey = encodeNumericLicense(
      signV2Envelope(
        Buffer.concat([header, okBodyLen, okSchemaBody, padLenBuf, Buffer.from([0xde, 0xad])]),
        privObj
      )
    );
    assert.equal(verify(badTrailingKey, { publicKey }).errorCode, 'LICENSE_DECRYPTION_ERROR');
    assert.throws(() => dcrypt(badTrailingKey, { publicKey }), LicenseDecryptionError);
  });

  it('rejects oversized malformed key strings before BigInt decoding', () => {
    const { publicKey } = generateKeyPair();
    const hugeMalformedKey = '1234-'.repeat(60000) + '1234';

    const res = verify(hugeMalformedKey, { publicKey, maxPayloadBytes: 1024 });
    assert.equal(res.valid, false);
    assert.equal(res.status, 'invalid');
    assert.equal(res.errorCode, 'LICENSE_FORMAT_ERROR');

    assert.throws(
      () => dcrypt(hugeMalformedKey, { publicKey, maxPayloadBytes: 1024 }),
      LicenseFormatError
    );
  });

  it('rejects invalid maxPayloadBytes configuration', () => {
    const { privateKey } = generateKeyPair();
    assert.throws(
      () => generate({ ok: true }, { privateKey, maxPayloadBytes: 0 }),
      LicenseValidationError
    );
    assert.throws(
      () => generate({ ok: true }, { privateKey, maxPayloadBytes: 10 * 1024 * 1024 }),
      LicenseValidationError
    );
  });

  it('uses unique random scrypt salts per license for passphrase-encrypted v2 keys', () => {
    const { publicKey, privateKey } = generateKeyPair();
    const opts = { privateKey, encryptionKey: 'shared-passphrase-2026' };
    const k1 = generate({ user: 'a' }, opts);
    const k2 = generate({ user: 'a' }, opts);
    assert.notEqual(k1, k2);
    assert.deepEqual(dcrypt(k1, { publicKey, encryptionKey: 'shared-passphrase-2026' }), { user: 'a' });
    assert.deepEqual(dcrypt(k2, { publicKey, encryptionKey: 'shared-passphrase-2026' }), { user: 'a' });
  });

  it('hits exact target digit length across consecutive 4-digit multiples without truncation', () => {
    const { publicKey, privateKey } = generateKeyPair();
    for (const target of [340, 344, 348, 352, 356, 360]) {
      const key = generate({ n: target }, { privateKey, length: target, strictLength: true });
      assert.equal(key.replace(/-/g, '').length, target);
      assert.deepEqual(dcrypt(key, { publicKey, length: target, strictLength: true }), { n: target });
    }
  });

  it('rejects non-JSON nested values such as undefined, functions, and nested Date instances', () => {
    const { privateKey } = generateKeyPair();
    assert.throws(() => generate({ keep: 1, omit: undefined }, { privateKey }), LicenseValidationError);
    assert.throws(() => generate({ fn: () => {} }, { privateKey }), LicenseValidationError);
    assert.throws(
      () => generate({ nestedDate: new Date('2027-01-01T00:00:00.000Z') }, { privateKey }),
      LicenseValidationError
    );
  });
});
