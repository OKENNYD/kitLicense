'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {
  generate,
  generateAsync,
  verify,
  verifyAsync,
  dcrypt,
  dcryptAsync,
  watch,
  generateKeyPair,
  generateEncryptionKey,
  LicenseValidationError,
  LicenseKeyError,
  LicenseFormatError,
  LicenseSignatureError,
  LicenseDecryptionError,
} = require('../src');
const { encodeNumericLicense, parseNumericLicense } = {
  ...require('../src/utils/formatter'),
  ...require('../src/utils/parser'),
};
const {
  FORMAT_VERSION_V2,
  V2_FLAG_HAS_EXPIRY,
  V2_FLAG_HAS_META,
  V2_FLAG_ENCRYPTED,
  V2_KEY_MODE_SCRYPT,
  signV2Envelope,
} = require('../src/crypto/envelope');
const { normalizePrivateKey } = require('../src/crypto/keys');
const { parsePlaintext } = require('../src/crypto/decrypt');
const { parseTimestamp } = require('../src/utils/validation');

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function buildRawV2Envelope({
  privObj,
  flags = 0,
  issuedAt = BigInt(Date.now()),
  expiry = null,
  licenseIdBuf = Buffer.from('lic-raw-1', 'utf8'),
  metaBuf = null,
  bodyBuf = Buffer.from(JSON.stringify({ v: 1, d: { ok: true } }), 'utf8'),
  padLen = 0,
}) {
  const parts = [Buffer.from([FORMAT_VERSION_V2, flags])];
  const iatBuf = Buffer.alloc(8);
  iatBuf.writeBigInt64BE(issuedAt, 0);
  parts.push(iatBuf);

  if (expiry !== null) {
    const expBuf = Buffer.alloc(8);
    expBuf.writeBigInt64BE(expiry, 0);
    parts.push(expBuf);
  }

  parts.push(Buffer.from([licenseIdBuf.length]), licenseIdBuf);

  if (metaBuf !== null) {
    const ml = Buffer.alloc(2);
    ml.writeUInt16BE(metaBuf.length, 0);
    parts.push(ml, metaBuf);
  }

  const bl = Buffer.alloc(4);
  bl.writeUInt32BE(bodyBuf.length, 0);
  parts.push(bl, bodyBuf);

  const pl = Buffer.alloc(2);
  pl.writeUInt16BE(padLen, 0);
  parts.push(pl);
  if (padLen > 0) {
    parts.push(Buffer.alloc(padLen, 0x42));
  }

  return signV2Envelope(Buffer.concat(parts), privObj);
}

describe('1. Timestamp validation hardening', () => {
  const { publicKey, privateKey } = generateKeyPair();
  const privObj = normalizePrivateKey(privateKey);

  it('validates low-year ISO-8601 strings (years 0001..0099) without 1900 rollover bug', () => {
    const ms = parseTimestamp('0050-06-15T12:00:00Z', 'expiry');
    assert.equal(new Date(ms).getUTCFullYear(), 50);
    assert.equal(new Date(ms).getUTCMonth(), 5);
    assert.equal(new Date(ms).getUTCDate(), 15);
  });

  it('accepts valid ISO-8601 fractional seconds and timezone offsets', () => {
    const ms = parseTimestamp('2028-03-15T14:30:45.123456+02:30', 'expiry');
    assert.equal(Number.isSafeInteger(ms), true);
  });

  it('rejects year 0000, leap second 60, and out-of-range timezone offsets', () => {
    assert.throws(() => parseTimestamp('0000-01-01T00:00:00Z', 'expiry'), LicenseValidationError);
    assert.throws(() => parseTimestamp('2028-06-30T23:59:60Z', 'expiry'), LicenseValidationError);
    assert.throws(() => parseTimestamp('2028-06-30T12:00:00+25:00', 'expiry'), LicenseValidationError);
    assert.throws(() => parseTimestamp('2028-06-30T12:00:00+02:60', 'expiry'), LicenseValidationError);
  });

  it('rejects negative issuedAt and expiry earlier than issuedAt on generate()', () => {
    assert.throws(
      () => generate({ ok: true }, { privateKey, issuedAt: -1000 }),
      LicenseValidationError
    );
    assert.throws(
      () =>
        generate(
          { ok: true },
          {
            privateKey,
            issuedAt: '2027-06-01T00:00:00Z',
            expiry: '2027-05-01T00:00:00Z',
          }
        ),
      LicenseValidationError
    );
  });

  it('rejects signed envelopes with negative issuedAt or out-of-range BigInt timestamps', () => {
    const negIatKey = encodeNumericLicense(
      buildRawV2Envelope({ privObj, issuedAt: -5000n })
    );
    assert.equal(verify(negIatKey, { publicKey }).errorCode, 'LICENSE_DECRYPTION_ERROR');

    const hugeExpKey = encodeNumericLicense(
      buildRawV2Envelope({
        privObj,
        flags: V2_FLAG_HAS_EXPIRY,
        issuedAt: 1000n,
        expiry: 9000000000000000n,
      })
    );
    assert.equal(verify(hugeExpKey, { publicKey }).errorCode, 'LICENSE_DECRYPTION_ERROR');
  });

  it('rejects signed envelopes whose expiry precedes issuedAt', () => {
    const invertedKey = encodeNumericLicense(
      buildRawV2Envelope({
        privObj,
        flags: V2_FLAG_HAS_EXPIRY,
        issuedAt: 2000000000n,
        expiry: 1000000000n,
      })
    );
    const res = verify(invertedKey, { publicKey });
    assert.equal(res.valid, false);
    assert.equal(res.errorCode, 'LICENSE_DECRYPTION_ERROR');
    assert.equal(res.version, 2);
  });
});

describe('2. Strict metadata, boolean, and options validation', () => {
  const { publicKey, privateKey } = generateKeyPair();
  const privObj = normalizePrivateKey(privateKey);

  it('rejects malformed signed metadata instead of silently coercing fields', () => {
    const badMetaPayloads = [
      { features: 'not-an-array' },
      { features: ['dup', 'dup'] },
      { product: 12345 },
      { unknownField: 'surprise' },
      { plan: '' },
    ];

    for (const meta of badMetaPayloads) {
      const key = encodeNumericLicense(
        buildRawV2Envelope({
          privObj,
          flags: V2_FLAG_HAS_META,
          metaBuf: Buffer.from(JSON.stringify(meta), 'utf8'),
        })
      );
      const res = verify(key, { publicKey });
      assert.equal(res.valid, false);
      assert.equal(res.errorCode, 'LICENSE_DECRYPTION_ERROR');
    }
  });

  it('rejects invalid UTF-8 bytes in signed licenseId and metadata', () => {
    const badUtf8 = Buffer.from([0xff, 0xfe, 0xfd]);
    const badIdKey = encodeNumericLicense(
      buildRawV2Envelope({ privObj, licenseIdBuf: badUtf8 })
    );
    assert.equal(verify(badIdKey, { publicKey }).errorCode, 'LICENSE_DECRYPTION_ERROR');

    const badMetaKey = encodeNumericLicense(
      buildRawV2Envelope({ privObj, flags: V2_FLAG_HAS_META, metaBuf: badUtf8 })
    );
    assert.equal(verify(badMetaKey, { publicKey }).errorCode, 'LICENSE_DECRYPTION_ERROR');
  });

  it('strictly validates all boolean configuration options', () => {
    const key = generate({ ok: true }, { privateKey });
    assert.throws(() => generate({ ok: true }, { privateKey, strictLength: 'false' }), LicenseValidationError);
    assert.throws(() => generate({ ok: true }, { privateKey, allowPastExpiry: 0 }), LicenseValidationError);
    assert.throws(() => verify(key, { publicKey, allowLegacyV1: 'true' }), LicenseValidationError);
    assert.throws(() => verify(key, { publicKey, strictLength: 1 }), LicenseValidationError);
    assert.throws(() => dcrypt(key, { publicKey, checkExpiry: 'yes' }), LicenseValidationError);
    assert.throws(() => watch(key, { publicKey, autoStart: 'false' }), LicenseValidationError);
    assert.throws(() => watch(key, { publicKey, unref: 1 }), LicenseValidationError);
    assert.throws(() => watch(key, { publicKey, detectClockRollback: 'no' }), LicenseValidationError);
  });

  it('rejects non-plain configuration objects and async/non-boolean revocation predicates', () => {
    const key = generate({ ok: true }, { privateKey });
    assert.throws(() => generate({ ok: true }, new Map()), LicenseValidationError);
    assert.throws(() => verify(key, new Date()), LicenseValidationError);
    assert.throws(() => dcrypt(key, new Set()), LicenseValidationError);

    // Async predicate returns a Promise (truthy if not checked!) -> must throw LicenseValidationError
    assert.throws(
      () => verify(key, { publicKey, revokedLicenseIds: async () => false }),
      LicenseValidationError
    );
    assert.throws(
      () => verify(key, { publicKey, revokedLicenseIds: () => 'yes' }),
      LicenseValidationError
    );
  });
});

describe('3. Recursive nested payload validation & serialized size check', () => {
  const { publicKey, privateKey } = generateKeyPair();

  it('rejects nested Date, class instances, getters, toJSON, NaN, Infinity, symbols, undefined, sparse arrays, and deep nesting', () => {
    class Foo {
      constructor() {
        this.a = 1;
      }
    }

    const withGetter = {};
    Object.defineProperty(withGetter, 'dyn', { enumerable: true, get: () => 42 });

    const withSymbolKey = { [Symbol('s')]: 1 };
    // eslint-disable-next-line no-sparse-arrays
    const sparse = [1, , 3];

    let deep = { leaf: true };
    for (let i = 0; i < 40; i += 1) {
      deep = { child: deep };
    }

    const invalidPayloads = [
      { nested: { at: new Date() } },
      { nested: new Foo() },
      { nested: { x: undefined } },
      { list: [1, undefined] },
      { list: sparse },
      { val: Number.NaN },
      { val: Number.POSITIVE_INFINITY },
      { val: Symbol('sym') },
      { nested: withGetter },
      { nested: { toJSON: 'custom' } },
      withSymbolKey,
      deep,
    ];

    for (const payload of invalidPayloads) {
      assert.throws(() => generate(payload, { privateKey }), LicenseValidationError);
    }
  });

  it('allows valid nested plain objects, arrays, null, booleans, finite numbers, and shared non-circular references', () => {
    const shared = { tag: 'v1' };
    const data = {
      a: shared,
      b: shared,
      items: [null, true, false, 0, -42.5, 'text', { nested: [1, 2] }],
    };
    const key = generate(data, { privateKey });
    assert.deepEqual(dcrypt(key, { publicKey }), data);
  });

  it('enforces maxPayloadBytes against the final versioned schema payload `{ v: 1, d: data }`', () => {
    // `{ "v":1,"d":{"x":"..."} }` is 16 bytes larger than `{"x":"..."}`
    const data = { x: 'a'.repeat(50) };
    const rawLen = Buffer.byteLength(JSON.stringify(data), 'utf8');
    // Setting maxPayloadBytes to rawLen must fail because `{ v: 1, d: data }` exceeds rawLen
    assert.throws(
      () => generate(data, { privateKey, maxPayloadBytes: rawLen }),
      LicenseValidationError
    );
  });
});

describe('4. Cryptographic key separation, KDF validation, and async APIs', () => {
  const { publicKey, privateKey } = generateKeyPair();
  const privObj = normalizePrivateKey(privateKey);

  it('enforces strict separation between signing, verification, and encryption keys', () => {
    const aesKey = generateEncryptionKey();
    const key = generate({ ok: true }, { privateKey, encryptionKey: aesKey });

    // Public key cannot sign licenses
    assert.throws(() => generate({ ok: true }, { privateKey: publicKey }), LicenseKeyError);
    // AES key cannot sign licenses
    assert.throws(() => generate({ ok: true }, { privateKey: aesKey }), LicenseKeyError);
    // Private key cannot verify licenses
    assert.throws(() => verify(key, { publicKey: privateKey }), LicenseKeyError);
    // Simultaneous secret + encryptionKey rejected as ambiguous
    assert.throws(
      () => generate({ ok: true }, { privateKey, secret: 'long-secret-123', encryptionKey: aesKey }),
      LicenseValidationError
    );
    assert.throws(
      () => verify(key, { publicKey, secret: 'long-secret-123', encryptionKey: aesKey }),
      LicenseValidationError
    );
    // Signing key cannot decrypt AES payload
    const wrongDecrypt = verify(key, { publicKey, encryptionKey: privateKey });
    assert.equal(wrongDecrypt.valid, false);
    assert.equal(wrongDecrypt.errorCode, 'LICENSE_DECRYPTION_ERROR');
  });

  it('enforces consistent weak encryption key rejection during verify() and dcrypt()', () => {
    const key = generate({ ok: true }, { privateKey, encryptionKey: 'strong-passphrase-123' });
    assert.throws(() => verify(key, { publicKey, encryptionKey: 'short' }), LicenseKeyError);
    assert.throws(() => dcrypt(key, { publicKey, encryptionKey: Buffer.alloc(16, 1) }), LicenseKeyError);
  });

  it('rejects unsupported scrypt KDF parameter profile in encrypted v2 envelope', () => {
    const fakeEncryptedBody = Buffer.concat([
      Buffer.from([V2_KEY_MODE_SCRYPT, 0x99]), // unknown KDF profile 0x99
      Buffer.alloc(16 + 12 + 16 + 8, 0xaa),
    ]);
    const key = encodeNumericLicense(
      buildRawV2Envelope({ privObj, flags: V2_FLAG_ENCRYPTED, bodyBuf: fakeEncryptedBody })
    );
    const res = verify(key, { publicKey, encryptionKey: 'strong-passphrase-123' });
    assert.equal(res.valid, false);
    assert.equal(res.errorCode, 'LICENSE_DECRYPTION_ERROR');
  });

  it('supports generateAsync(), verifyAsync(), and dcryptAsync() with non-blocking scrypt', async () => {
    const data = { org: 'async-corp', seats: 99 };
    const key = await generateAsync(data, {
      privateKey,
      encryptionKey: 'async-passphrase-2026',
      product: 'cloud-api',
      expiry: '2029-01-01T00:00:00Z',
    });

    const verified = await verifyAsync(key, {
      publicKey,
      encryptionKey: 'async-passphrase-2026',
      product: 'cloud-api',
    });
    assert.equal(verified.valid, true);
    assert.deepEqual(verified.data, data);

    const recovered = await dcryptAsync(key, {
      publicKey,
      encryptionKey: 'async-passphrase-2026',
    });
    assert.deepEqual(recovered, data);
  });
});

describe('5. Verify-before-parse & key rotation hardening', () => {
  it('never parses untrusted JSON metadata before Ed25519 signature verification', () => {
    const trusted = generateKeyPair();
    const attacker = generateKeyPair();
    const attackerPriv = normalizePrivateKey(attacker.privateKey);

    // Crafted envelope with completely broken metadata JSON, signed by attacker
    const crafted = encodeNumericLicense(
      buildRawV2Envelope({
        privObj: attackerPriv,
        flags: V2_FLAG_HAS_META,
        metaBuf: Buffer.from('{not valid json at all!!!', 'utf8'),
      })
    );

    // Must fail with LicenseSignatureError (never reaching metadata JSON.parse)
    const res = verify(crafted, { publicKeys: { k1: trusted.publicKey } });
    assert.equal(res.valid, false);
    assert.equal(res.errorCode, 'LICENSE_SIGNATURE_ERROR');
    assert.equal(res.version, 2);
  });

  it('rejects keyId mismatch where another trusted key signed a different keyId claim', () => {
    const k1 = generateKeyPair();
    const k2 = generateKeyPair();

    // Signed by k1, but metadata falsely claims keyId "k2"
    const mismatched = generate({ ok: true }, { privateKey: k1.privateKey, keyId: 'k2' });
    const res = verify(mismatched, {
      publicKeys: { k1: k1.publicKey, k2: k2.publicKey },
    });
    assert.equal(res.valid, false);
    assert.equal(res.errorCode, 'LICENSE_SIGNATURE_ERROR');
  });

  it('enforces MAX_PUBLIC_KEYS (32) and rejects duplicate trimmed key IDs', () => {
    const keysArr = Array.from({ length: 33 }, () => generateKeyPair().publicKey);
    assert.throws(() => verify('1234-5678', { publicKeys: keysArr }), LicenseKeyError);

    const k = generateKeyPair().publicKey;
    assert.throws(
      () => verify('1234-5678', { publicKeys: { keyA: k, ' keyA ': k } }),
      LicenseKeyError
    );
  });
});

describe('6. Watcher renewal, stale status, and lifecycle edge cases', () => {
  const { publicKey, privateKey } = generateKeyPair();

  it('emits "renewed" and "change" (without duplicate "valid") when renewing valid -> valid', async () => {
    const key1 = generate(
      { seats: 5 },
      { privateKey, licenseId: 'lic-v1', expiry: '2028-01-01T00:00:00Z' }
    );
    const key2 = generate(
      { seats: 20 },
      { privateKey, licenseId: 'lic-v2', expiry: '2029-01-01T00:00:00Z' }
    );

    const validCalls = [];
    const renewedCalls = [];
    const changeCalls = [];
    const cbCalls = [];

    const watcher = watch(
      key1,
      { publicKey, interval: 5000, autoStart: false },
      (s) => cbCalls.push(s.licenseId)
    );
    watcher.on('valid', (s) => validCalls.push(s.licenseId));
    watcher.on('renewed', (next, prev) =>
      renewedCalls.push({ next: next.licenseId, prev: prev.licenseId })
    );
    watcher.on('change', (next, prev) =>
      changeCalls.push({ next: next.licenseId, prev: prev ? prev.licenseId : null })
    );

    watcher.start();
    watcher.updateKey(key2);
    watcher.destroy();

    assert.deepEqual(validCalls, ['lic-v1']);
    assert.deepEqual(renewedCalls, [{ next: 'lic-v2', prev: 'lic-v1' }]);
    assert.deepEqual(changeCalls, [
      { next: 'lic-v1', prev: null },
      { next: 'lic-v2', prev: 'lic-v1' },
    ]);
    assert.deepEqual(cbCalls, ['lic-v1', 'lic-v2']);
  });

  it('supports updateKey() while stopped without restarting timers', () => {
    const key1 = generate({ n: 1 }, { privateKey, licenseId: 'stopped-1' });
    const key2 = generate({ n: 2 }, { privateKey, licenseId: 'stopped-2' });

    const renewed = [];
    const watcher = watch(key1, { publicKey, interval: 50, autoStart: false });
    watcher.on('renewed', (s) => renewed.push(s.licenseId));

    watcher.check();
    assert.equal(watcher.isRunning, false);

    watcher.updateKey(key2);
    assert.equal(watcher.isRunning, false);
    assert.deepEqual(renewed, ['stopped-2']);
    watcher.destroy();
  });

  it('supports updateKey() transitions from valid -> invalid and restarting after stop()', async () => {
    const key1 = generate({ n: 1 }, { privateKey, licenseId: 'valid-to-invalid' });
    const events = [];
    const watcher = watch(key1, { publicKey, interval: 40, autoStart: false });
    watcher.on('valid', () => events.push('valid'));
    watcher.on('invalid', () => events.push('invalid'));

    watcher.start();
    assert.equal(watcher.isRunning, true);
    watcher.updateKey('1234-5678-9012-3456');
    assert.equal(watcher.status.status, 'invalid');

    watcher.stop();
    assert.equal(watcher.isRunning, false);

    // Restart after stop() resumes cleanly
    watcher.start();
    assert.equal(watcher.isRunning, true);
    watcher.updateKey(key1);
    assert.equal(watcher.status.status, 'valid');
    watcher.destroy();

    assert.deepEqual(events, ['valid', 'invalid', 'valid']);
  });

  it('handles destroying during an autoStart callback (no TDZ error) and stopping during an event listener', async () => {
    const key1 = generate({ n: 1 }, { privateKey, licenseId: 'cb-destroy' });
    // Because autoStart initial callback is deferred by a microtask, referencing `watcher1` directly is TDZ-safe!
    const watcher1 = watch(key1, { publicKey, interval: 50 }, () => {
      watcher1.destroy();
    });
    await delay(15);
    assert.equal(watcher1.isDestroyed, true);
    assert.equal(watcher1.isRunning, false);

    const watcher2 = watch(key1, { publicKey, interval: 50, autoStart: false });
    watcher2.on('valid', () => {
      watcher2.stop();
    });
    watcher2.start();
    assert.equal(watcher2.isRunning, false);
    watcher2.destroy();
  });

  it('supports async onError handlers, tracks lastCheckSucceeded/statusStale, and rejects fractional intervals', async () => {
    const key = generate({ ok: true }, { privateKey });
    assert.throws(() => watch(key, { publicKey, interval: 100.5 }), LicenseValidationError);

    let failNow = false;
    let onErrorCalled = 0;

    const watcher = watch(key, {
      publicKey,
      interval: 50,
      autoStart: false,
      now: () => {
        if (failNow) throw new Error('Transient clock error');
        return Date.now();
      },
      onError: async () => {
        onErrorCalled += 1;
        await delay(5);
        throw new Error('Async onError rejection must be contained');
      },
    });

    watcher.start();
    assert.equal(watcher.lastCheckSucceeded, true);
    assert.equal(watcher.statusStale, false);

    failNow = true;
    watcher.check();
    assert.equal(watcher.lastCheckFailed, true);
    assert.equal(watcher.lastCheckSucceeded, false);
    assert.equal(watcher.statusStale, true);

    failNow = false;
    watcher.check();
    assert.equal(watcher.lastCheckSucceeded, true);
    assert.equal(watcher.statusStale, false);

    await delay(25);
    watcher.destroy();
    assert.equal(onErrorCalled, 1);
  });

  it('reuses instance-scoped derived passphrase key in watcher and clears it on destroy()', () => {
    const encKey = 'watcher-scrypt-passphrase-2026';
    const key = generate({ ok: true }, { privateKey, encryptionKey: encKey });
    const watcher = watch(key, { publicKey, encryptionKey: encKey, autoStart: false });
    watcher.check();
    assert.equal(watcher.status.valid, true);
    assert.equal(watcher._kdfCache.size, 1);
    watcher.check();
    assert.equal(watcher._kdfCache.size, 1);
    watcher.destroy();
    assert.equal(watcher._kdfCache.size, 0);
  });
});

describe('7. Legacy v1 hardening & numeric format edge cases', () => {
  const { publicKey, privateKey } = generateKeyPair();

  it('rejects non-ASCII digits and edge-case malformed numeric strings cleanly', () => {
    const badInputs = [
      '١٢٣٤-٥٦٧٨-٩٠١٢-٣٤٥٦', // Arabic-Indic digits
      '１２３４-５６７８-９０１２', // Fullwidth digits
      '-1234-5678',
      '1234-5678-',
      '----',
      '1',
    ];
    for (const bad of badInputs) {
      assert.throws(() => parseNumericLicense(bad), LicenseFormatError);
      assert.equal(verify(bad, { publicKey }).status, 'invalid');
    }
  });

  it('round-trips Unicode payloads, leading-zero binary envelopes, and large compressed payloads', () => {
    // Leading 0x00 bytes in binary envelope preserved losslessly via 0x01 sentinel
    const zeroPrefixed = Buffer.from([0x00, 0x00, 0x00, 0x42, 0xff]);
    const encoded = encodeNumericLicense(zeroPrefixed);
    assert.deepEqual(parseNumericLicense(encoded).envelope, zeroPrefixed);

    // Rich Unicode payload
    const unicodeData = {
      name: '日本語 🚀 العربية עברית Café',
      emoji: '🔐✅',
    };
    const uniKey = generate(unicodeData, { privateKey });
    assert.deepEqual(dcrypt(uniKey, { publicKey }), unicodeData);

    // Large (~32 KiB) repetitive payload compresses cleanly and round-trips
    const bigData = { entries: Array.from({ length: 400 }, (_, i) => `item-permission-record-${i}`) };
    const bigKey = generate(bigData, { privateKey });
    assert.deepEqual(dcrypt(bigKey, { publicKey }), bigData);
  });

  it('validates legacy v1 parsePlaintext root-object, UTF-8, and timestamp boundaries', () => {
    // Non-object JSON `[1,2,3]`
    const arrJson = Buffer.from('[1,2,3]', 'utf8');
    const bufArr = Buffer.alloc(1 + 4 + arrJson.length);
    bufArr.writeUInt8(0, 0);
    bufArr.writeUInt32BE(arrJson.length, 1);
    arrJson.copy(bufArr, 5);
    assert.throws(() => parsePlaintext(bufArr), LicenseDecryptionError);

    // Invalid UTF-8 bytes
    const badUtf8 = Buffer.from([0xff, 0xfe, 0xfd]);
    const bufUtf8 = Buffer.alloc(1 + 4 + badUtf8.length);
    bufUtf8.writeUInt8(0, 0);
    bufUtf8.writeUInt32BE(badUtf8.length, 1);
    badUtf8.copy(bufUtf8, 5);
    assert.throws(() => parsePlaintext(bufUtf8), LicenseDecryptionError);

    // Out-of-range expiry timestamp in v1 plaintext
    const okJson = Buffer.from('{"a":1}', 'utf8');
    const bufBadExp = Buffer.alloc(1 + 8 + 4 + okJson.length);
    bufBadExp.writeUInt8(0x02, 0); // FLAG_HAS_EXPIRY
    bufBadExp.writeBigInt64BE(9000000000000000n, 1);
    bufBadExp.writeUInt32BE(okJson.length, 9);
    okJson.copy(bufBadExp, 13);
    assert.throws(() => parsePlaintext(bufBadExp), LicenseDecryptionError);
  });

  it('supports generateAsync, verifyAsync, and dcryptAsync with legacy v1 licenses', async () => {
    const v1Key = await generateAsync({ legacyAsync: true }, { secret: 'legacy-secret-123' });
    const res = await verifyAsync(v1Key, { secret: 'legacy-secret-123' });
    assert.equal(res.valid, true);
    assert.equal(res.version, 1);
    assert.deepEqual(await dcryptAsync(v1Key, { secret: 'legacy-secret-123' }), {
      legacyAsync: true,
    });
  });

  it('preserves detected version in invalid results for both v1 and v2 keys', () => {
    const v1Key = generate({ a: 1 }, { secret: 'legacy-secret-123' });
    const v2Key = generate({ a: 1 }, { privateKey });

    const v1Bad = verify(v1Key, { secret: 'wrong-secret' });
    assert.equal(v1Bad.valid, false);
    assert.equal(v1Bad.version, 1);

    const v1Disabled = verify(v1Key, { secret: 'legacy-secret-123', allowLegacyV1: false });
    assert.equal(v1Disabled.valid, false);
    assert.equal(v1Disabled.version, 1);

    const v2Bad = verify(v2Key, { publicKey: generateKeyPair().publicKey });
    assert.equal(v2Bad.valid, false);
    assert.equal(v2Bad.version, 2);
  });
});
