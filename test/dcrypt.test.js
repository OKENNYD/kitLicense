'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  generate,
  dcrypt,
  generateKeyPair,
  LicenseFormatError,
  LicenseSignatureError,
  LicenseDecryptionError,
  LicenseExpiredError,
  LicenseKeyError,
  LicenseVersionError,
  LicenseClockError,
  LicenseValidationError,
} = require('../src');

function tamperDigit(key, index) {
  const chars = key.split('');
  let targetIdx = index;
  if (chars[targetIdx] === '-') {
    targetIdx += 1;
  }
  chars[targetIdx] = String((Number(chars[targetIdx]) + 1) % 10);
  return chars.join('');
}

describe('dcrypt()', () => {
  const { publicKey, privateKey } = generateKeyPair();
  const otherKeys = generateKeyPair();
  const secret = 'dcrypt-test-secret';

  describe('v2 signed-only & signed+encrypted recovery', () => {
    it('recovers original JSON object from signed-only v2 licenses using only publicKey', () => {
      const payload = {
        customerId: 'cust_9912',
        seats: 25,
        active: true,
        nested: { region: 'eu-west', flags: ['a', 'b'] },
      };
      const key = generate(payload, { privateKey, expiry: '2029-06-01T00:00:00Z' });
      assert.deepEqual(dcrypt(key, { publicKey }), payload);
    });

    it('recovers original JSON object from encrypted v2 licenses with encryptionKey alone or publicKey + encryptionKey', () => {
      const payload = { apiKey: 'hidden-value', tier: 'enterprise' };
      const key = generate(payload, { privateKey, encryptionKey: 'enc-passphrase' });

      // Missing encryptionKey throws LicenseKeyError
      assert.throws(() => dcrypt(key, { publicKey }), LicenseKeyError);

      // Simplified API: encryptionKey alone decrypts and authenticates via AES-256-GCM AAD
      assert.deepEqual(dcrypt(key, { encryptionKey: 'enc-passphrase' }), payload);
      assert.throws(
        () => dcrypt(key, { encryptionKey: 'wrong-passphrase' }),
        LicenseDecryptionError
      );

      // Wrong encryptionKey with publicKey throws LicenseDecryptionError
      assert.throws(
        () => dcrypt(key, { publicKey, encryptionKey: 'wrong-passphrase' }),
        LicenseDecryptionError
      );

      // Wrong publicKey throws LicenseSignatureError before decryption
      assert.throws(
        () => dcrypt(key, { publicKey: otherKeys.publicKey, encryptionKey: 'enc-passphrase' }),
        LicenseSignatureError
      );

      // Both keys recover payload
      assert.deepEqual(dcrypt(key, { publicKey, encryptionKey: 'enc-passphrase' }), payload);

      // Signed-only (unencrypted) v2 still requires publicKey
      const plainKey = generate(payload, { privateKey });
      assert.throws(() => dcrypt(plainKey, { encryptionKey: 'enc-passphrase' }), LicenseKeyError);
    });

    it('supports optional expiry and clock rollback enforcement via checkExpiry=true', () => {
      const payload = { user: 'expired-v2' };
      const key = generate(payload, {
        privateKey,
        issuedAt: '2025-01-01T00:00:00.000Z',
        expiry: '2025-06-01T00:00:00.000Z',
      });

      // Without checkExpiry -> recovers data
      assert.deepEqual(dcrypt(key, { publicKey }), payload);

      // With checkExpiry -> throws LicenseExpiredError
      assert.throws(
        () => dcrypt(key, { publicKey, checkExpiry: true, now: Date.parse('2025-06-02T00:00:00.000Z') }),
        LicenseExpiredError
      );

      // With checkExpiry and rolled back clock -> throws LicenseClockError
      assert.throws(
        () => dcrypt(key, { publicKey, checkExpiry: true, now: Date.parse('2024-01-01T00:00:00.000Z') }),
        LicenseClockError
      );
    });

    it('rejects tampered v2 licenses with LicenseSignatureError or LicenseFormatError', () => {
      const key = generate({ role: 'admin', seats: 10 }, { privateKey, expiry: '2028-01-01T00:00:00Z' });
      for (const pos of [0, 12, Math.floor(key.length / 2), key.length - 1]) {
        const tampered = tamperDigit(key, pos);
        assert.throws(() => dcrypt(tampered, { publicKey }), (err) => {
          return (
            err instanceof LicenseSignatureError ||
            err instanceof LicenseFormatError ||
            err instanceof LicenseVersionError
          );
        });
      }
    });
  });

  describe('legacy v1 backward compatibility', () => {
    it('decrypts legacy v1 licenses and honors allowLegacyV1=false', () => {
      const payload = { user: 'legacy-user', seats: 5 };
      const key = generate(payload, { secret, expiry: '2020-01-01T00:00:00Z' });

      assert.deepEqual(dcrypt(key, { secret }), payload);
      assert.throws(() => dcrypt(key, { secret, checkExpiry: true }), LicenseExpiredError);
      assert.throws(() => dcrypt(key, { secret: 'wrong' }), LicenseDecryptionError);
      assert.throws(() => dcrypt(key, { secret, allowLegacyV1: false }), LicenseVersionError);
    });
  });

  describe('format and option validation', () => {
    it('rejects malformed keys and non-canonical leading zero prepending', () => {
      const key = generate({ ok: true }, { privateKey });

      assert.throws(() => dcrypt('', { publicKey }), LicenseFormatError);
      assert.throws(() => dcrypt(12345, { publicKey }), LicenseFormatError);
      assert.throws(() => dcrypt('abcd-1234-5678', { publicKey }), LicenseFormatError);
      assert.throws(() => dcrypt('123-4567-8901', { publicKey }), LicenseFormatError);
      assert.throws(() => dcrypt('12345678', { publicKey }), LicenseFormatError);
      assert.throws(() => dcrypt(`0000-${key}`, { publicKey }), LicenseFormatError);
    });

    it('enforces strictLength and rejects invalid options', () => {
      const key = generate({ ok: true }, { privateKey, length: 400, strictLength: true });
      assert.throws(
        () => dcrypt(key, { publicKey, length: 404, strictLength: true }),
        LicenseFormatError
      );
      assert.throws(() => dcrypt(key, null), LicenseValidationError);
      assert.throws(() => dcrypt(key, {}), LicenseValidationError);
    });
  });
});
