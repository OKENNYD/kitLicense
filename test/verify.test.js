'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  generate,
  verify,
  generateKeyPair,
  LicenseValidationError,
  LicenseKeyError,
} = require('../src');

describe('verify()', () => {
  const { publicKey, privateKey } = generateKeyPair();
  const otherKeys = generateKeyPair();
  const secret = 'verify-secret-key';

  describe('v2 Ed25519 verification', () => {
    it('verifies a valid v2 license and returns structured metadata and remainingMs', () => {
      const issuedAt = '2027-01-01T00:00:00.000Z';
      const expiry = '2027-12-31T23:59:59.000Z';
      const now = Date.parse('2027-12-31T23:59:00.000Z');
      const data = { user: 'jane', seats: 12 };

      const key = generate(data, {
        privateKey,
        issuedAt,
        expiry,
        licenseId: 'lic-100',
        product: 'studio-pro',
        customer: 'jane-inc',
        plan: 'business',
        features: ['export', 'sync'],
      });

      const result = verify(key, {
        publicKey,
        now,
        product: 'studio-pro',
        customer: 'jane-inc',
        plan: ['pro', 'business'],
        requiredFeatures: ['sync'],
        licenseId: 'lic-100',
      });

      assert.equal(result.valid, true);
      assert.equal(result.status, 'valid');
      assert.equal(result.version, 2);
      assert.equal(result.expired, false);
      assert.equal(result.encrypted, false);
      assert.equal(result.licenseId, 'lic-100');
      assert.equal(result.issuedAt, issuedAt);
      assert.equal(result.expiry, expiry);
      assert.equal(result.expiresAt, Date.parse(expiry));
      assert.equal(result.remainingMs, 59000);
      assert.deepEqual(result.data, data);
      assert.equal(result.reason, null);
    });

    it('rejects licenses signed with an untrusted key or modified in any digit', () => {
      const key = generate({ user: 'alice' }, { privateKey, product: 'app' });

      const wrongKeyRes = verify(key, { publicKey: otherKeys.publicKey });
      assert.equal(wrongKeyRes.valid, false);
      assert.equal(wrongKeyRes.status, 'invalid');
      assert.equal(wrongKeyRes.errorCode, 'LICENSE_SIGNATURE_ERROR');

      // Flip a digit at start, middle, and end
      for (const idx of [0, Math.floor(key.length / 2), key.length - 1]) {
        const chars = key.split('');
        const pos = chars[idx] === '-' ? idx + 1 : idx;
        chars[pos] = String((Number(chars[pos]) + 1) % 10);
        const tampered = chars.join('');
        const res = verify(tampered, { publicKey });
        assert.equal(res.valid, false);
        assert.equal(res.status, 'invalid');
        assert.equal(res.data, null);
      }
    });

    it('validates product, customer, plan, machineId, licenseId, requiredFeatures, and revocation constraints', () => {
      const key = generate(
        { ok: true },
        {
          privateKey,
          licenseId: 'lic-meta',
          product: 'product-a',
          customer: 'cust-1',
          plan: 'starter',
          machineId: 'machine-abc',
          features: ['basic'],
        }
      );

      assert.equal(verify(key, { publicKey, product: 'product-b' }).errorCode, 'LICENSE_METADATA_ERROR');
      assert.equal(verify(key, { publicKey, customer: 'cust-2' }).errorCode, 'LICENSE_METADATA_ERROR');
      assert.equal(verify(key, { publicKey, plan: 'enterprise' }).errorCode, 'LICENSE_METADATA_ERROR');
      assert.equal(verify(key, { publicKey, machineId: 'machine-xyz' }).errorCode, 'LICENSE_METADATA_ERROR');
      assert.equal(verify(key, { publicKey, licenseId: 'other-id' }).errorCode, 'LICENSE_METADATA_ERROR');
      assert.equal(
        verify(key, { publicKey, requiredFeatures: ['basic', 'sso'] }).errorCode,
        'LICENSE_METADATA_ERROR'
      );

      // Revocation via array, Set, and predicate function
      assert.equal(
        verify(key, { publicKey, revokedLicenseIds: ['lic-meta'] }).errorCode,
        'LICENSE_METADATA_ERROR'
      );
      assert.equal(
        verify(key, { publicKey, revokedLicenseIds: new Set(['lic-meta']) }).errorCode,
        'LICENSE_METADATA_ERROR'
      );
      assert.equal(
        verify(key, { publicKey, revokedLicenseIds: (id) => id === 'lic-meta' }).errorCode,
        'LICENSE_METADATA_ERROR'
      );
      assert.equal(
        verify(key, { publicKey, machineId: 'machine-abc', revokedLicenseIds: ['other'] }).valid,
        true
      );
    });

    it('detects expiration accurately and supports custom clock functions', () => {
      let fakeNow = Date.parse('2027-01-01T00:00:00.000Z');
      const key = generate(
        { id: 1 },
        {
          privateKey,
          issuedAt: '2027-01-01T00:00:00.000Z',
          expiry: '2027-01-01T00:01:00.000Z',
        }
      );

      const active = verify(key, { publicKey, now: () => fakeNow });
      assert.equal(active.valid, true);
      assert.equal(active.remainingMs, 60000);

      fakeNow = Date.parse('2027-01-01T00:01:00.000Z');
      const expired = verify(key, { publicKey, now: () => fakeNow });
      assert.equal(expired.valid, false);
      assert.equal(expired.status, 'expired');
      assert.equal(expired.expired, true);
      assert.equal(expired.remainingMs, 0);
      assert.deepEqual(expired.data, { id: 1 });
    });

    it('detects clock rollback when system time is before issuedAt beyond tolerance', () => {
      const key = generate(
        { id: 9 },
        {
          privateKey,
          issuedAt: '2027-06-01T12:00:00.000Z',
          expiry: '2028-06-01T12:00:00.000Z',
        }
      );

      // Within 60s default tolerance -> valid
      const withinTolerance = verify(key, {
        publicKey,
        now: Date.parse('2027-06-01T11:59:30.000Z'),
      });
      assert.equal(withinTolerance.valid, true);

      // Rolled back 2 hours -> detected as clock manipulation
      const rolledBack = verify(key, {
        publicKey,
        now: Date.parse('2027-06-01T10:00:00.000Z'),
      });
      assert.equal(rolledBack.valid, false);
      assert.equal(rolledBack.status, 'invalid');
      assert.equal(rolledBack.errorCode, 'LICENSE_CLOCK_ERROR');
    });

    it('supports key rotation via publicKeys map (by keyId) and array', () => {
      const k1 = generateKeyPair();
      const k2 = generateKeyPair();

      const lic1 = generate({ k: 1 }, { privateKey: k1.privateKey, keyId: 'k1' });
      const lic2 = generate({ k: 2 }, { privateKey: k2.privateKey, keyId: 'k2' });

      const keyMap = { k1: k1.publicKey, k2: k2.publicKey };
      assert.equal(verify(lic1, { publicKeys: keyMap }).valid, true);
      assert.equal(verify(lic2, { publicKeys: keyMap }).valid, true);
      assert.equal(verify(lic2, { publicKeys: { k1: k1.publicKey } }).valid, false);

      // Array fallback
      const keyList = [k1.publicKey, k2.publicKey];
      assert.equal(verify(lic1, { publicKeys: keyList }).valid, true);
      assert.equal(verify(lic2, { publicKeys: keyList }).valid, true);
    });

    it('handles encrypted v2 licenses both with and without encryptionKey', () => {
      const key = generate(
        { privateField: 'confidential' },
        { privateKey, encryptionKey: 'strong-aes-passphrase', product: 'vault' }
      );

      // Public key only -> valid, encrypted=true, data=null
      const pubOnly = verify(key, { publicKey, product: 'vault' });
      assert.equal(pubOnly.valid, true);
      assert.equal(pubOnly.encrypted, true);
      assert.equal(pubOnly.data, null);

      // Public key + right encryptionKey -> valid, data decrypted
      const full = verify(key, { publicKey, encryptionKey: 'strong-aes-passphrase', product: 'vault' });
      assert.equal(full.valid, true);
      assert.deepEqual(full.data, { privateField: 'confidential' });

      // Public key + wrong encryptionKey -> invalid
      const badAes = verify(key, { publicKey, encryptionKey: 'wrong-aes-passphrase' });
      assert.equal(badAes.valid, false);
      assert.equal(badAes.status, 'invalid');
      assert.equal(badAes.errorCode, 'LICENSE_DECRYPTION_ERROR');
    });

    it('rejects all malformed numeric key examples', () => {
      const malformedKeys = [
        '1234-5678-9012-3456',
        '123-5678-9012',
        '1234-5678-9012-345',
        '1234--5678-9012',
        'ABCD-5678-9012-3456',
        '1234 5678 9012 3456',
        ' 1234-5678-9012-3456 ',
      ];
      for (const bad of malformedKeys) {
        const res = verify(bad, { publicKey });
        assert.equal(res.valid, false, `Expected "${bad}" to be invalid`);
        assert.equal(res.status, 'invalid');
      }
    });
  });

  describe('legacy v1 backward compatibility & migration policy', () => {
    it('verifies legacy v1 licenses with secret and rejects them when allowLegacyV1=false', () => {
      const v1Key = generate({ user: 'legacy' }, { secret, expiry: '2029-01-01T00:00:00Z' });

      const ok = verify(v1Key, { secret });
      assert.equal(ok.valid, true);
      assert.equal(ok.version, 1);
      assert.equal(ok.encrypted, true);
      assert.deepEqual(ok.data, { user: 'legacy' });

      const disallowed = verify(v1Key, { secret, allowLegacyV1: false });
      assert.equal(disallowed.valid, false);
      assert.equal(disallowed.status, 'invalid');
      assert.equal(disallowed.errorCode, 'LICENSE_VERSION_ERROR');

      const pubKeyOnly = verify(v1Key, { publicKey });
      assert.equal(pubKeyOnly.valid, false);
      assert.equal(pubKeyOnly.status, 'invalid');
      assert.equal(pubKeyOnly.errorCode, 'LICENSE_VERSION_ERROR');
    });
  });

  describe('configuration error handling', () => {
    it('throws synchronously on invalid configuration (including invalid salt) rather than returning invalid', () => {
      assert.throws(() => verify('1234-5678', null), LicenseValidationError);
      assert.throws(() => verify('1234-5678', {}), LicenseValidationError);
      assert.throws(() => verify('1234-5678', { secret: '' }), LicenseValidationError);
      assert.throws(() => verify('1234-5678', { secret: 'ok', salt: 12345 }), LicenseValidationError);
      assert.throws(() => verify('1234-5678', { publicKey: privateKey }), LicenseKeyError);
      assert.throws(() => verify('1234-5678', { publicKey: 'invalid-pem' }), LicenseKeyError);
      assert.throws(() => verify('1234-5678', { publicKey, clockToleranceMs: -1 }), LicenseValidationError);
      assert.throws(() => verify('1234-5678', { publicKey, revokedLicenseIds: 42 }), LicenseValidationError);
    });
  });
});
