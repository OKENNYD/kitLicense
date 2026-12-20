'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  generate,
  verify,
  dcrypt,
  generateKeyPair,
  generateEncryptionKey,
  LicenseValidationError,
  LicenseKeyError,
  LicenseLengthError,
} = require('../src');

const GROUPED_NUMERIC_REGEX = /^\d{4}(-\d{4})*$/;

describe('generate()', () => {
  const { publicKey, privateKey } = generateKeyPair();
  const secret = 'super-secret-signing-key-2026';

  describe('v2 Ed25519 signed licenses', () => {
    it('generates a hyphen-separated 4-digit numeric license with unique licenseId and issuedAt', () => {
      const key1 = generate({ seats: 10 }, { privateKey, expiry: '2028-01-01T00:00:00Z' });
      const key2 = generate({ seats: 10 }, { privateKey, expiry: '2028-01-01T00:00:00Z' });

      assert.match(key1, GROUPED_NUMERIC_REGEX);
      assert.match(key2, GROUPED_NUMERIC_REGEX);
      assert.notEqual(key1, key2);

      const v1 = verify(key1, { publicKey });
      const v2 = verify(key2, { publicKey });
      assert.equal(v1.valid, true);
      assert.equal(v1.version, 2);
      assert.equal(v1.encrypted, false);
      assert.ok(typeof v1.licenseId === 'string' && v1.licenseId.length > 0);
      assert.notEqual(v1.licenseId, v2.licenseId);
      assert.ok(typeof v1.issuedAt === 'string');
      assert.deepEqual(v1.data, { seats: 10 });
    });

    it('embeds application metadata in data alongside cryptographic options (licenseId, issuedAt, expiry, keyId)', () => {
      const issuedAt = '2026-12-01T00:00:00.000Z';
      const expiry = '2028-12-01T00:00:00.000Z';
      const data = {
        product: 'kit-studio',
        customer: 'acme-corp',
        plan: 'enterprise',
        features: ['sso', 'audit'],
        machineId: 'device-fp-8899',
        seats: 50,
        region: 'eu-west',
        limits: { projects: 100 },
      };
      const key = generate(data, {
        privateKey,
        licenseId: 'lic-acme-001',
        issuedAt,
        expiry,
        keyId: 'key-2026-q4',
      });

      const result = verify(key, { publicKey, now: Date.parse('2027-01-01T00:00:00.000Z') });
      assert.equal(result.valid, true);
      assert.equal(result.licenseId, 'lic-acme-001');
      assert.equal(result.issuedAt, issuedAt);
      assert.equal(result.expiry, expiry);
      assert.equal(result.metadata.keyId, 'key-2026-q4');
      assert.deepEqual(result.data, data);
    });

    it('supports signed + AES-256-GCM encrypted payloads with both 32-byte keys and scrypt passphrases', () => {
      const data = { product: 'vault-pro', secretConfig: 'top-secret-token', seats: 100 };

      // 1. 32-byte random Buffer key from generateEncryptionKey()
      const aesKey = generateEncryptionKey();
      assert.equal(aesKey.length, 32);
      const keyRaw = generate(data, {
        privateKey,
        encryptionKey: aesKey,
        expiry: '2029-01-01T00:00:00Z',
      });
      assert.match(keyRaw, GROUPED_NUMERIC_REGEX);

      // Verifying with only publicKey validates authenticity without exposing encrypted data
      const publicOnly = verify(keyRaw, { publicKey });
      assert.equal(publicOnly.valid, true);
      assert.equal(publicOnly.encrypted, true);
      assert.equal(publicOnly.data, null);

      // Recovering data works with encryptionKey alone or with publicKey + encryptionKey
      assert.deepEqual(dcrypt(keyRaw, { encryptionKey: aesKey }), data);
      assert.deepEqual(dcrypt(keyRaw, { publicKey, encryptionKey: aesKey }), data);

      // 2. Passphrase string hardened with scrypt + unique random salt
      const keyPass = generate(data, {
        privateKey,
        encryptionKey: 'confidential-passphrase-2026',
      });
      assert.deepEqual(
        dcrypt(keyPass, { encryptionKey: 'confidential-passphrase-2026' }),
        data
      );
      assert.deepEqual(
        dcrypt(keyPass, { publicKey, encryptionKey: 'confidential-passphrase-2026' }),
        data
      );
    });

    it('rejects weak v2 encryption keys and optionally rejects past expiries', () => {
      assert.throws(
        () => generate({ ok: true }, { privateKey, encryptionKey: 'short' }),
        LicenseKeyError
      );
      assert.throws(
        () => generate({ ok: true }, { privateKey, encryptionKey: Buffer.alloc(16, 1) }),
        LicenseKeyError
      );

      assert.throws(
        () =>
          generate(
            { ok: true },
            {
              privateKey,
              expiry: '2020-01-01T00:00:00Z',
              allowPastExpiry: false,
            }
          ),
        LicenseValidationError
      );
    });

    it('supports minimum target length padding and strictLength enforcement without truncation', () => {
      const padded = generate(
        { a: 1 },
        { privateKey, expiry: '2028-01-01T00:00:00Z', length: 400 }
      );
      assert.match(padded, GROUPED_NUMERIC_REGEX);
      assert.equal(padded.replace(/-/g, '').length, 400);
      assert.deepEqual(dcrypt(padded, { publicKey }), { a: 1 });

      // Smaller minimum target expands cleanly without truncating
      const expanded = generate({ a: 1 }, { privateKey, length: 24 });
      assert.ok(expanded.replace(/-/g, '').length > 24);
      assert.equal(expanded.replace(/-/g, '').length % 4, 0);
      assert.deepEqual(dcrypt(expanded, { publicKey }), { a: 1 });

      // strictLength rejects payloads that cannot fit
      assert.throws(
        () => generate({ a: 1 }, { privateKey, length: 24, strictLength: true }),
        (err) => {
          assert.ok(err instanceof LicenseLengthError);
          assert.equal(err.code, 'LICENSE_LENGTH_ERROR');
          assert.equal(err.details.configuredLength, 24);
          assert.ok(err.details.requiredLength > 24);
          return true;
        }
      );

      // strictLength succeeds when large enough
      const strict = generate(
        { a: 1 },
        { privateKey, length: 400, strictLength: true }
      );
      assert.equal(strict.replace(/-/g, '').length, 400);
      assert.deepEqual(dcrypt(strict, { publicKey, length: 400, strictLength: true }), { a: 1 });
    });

    it('compresses large repetitive payloads transparently and enforces maxPayloadBytes', () => {
      const largeData = {
        tenant: 'enterprise-corp',
        permissions: Array.from({ length: 50 }, (_, i) => `module.permission.read_write_${i}`),
      };
      const key = generate(largeData, { privateKey });
      assert.match(key, GROUPED_NUMERIC_REGEX);
      assert.deepEqual(dcrypt(key, { publicKey }), largeData);

      assert.throws(
        () => generate({ big: 'x'.repeat(1024) }, { privateKey, maxPayloadBytes: 256 }),
        LicenseValidationError
      );
    });
  });

  describe('legacy v1 symmetric licenses (backward compatibility)', () => {
    it('generates a hyphen-separated 4-digit numeric license key with secret only', () => {
      const key = generate({ userId: 42, plan: 'pro' }, { secret });
      assert.match(key, GROUPED_NUMERIC_REGEX);
      assert.deepEqual(dcrypt(key, { secret }), { userId: 42, plan: 'pro' });
    });

    it('produces unique keys for identical data due to random IVs', () => {
      const data = { user: 'alice', tier: 'enterprise' };
      const options = { secret, expiry: '2028-01-01T00:00:00Z' };

      const key1 = generate(data, options);
      const key2 = generate(data, options);
      assert.notEqual(key1, key2);
      assert.deepEqual(dcrypt(key1, { secret }), data);
      assert.deepEqual(dcrypt(key2, { secret }), data);
    });

    it('supports Buffer secrets, custom salts, and Date/ISO/ms expiries', () => {
      const bufSecret = Buffer.from('binary-secret-material', 'utf8');
      const iso = '2027-12-31T23:59:59.000Z';
      for (const expiry of [iso, new Date(iso), Date.parse(iso)]) {
        const key = generate({ org: 'acme' }, { secret: bufSecret, salt: 'custom-salt', expiry });
        assert.match(key, GROUPED_NUMERIC_REGEX);
        assert.deepEqual(dcrypt(key, { secret: bufSecret, salt: 'custom-salt' }), { org: 'acme' });
      }
    });

    it('rejects v2-only metadata fields when generating a legacy v1 key', () => {
      assert.throws(
        () => generate({ ok: true }, { secret, product: 'app-a' }),
        LicenseValidationError
      );
      assert.throws(
        () => generate({ ok: true }, { version: 1, privateKey }),
        LicenseValidationError
      );
    });
  });

  describe('input validation', () => {
    it('strictly enforces plain-object data and valid options', () => {
      class CustomClass {
        constructor() {
          this.x = 1;
        }
      }

      assert.throws(() => generate(null, { privateKey }), LicenseValidationError);
      assert.throws(() => generate('string', { privateKey }), LicenseValidationError);
      assert.throws(() => generate([1, 2, 3], { privateKey }), LicenseValidationError);
      assert.throws(() => generate(new Date(), { privateKey }), LicenseValidationError);
      assert.throws(() => generate(new Map(), { privateKey }), LicenseValidationError);
      assert.throws(() => generate(new CustomClass(), { privateKey }), LicenseValidationError);

      assert.throws(() => generate({ a: 1 }, null), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, {}), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { secret: '' }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey: 'not-a-pem' }), LicenseKeyError);
      assert.throws(() => generate({ a: 1 }, { privateKey, expiry: 'not-a-date' }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, expiry: new Date('invalid') }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, issuedAt: 'bad-date' }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, length: 25 }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, length: 0 }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, version: 3 }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, features: ['sso'] }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, product: 'app-a' }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, customer: 'acme' }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, plan: 'pro' }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, seats: 10 }), LicenseValidationError);

      // Strict expiry validation: out-of-range timestamps, non-integers, non-ISO strings, impossible dates
      assert.throws(() => generate({ a: 1 }, { privateKey, expiry: 9e15 }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, expiry: -9e15 }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, expiry: Number.MAX_SAFE_INTEGER }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, expiry: 1700000000000.5 }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, expiry: 'March 5, 2027' }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, expiry: '2027/01/01' }), LicenseValidationError);
      assert.throws(() => generate({ a: 1 }, { privateKey, expiry: '2027-02-30T00:00:00Z' }), LicenseValidationError);

      // Circular reference and BigInt values cannot be serialized to JSON
      const circular = {};
      circular.self = circular;
      assert.throws(() => generate(circular, { privateKey }), LicenseValidationError);
      assert.throws(() => generate({ big: 123n }, { privateKey }), LicenseValidationError);
    });
  });
});
