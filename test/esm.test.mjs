import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import licenseDefault, {
  configure,
  resetConfiguration,
  createLicenseClient,
  generate,
  verify,
  dcrypt,
  watch,
  generateKeyPair,
  derivePublicKey,
  generateEncryptionKey,
  LicenseWatcher,
  LicenseError,
  LicenseKeyError,
  LicenseSignatureError,
  LicenseVersionError,
  LicenseMetadataError,
  LicenseClockError,
} from '../src/index.mjs';

describe('ESM entrypoint', () => {
  it('exposes all named and default exports cleanly', () => {
    assert.equal(typeof configure, 'function');
    assert.equal(typeof resetConfiguration, 'function');
    assert.equal(typeof createLicenseClient, 'function');
    assert.equal(typeof generate, 'function');
    assert.equal(typeof verify, 'function');
    assert.equal(typeof dcrypt, 'function');
    assert.equal(typeof watch, 'function');
    assert.equal(typeof generateKeyPair, 'function');
    assert.equal(typeof derivePublicKey, 'function');
    assert.equal(typeof generateEncryptionKey, 'function');
    assert.equal(licenseDefault.configure, configure);
    assert.equal(licenseDefault.resetConfiguration, resetConfiguration);
    assert.equal(licenseDefault.createLicenseClient, createLicenseClient);
    assert.equal(licenseDefault.generate, generate);
    assert.equal(licenseDefault.verify, verify);
    assert.equal(licenseDefault.dcrypt, dcrypt);
    assert.equal(licenseDefault.watch, watch);
    assert.equal(licenseDefault.generateKeyPair, generateKeyPair);
    assert.equal(licenseDefault.derivePublicKey, derivePublicKey);
    assert.equal(licenseDefault.generateEncryptionKey, generateEncryptionKey);
    assert.equal(licenseDefault.LicenseWatcher, LicenseWatcher);
    assert.equal(licenseDefault.LicenseError, LicenseError);
    assert.equal(licenseDefault.LicenseKeyError, LicenseKeyError);
    assert.equal(licenseDefault.LicenseSignatureError, LicenseSignatureError);
    assert.equal(licenseDefault.LicenseVersionError, LicenseVersionError);
    assert.equal(licenseDefault.LicenseMetadataError, LicenseMetadataError);
    assert.equal(licenseDefault.LicenseClockError, LicenseClockError);
  });

  it('runs a full v2 Ed25519 generate -> verify -> dcrypt -> watch cycle in ESM', () => {
    const { publicKey, privateKey } = generateKeyPair();
    const data = { module: 'esm', product: 'esm-suite', plan: 'pro', features: ['cli'], seats: 5 };
    const key = generate(data, {
      privateKey,
      encryptionKey: 'esm-aes-secret',
      expiry: '2029-12-31T23:59:59Z',
    });

    const verified = verify(key, {
      publicKey,
      encryptionKey: 'esm-aes-secret',
    });
    assert.equal(verified.valid, true);
    assert.equal(verified.version, 2);
    assert.deepEqual(verified.data, data);
    assert.deepEqual(dcrypt(key, { encryptionKey: 'esm-aes-secret' }), data);

    const watcher = watch(key, { publicKey, interval: 1 });
    assert.equal(watcher.status.valid, true);
    assert.equal(watcher.interval, 1);
    assert.equal(watcher.intervalMs, 1000);
    watcher.destroy();
  });
});
