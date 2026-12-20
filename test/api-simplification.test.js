'use strict';

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const {
  configure,
  resetConfiguration,
  createLicenseClient,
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
  LicenseSignatureError,
} = require('../src');
const {
  configure: configureBrowser,
  resetConfiguration: resetBrowserConfiguration,
  verifyBrowser,
  BrowserLicenseError,
} = require('../react/browser-verify');
const { watchBrowser } = require('../react/browser-watch');
const { encodeNumericLicense } = require('../src/utils/formatter');
const {
  FORMAT_VERSION_V2,
  V2_FLAG_HAS_EXPIRY,
  V2_FLAG_HAS_META,
  signV2Envelope,
} = require('../src/crypto/envelope');
const { normalizePrivateKey } = require('../src/crypto/keys');

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe('@okennyd/kisense simplified API & configuration contract', () => {
  const pair1 = generateKeyPair();
  const pair2 = generateKeyPair();
  const encKey1 = generateEncryptionKey();
  const encKey2 = generateEncryptionKey();

  afterEach(() => {
    resetConfiguration();
    resetBrowserConfiguration();
  });

  it('1. passes all application metadata through data and recovers it cleanly', () => {
    const appData = {
      product: 'vensale',
      customer: 'acme-corp',
      plan: 'enterprise',
      features: ['pos', 'inventory', 'audit'],
      machineId: 'hw-9876',
      seats: 40,
      region: 'eu-west-1',
      limits: { stores: 10, users: 250 },
      customMeta: { reseller: 'partner-a' },
    };

    const key = generate(appData, {
      privateKey: pair1.privateKey,
      expiry: '2029-12-31T23:59:59Z',
      licenseId: 'lic-data-001',
      keyId: 'k-2026',
    });

    const res = verify(key, { publicKey: pair1.publicKey });
    assert.equal(res.valid, true);
    assert.equal(res.licenseId, 'lic-data-001');
    assert.equal(res.metadata.keyId, 'k-2026');
    assert.deepEqual(res.data, appData);
    assert.deepEqual(dcrypt(key, { publicKey: pair1.publicKey }), appData);
  });

  it('2. rejects misplaced application-specific fields in options across generate, verify, dcrypt, watch, and browser', async () => {
    const validKey = generate({ product: 'vensale' }, { privateKey: pair1.privateKey });

    const misplacedFields = [
      { product: 'vensale' },
      { customer: 'acme' },
      { plan: 'pro' },
      { features: ['sso'] },
      { machineId: 'dev-1' },
      { seats: 10 },
      { region: 'us-east' },
      { limits: { max: 5 } },
    ];

    for (const extra of misplacedFields) {
      assert.throws(
        () => generate({ ok: true }, { privateKey: pair1.privateKey, ...extra }),
        LicenseValidationError
      );
      assert.throws(
        () => verify(validKey, { publicKey: pair1.publicKey, ...extra }),
        LicenseValidationError
      );
      assert.throws(
        () => dcrypt(validKey, { publicKey: pair1.publicKey, ...extra }),
        LicenseValidationError
      );
      assert.throws(
        () => watch(validKey, { publicKey: pair1.publicKey, ...extra }),
        LicenseValidationError
      );
      await assert.rejects(
        () => verifyBrowser(validKey, { publicKey: pair1.publicKey, ...extra }),
        (err) => err instanceof BrowserLicenseError && err.code === 'LICENSE_VALIDATION_ERROR'
      );
    }

    assert.throws(
      () => verify(validKey, { publicKey: pair1.publicKey, requiredFeatures: ['sso'] }),
      LicenseValidationError
    );
  });

  it('3. explicit function-level keys always override configured defaults', () => {
    const key1 = generate({ k: 1 }, { privateKey: pair1.privateKey, encryptionKey: encKey1 });
    const key2 = generate({ k: 2 }, { privateKey: pair2.privateKey, encryptionKey: encKey2 });

    configure({
      privateKey: pair1.privateKey,
      publicKey: pair1.publicKey,
      encryptionKey: encKey1,
    });

    // Configured defaults work for key1
    assert.equal(verify(key1).valid, true);
    assert.deepEqual(dcrypt(key1), { k: 1 });

    // Explicit overrides work cleanly for key2 without false conflict
    assert.equal(verify(key2, { publicKey: pair2.publicKey, encryptionKey: encKey2 }).valid, true);
    assert.deepEqual(dcrypt(key2, { publicKey: pair2.publicKey, encryptionKey: encKey2 }), { k: 2 });

    // Configured publicKey is still enforced unless explicitly overridden
    assert.throws(() => dcrypt(key2, { encryptionKey: encKey2 }), LicenseSignatureError);

    // Explicit privateKey overrides configured privateKey in generate()
    const key2Generated = generate({ k: 'override' }, { privateKey: pair2.privateKey });
    assert.equal(verify(key2Generated, { publicKey: pair2.publicKey, encryptionKey: encKey1 }).valid, true);
    assert.equal(verify(key2Generated).valid, false); // pair1 publicKey must NOT verify pair2 signature

    // Encryption-only configuration can be overridden with explicit encryptionKey
    configure({ encryptionKey: encKey1 });
    assert.deepEqual(dcrypt(key1), { k: 1 });
    assert.deepEqual(dcrypt(key2, { encryptionKey: encKey2 }), { k: 2 });
  });

  it('4. verifies licenses seamlessly using configured public keys', () => {
    const key = generate({ product: 'vensale', plan: 'pro' }, { privateKey: pair1.privateKey });

    configure({ publicKey: pair1.publicKey });

    const res = verify(key);
    assert.equal(res.valid, true);
    assert.deepEqual(res.data, { product: 'vensale', plan: 'pro' });
  });

  it('5. decrypts encrypted licenses using configured or explicit encryptionKey', () => {
    const payload = { secretToken: 'tok_live_123', seats: 12 };
    const key = generate(payload, {
      privateKey: pair1.privateKey,
      encryptionKey: encKey1,
    });

    // Explicit encryptionKey only (no publicKey required for encrypted v2 dcrypt)
    assert.deepEqual(dcrypt(key, { encryptionKey: encKey1 }), payload);

    // Configured encryptionKey only
    configure({ encryptionKey: encKey1 });
    assert.deepEqual(dcrypt(key), payload);

    // Configured publicKey + encryptionKey verifies Ed25519 signature AND decrypts
    configure({ publicKey: pair1.publicKey, encryptionKey: encKey1 });
    assert.deepEqual(dcrypt(key), payload);
  });

  it('6. watch() interprets interval in seconds and supports configured defaults and 2-arg callback', async () => {
    const key = generate({ product: 'vensale' }, { privateKey: pair1.privateKey });
    configure({ publicKey: pair1.publicKey });

    const statuses = [];
    const w = watch(key, { interval: 30 }, async (status, watcherRef) => {
      statuses.push({ valid: status.valid, sec: watcherRef.interval, ms: watcherRef.intervalMs });
    });

    assert.equal(w.interval, 30);
    assert.equal(w.intervalMs, 30_000);
    await delay(20);
    w.destroy();
    assert.deepEqual(statuses, [{ valid: true, sec: 30, ms: 30_000 }]);

    // 1-arg and 2-arg shorthands with default interval (1 second = 1000 ms)
    const wDefault = watch(key);
    assert.equal(wDefault.interval, 1);
    assert.equal(wDefault.intervalMs, 1000);
    wDefault.destroy();

    const cbHits = [];
    const wTwoArg = watch(key, (s) => cbHits.push(s.status));
    await delay(20);
    wTwoArg.destroy();
    assert.deepEqual(cbHits, ['valid']);

    // Invalid intervals rejected (zero, negative, NaN, sub-millisecond fraction, > max)
    assert.throws(() => watch(key, { interval: 0 }), LicenseValidationError);
    assert.throws(() => watch(key, { interval: -5 }), LicenseValidationError);
    assert.throws(() => watch(key, { interval: Number.NaN }), LicenseValidationError);
    assert.throws(() => watch(key, { interval: 0.0001 }), LicenseValidationError);
    assert.throws(() => watch(key, { interval: 3_000_000 }), LicenseValidationError);
  });

  it('7. rejects missing/invalid configuration and isolates independent instances via createLicenseClient()', () => {
    const key1 = generate({ tenant: 'A' }, { privateKey: pair1.privateKey });
    const key2 = generate({ tenant: 'B' }, { privateKey: pair2.privateKey });

    // Unconfigured calls throw clear validation errors
    assert.throws(() => verify(key1), LicenseValidationError);
    assert.throws(() => dcrypt(key1), LicenseValidationError);
    assert.throws(() => watch(key1), LicenseValidationError);

    // Invalid configure() calls throw upfront
    assert.throws(() => configure({}), LicenseValidationError);
    assert.throws(() => configure(null), LicenseValidationError);
    assert.throws(() => configure({ publicKey: pair1.privateKey }), LicenseKeyError);
    assert.throws(() => configure({ product: 'invalid-config-key' }), LicenseValidationError);
    assert.throws(() => configure({ interval: -1 }), LicenseValidationError);

    // Isolated clients do NOT leak to global defaults or to each other
    const clientA = createLicenseClient({ publicKey: pair1.publicKey });
    const clientB = createLicenseClient({ publicKey: pair2.publicKey });

    assert.equal(clientA.verify(key1).valid, true);
    assert.equal(clientA.verify(key2).valid, false);
    assert.equal(clientB.verify(key2).valid, true);
    assert.equal(clientB.verify(key1).valid, false);

    // Global config remains completely clean
    assert.throws(() => verify(key1), LicenseValidationError);
  });

  it('8. forbids private keys, secrets, and encryption keys in browser builds and browser contexts', async () => {
    const key = generate({ ok: true }, { privateKey: pair1.privateKey });

    // Browser configure() rejects privateKey, secret, encryptionKey
    assert.throws(
      () => configureBrowser({ privateKey: pair1.privateKey }),
      (err) => err instanceof BrowserLicenseError && err.code === 'LICENSE_KEY_ERROR'
    );
    assert.throws(
      () => configureBrowser({ secret: 'shared-secret-123' }),
      (err) => err instanceof BrowserLicenseError && err.code === 'LICENSE_KEY_ERROR'
    );
    assert.throws(
      () => configureBrowser({ encryptionKey: 'passphrase-123456' }),
      (err) => err instanceof BrowserLicenseError && err.code === 'LICENSE_KEY_ERROR'
    );

    // Browser verifyBrowser() and watchBrowser() also reject encryptionKey
    await assert.rejects(
      () => verifyBrowser(key, { publicKey: pair1.publicKey, encryptionKey: 'passphrase-123456' }),
      (err) => err instanceof BrowserLicenseError && err.code === 'LICENSE_KEY_ERROR'
    );
    assert.throws(
      () => watchBrowser(key, { publicKey: pair1.publicKey, encryptionKey: 'passphrase-123456' }),
      (err) => err instanceof BrowserLicenseError && err.code === 'LICENSE_KEY_ERROR'
    );

    // Browser configure({ publicKey }) works safely for verifyBrowser() and watchBrowser()
    configureBrowser({ publicKey: pair1.publicKey });
    const browserRes = await verifyBrowser(key);
    assert.equal(browserRes.valid, true);
    const bw = watchBrowser(key, { interval: 30, autoStart: false });
    assert.equal(bw.interval, 30);
    assert.equal(bw.intervalMs, 30_000);
    bw.destroy();

    // Node configure({ privateKey }) refuses to accept private keys when browser globals exist
    const origWindow = globalThis.window;
    const origDoc = globalThis.document;
    try {
      globalThis.window = {};
      globalThis.document = {};
      assert.throws(() => configure({ privateKey: pair1.privateKey }), LicenseKeyError);
    } finally {
      if (origWindow === undefined) delete globalThis.window;
      else globalThis.window = origWindow;
      if (origDoc === undefined) delete globalThis.document;
      else globalThis.document = origDoc;
    }
  });

  it('9. keeps generateAsync, verifyAsync, and dcryptAsync consistent with synchronous APIs', async () => {
    const payload = { product: 'cloud-api', seats: 50, region: 'us-west' };
    const passphrase = 'async-passphrase-2026';

    configure({
      privateKey: pair1.privateKey,
      publicKey: pair1.publicKey,
      encryptionKey: passphrase,
    });

    const key = await generateAsync(payload, { expiry: '2029-01-01T00:00:00Z' });
    const verified = await verifyAsync(key);
    assert.equal(verified.valid, true);
    assert.deepEqual(verified.data, payload);

    const recoveredDefault = await dcryptAsync(key);
    assert.deepEqual(recoveredDefault, payload);

    resetConfiguration();

    // Explicit encryptionKey only in dcryptAsync
    const recoveredExplicit = await dcryptAsync(key, { encryptionKey: passphrase });
    assert.deepEqual(recoveredExplicit, payload);

    // Misplaced options rejected in async variants too
    await assert.rejects(
      () => generateAsync(payload, { privateKey: pair1.privateKey, product: 'bad' }),
      LicenseValidationError
    );
    await assert.rejects(
      () => verifyAsync(key, { publicKey: pair1.publicKey, product: 'bad' }),
      LicenseValidationError
    );
    await assert.rejects(
      () => dcryptAsync(key, { encryptionKey: passphrase, product: 'bad' }),
      LicenseValidationError
    );
  });

  it('10. remains backward-compatible with legacy v1 keys and pre-existing v2 envelopes carrying header metadata', async () => {
    // A. Legacy v1 symmetric license
    const v1Key = generate({ customer: 'legacy-org', seats: 5 }, { secret: 'legacy-secret-key' });
    const v1Verified = verify(v1Key, { secret: 'legacy-secret-key' });
    assert.equal(v1Verified.valid, true);
    assert.equal(v1Verified.version, 1);
    assert.deepEqual(v1Verified.data, { customer: 'legacy-org', seats: 5 });
    assert.deepEqual(dcrypt(v1Key, { secret: 'legacy-secret-key' }), {
      customer: 'legacy-org',
      seats: 5,
    });

    // B. Pre-existing v2 envelope issued by earlier versions with signed header metadata fields
    const issuedAt = Date.parse('2027-01-01T00:00:00.000Z');
    const expiry = Date.parse('2029-01-01T00:00:00.000Z');
    const idBuf = Buffer.from('legacy-v2-meta-id', 'utf8');
    const metaBuf = Buffer.from(
      JSON.stringify({
        product: 'legacy-app',
        customer: 'acme',
        plan: 'enterprise',
        features: ['sso'],
        machineId: 'm-1',
        keyId: 'k-legacy',
      }),
      'utf8'
    );
    const bodyBuf = Buffer.from(JSON.stringify({ v: 1, d: { seats: 15 } }), 'utf8');

    const iatBuf = Buffer.alloc(8);
    iatBuf.writeBigInt64BE(BigInt(issuedAt), 0);
    const expBuf = Buffer.alloc(8);
    expBuf.writeBigInt64BE(BigInt(expiry), 0);
    const metaLenBuf = Buffer.alloc(2);
    metaLenBuf.writeUInt16BE(metaBuf.length, 0);
    const bodyLenBuf = Buffer.alloc(4);
    bodyLenBuf.writeUInt32BE(bodyBuf.length, 0);
    const padLenBuf = Buffer.alloc(2);

    const legacyV2Envelope = signV2Envelope(
      Buffer.concat([
        Buffer.from([FORMAT_VERSION_V2, V2_FLAG_HAS_EXPIRY | V2_FLAG_HAS_META]),
        iatBuf,
        expBuf,
        Buffer.from([idBuf.length]),
        idBuf,
        metaLenBuf,
        metaBuf,
        bodyLenBuf,
        bodyBuf,
        padLenBuf,
      ]),
      normalizePrivateKey(pair1.privateKey)
    );
    const legacyV2Key = encodeNumericLicense(legacyV2Envelope);

    const checkNow = Date.parse('2027-06-01T00:00:00.000Z');
    const nodeRes = verify(legacyV2Key, { publicKeys: { 'k-legacy': pair1.publicKey }, now: checkNow });
    const webRes = await verifyBrowser(legacyV2Key, {
      publicKeys: { 'k-legacy': pair1.publicKey },
      now: checkNow,
    });

    assert.equal(nodeRes.valid, true);
    assert.deepEqual(nodeRes.data, { seats: 15 });
    assert.deepEqual(nodeRes.metadata, {
      product: 'legacy-app',
      customer: 'acme',
      plan: 'enterprise',
      features: ['sso'],
      keyId: 'k-legacy',
      machineId: 'm-1',
    });
    assert.deepEqual(webRes, nodeRes);
    assert.deepEqual(dcrypt(legacyV2Key, { publicKey: pair1.publicKey }), { seats: 15 });
  });
});
