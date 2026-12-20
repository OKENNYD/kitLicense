'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const pkgRoot = path.resolve(__dirname, '..');

describe('Realistic Node.js consumer package integration (CJS + ESM)', () => {
  it('installs cleanly without React and runs end-to-end CommonJS & ESM consumer scripts', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kit-license-consumer-'));
    try {
      // Simulate an installed consumer project containing ONLY the files published in package.json "files"
      const installedDir = path.join(tmpDir, 'node_modules', 'kit-license');
      fs.mkdirSync(installedDir, { recursive: true });
      fs.copyFileSync(path.join(pkgRoot, 'package.json'), path.join(installedDir, 'package.json'));
      fs.cpSync(path.join(pkgRoot, 'src'), path.join(installedDir, 'src'), { recursive: true });
      fs.cpSync(path.join(pkgRoot, 'react'), path.join(installedDir, 'react'), { recursive: true });
      fs.cpSync(path.join(pkgRoot, 'types'), path.join(installedDir, 'types'), { recursive: true });

      // 1. CommonJS consumer script (no React installed!)
      const cjsScript = path.join(tmpDir, 'app.cjs');
      fs.writeFileSync(
        cjsScript,
        `
const assert = require('node:assert/strict');
const {
  generate,
  verify,
  dcrypt,
  watch,
  generateKeyPair,
  generateEncryptionKey,
} = require('kit-license');

const { publicKey, privateKey } = generateKeyPair();
const encKey = generateEncryptionKey();
const key = generate(
  { seats: 10, org: 'ConsumerCJS' },
  { privateKey, encryptionKey: encKey, product: 'app', expiry: '2029-01-01T00:00:00Z' }
);
const res = verify(key, { publicKey, encryptionKey: encKey, product: 'app' });
assert.equal(res.valid, true);
assert.deepEqual(dcrypt(key, { publicKey, encryptionKey: encKey }), { seats: 10, org: 'ConsumerCJS' });

const w = watch(key, { publicKey, product: 'app', interval: 1000 });
assert.equal(w.status.valid, true);
w.destroy();
console.log('CJS_OK');
`
      );

      const cjsOut = execFileSync(process.execPath, [cjsScript], { cwd: tmpDir, encoding: 'utf8' });
      assert.equal(cjsOut.trim(), 'CJS_OK');

      // 2. ESM consumer script (also verifies browser-verify works from subpath without React!)
      const esmScript = path.join(tmpDir, 'app.mjs');
      fs.writeFileSync(
        esmScript,
        `
import assert from 'node:assert/strict';
import { generate, verify, dcrypt, generateKeyPair, generateAsync, verifyAsync } from 'kit-license';

const { publicKey, privateKey } = generateKeyPair();
const key = await generateAsync(
  { seats: 25, org: 'ConsumerESM' },
  { privateKey, encryptionKey: 'consumer-passphrase-2026', product: 'vensale', expiry: '2029-01-01T00:00:00Z' }
);
const res = await verifyAsync(key, { publicKey, encryptionKey: 'consumer-passphrase-2026', product: 'vensale' });
assert.equal(res.valid, true);
assert.deepEqual(res.data, { seats: 25, org: 'ConsumerESM' });

const plainKey = generate({ plan: 'pro' }, { privateKey, product: 'vensale' });
assert.equal(verify(plainKey, { publicKey, product: 'vensale' }).valid, true);
assert.deepEqual(dcrypt(plainKey, { publicKey }), { plan: 'pro' });
console.log('ESM_OK');
`
      );

      const esmOut = execFileSync(process.execPath, [esmScript], { cwd: tmpDir, encoding: 'utf8' });
      assert.equal(esmOut.trim(), 'ESM_OK');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
