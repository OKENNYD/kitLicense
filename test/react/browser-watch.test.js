'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { generate, generateKeyPair } = require('../../src');
const { watchBrowser, BrowserLicenseWatcher } = require('../../react/browser-watch');

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe('@okennyd/kisense/react browser-watch', () => {
  const { publicKey, privateKey } = generateKeyPair();

  it('verifies immediately, emits "expired" promptly via direct expiry timer, and handles renewal via updateKey()', async () => {
    const soonKey = generate(
      { plan: 'trial' },
      { privateKey, licenseId: 'trial-1', expiry: Date.now() + 70 }
    );
    const renewedKey = generate(
      { plan: 'pro' },
      { privateKey, licenseId: 'pro-2', expiry: Date.now() + 60_000 }
    );

    const events = [];
    // Long 60s interval proves direct expiration timeout fires promptly
    const watcher = watchBrowser(soonKey, { publicKey, interval: 60, autoStart: false });
    assert.ok(watcher instanceof BrowserLicenseWatcher);
    assert.equal(watcher.interval, 60);
    assert.equal(watcher.intervalMs, 60_000);

    watcher.on('valid', (s) => events.push(`valid:${s.licenseId}`));
    watcher.on('expired', (s) => events.push(`expired:${s.licenseId}`));
    watcher.on('renewed', (s) => events.push(`renewed:${s.licenseId}`));

    watcher.start();
    await delay(30);
    assert.deepEqual(events, ['valid:trial-1']);

    await delay(120);
    assert.deepEqual(events, ['valid:trial-1', 'expired:trial-1']);

    // Renew from expired -> valid
    await watcher.updateKey(renewedKey);
    assert.deepEqual(events, ['valid:trial-1', 'expired:trial-1', 'valid:pro-2']);

    // Renew valid -> valid emits 'renewed' (not duplicate 'valid')
    const renewedKey2 = generate(
      { plan: 'enterprise' },
      { privateKey, licenseId: 'ent-3', expiry: Date.now() + 120_000 }
    );
    await watcher.updateKey(renewedKey2);
    assert.deepEqual(events, [
      'valid:trial-1',
      'expired:trial-1',
      'valid:pro-2',
      'renewed:ent-3',
    ]);

    watcher.destroy();
    assert.equal(watcher.isDestroyed, true);
    assert.equal(watcher.isRunning, false);
  });

  it('detects runtime clock rollback and routes infrastructure errors without unhandled rejections', async () => {
    let fakeNow = Date.parse('2027-06-01T12:00:00Z');
    const key = generate(
      { ok: true },
      { privateKey, issuedAt: '2027-01-01T00:00:00Z', expiry: '2028-01-01T00:00:00Z' }
    );

    const invalidEvents = [];
    const watcher = watchBrowser(key, {
      publicKey,
      interval: 0.025,
      clockToleranceMs: 5000,
      now: () => fakeNow,
    });
    watcher.on('invalid', (s) => invalidEvents.push(s));

    await delay(40);
    assert.equal(watcher.status.valid, true);

    fakeNow -= 3 * 60 * 60 * 1000;
    await delay(60);
    watcher.destroy();

    assert.equal(invalidEvents.length, 1);
    assert.equal(invalidEvents[0].errorCode, 'LICENSE_CLOCK_ERROR');

    // Infrastructure error from failing server verifier
    const errors = [];
    const srvWatcher = watchBrowser(key, {
      interval: 1,
      verifier: async () => {
        throw new Error('Backend unreachable');
      },
      onError: async (err) => {
        errors.push(err.message);
      },
    });
    await delay(30);
    assert.equal(srvWatcher.lastCheckFailed, true);
    assert.equal(srvWatcher.lastError.message, 'Backend unreachable');
    assert.deepEqual(errors, ['Backend unreachable']);
    srvWatcher.destroy();
  });
});
