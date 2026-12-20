'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  generate,
  watch,
  generateKeyPair,
  LicenseWatcher,
  LicenseError,
  LicenseValidationError,
} = require('../src');

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe('watch()', () => {
  const { publicKey, privateKey } = generateKeyPair();
  const secret = 'watcher-secret-key';

  it('validates v2 license immediately and avoids duplicate notifications', async () => {
    const key = generate({ product: 'app', plan: 'pro' }, { privateKey, expiry: '2029-01-01T00:00:00Z' });
    const callbackStatuses = [];
    const validEvents = [];

    const watcher = watch(key, { publicKey, interval: 0.025 }, (status) => {
      callbackStatuses.push(status);
    });

    assert.ok(watcher instanceof LicenseWatcher);
    assert.equal(watcher.isRunning, true);
    assert.equal(watcher.status.valid, true);
    assert.equal(watcher.status.version, 2);

    watcher.on('valid', (status) => validEvents.push(status));

    await delay(100);
    watcher.destroy();

    assert.equal(watcher.isRunning, false);
    assert.equal(watcher.isDestroyed, true);
    assert.equal(callbackStatuses.length, 1);
    assert.equal(validEvents.length, 1);
  });

  it('detects expiration transition and renewal via updateKey()', async () => {
    let fakeNow = Date.parse('2027-01-01T00:00:00.000Z');
    const key = generate(
      { user: 'alice' },
      {
        privateKey,
        issuedAt: '2027-01-01T00:00:00.000Z',
        expiry: '2027-01-01T00:00:05.000Z',
      }
    );
    const renewedKey = generate(
      { user: 'alice' },
      {
        privateKey,
        issuedAt: '2027-01-01T00:00:00.000Z',
        expiry: '2028-01-01T00:00:00.000Z',
      }
    );

    const transitions = [];
    const changeEvents = [];

    const watcher = watch(
      key,
      { publicKey, interval: 0.02, now: () => fakeNow },
      (status) => transitions.push(status.status)
    );
    watcher.on('change', (next, prev) =>
      changeEvents.push({ next: next.status, prev: prev ? prev.status : null })
    );

    await delay(30);
    assert.deepEqual(transitions, ['valid']);

    // Expire
    fakeNow = Date.parse('2027-01-01T00:00:06.000Z');
    await delay(60);
    assert.deepEqual(transitions, ['valid', 'expired']);

    // Renew
    watcher.updateKey(renewedKey);
    assert.deepEqual(transitions, ['valid', 'expired', 'valid']);
    assert.equal(watcher.getStatus().valid, true);

    watcher.destroy();
    assert.deepEqual(changeEvents, [
      { next: 'valid', prev: null },
      { next: 'expired', prev: 'valid' },
      { next: 'valid', prev: 'expired' },
    ]);
  });

  it('detects runtime clock rollback during monitoring', async () => {
    let fakeNow = Date.parse('2027-06-01T12:00:00.000Z');
    const key = generate(
      { user: 'clock-test' },
      {
        privateKey,
        issuedAt: '2027-01-01T00:00:00.000Z',
        expiry: '2028-01-01T00:00:00.000Z',
      }
    );

    const invalidEvents = [];
    const watcher = watch(key, {
      publicKey,
      interval: 0.02,
      clockToleranceMs: 5000,
      now: () => fakeNow,
    });
    watcher.on('invalid', (status) => invalidEvents.push(status));

    await delay(30);
    assert.equal(watcher.status.valid, true);

    // Roll system clock back by 2 hours while app is running
    fakeNow -= 2 * 60 * 60 * 1000;
    await delay(60);
    watcher.destroy();

    assert.equal(invalidEvents.length, 1);
    assert.equal(invalidEvents[0].status, 'invalid');
    assert.equal(invalidEvents[0].errorCode, 'LICENSE_CLOCK_ERROR');
  });

  it('handles asynchronous callbacks and routes async rejections to "error" without unhandled rejections', async () => {
    const key = generate({ ok: true }, { privateKey });
    const errors = [];

    const watcher = watch(key, { publicKey, interval: 0.05, autoStart: false }, async () => {
      await delay(10);
      throw new Error('Async callback failure');
    });

    watcher.on('error', (err) => errors.push(err));
    watcher.start();

    await delay(40);
    watcher.destroy();

    assert.equal(errors.length, 1);
    assert.equal(errors[0].message, 'Async callback failure');
    assert.equal(watcher.lastError.message, 'Async callback failure');
  });

  it('prevents unhandled errors when no "error" listener is attached', async () => {
    const key = generate({ ok: true }, { privateKey });
    const capturedOnError = [];

    // No .on('error') listener attached — must NOT crash Node.js
    const watcher = watch(
      key,
      {
        publicKey,
        interval: 0.02,
        onError: (err) => capturedOnError.push(err),
        now: () => {
          throw new Error('Clock unavailable');
        },
      }
    );

    await delay(50);
    watcher.destroy();

    assert.ok(capturedOnError.length >= 1);
    assert.equal(watcher.lastError.message, 'Clock unavailable');
  });

  it('prevents duplicate timers on repeated start() calls and enforces destroy() lifecycle', async () => {
    let checkCount = 0;
    const key = generate({ ok: true }, { privateKey });

    const watcher = watch(key, {
      publicKey,
      interval: 0.04,
      autoStart: false,
      now: () => {
        checkCount += 1;
        return Date.now();
      },
    });

    // Multiple start() calls must not spawn multiple intervals
    watcher.start().start().start();
    assert.equal(watcher.isRunning, true);

    await delay(100);
    watcher.stop();
    const countAfterStop = checkCount;
    assert.ok(countAfterStop <= 4, `Expected <= 4 checks, got ${countAfterStop}`);

    // Wait to verify timer is truly stopped
    await delay(100);
    assert.equal(checkCount, countAfterStop);

    // destroy() permanently closes the watcher
    watcher.destroy();
    watcher.destroy(); // idempotent
    assert.equal(watcher.isDestroyed, true);
    assert.throws(() => watcher.start(), (err) => err instanceof LicenseError && err.code === 'LICENSE_WATCHER_DESTROYED');
    assert.throws(() => watcher.check(), (err) => err instanceof LicenseError && err.code === 'LICENSE_WATCHER_DESTROYED');
    assert.throws(() => watcher.updateKey(key), (err) => err instanceof LicenseError && err.code === 'LICENSE_WATCHER_DESTROYED');
  });

  it('continues supporting legacy v1 licenses in watch()', async () => {
    const v1Key = generate({ legacy: true }, { secret, expiry: '2029-01-01T00:00:00Z' });
    const watcher = watch(v1Key, { secret, interval: 0.05 });
    assert.equal(watcher.status.valid, true);
    assert.equal(watcher.status.version, 1);
    watcher.destroy();
  });

  it('triggers prompt expiration via direct expiration timeout even with a long polling interval', async () => {
    const expiryMs = Date.now() + 70;
    const key = generate({ fast: true }, { privateKey, expiry: expiryMs });

    const expiredEvents = [];
    // Polling interval is 60 seconds, yet direct expiry timer must fire in ~70ms!
    const watcher = watch(key, { publicKey, interval: 60 });
    watcher.on('expired', (status) => expiredEvents.push(status));

    assert.equal(watcher.status.valid, true);
    assert.equal(watcher.lastValidStatus.valid, true);

    await delay(160);
    watcher.destroy();

    assert.equal(expiredEvents.length, 1);
    assert.equal(expiredEvents[0].status, 'expired');
    assert.equal(watcher.getLastValidStatus().valid, true);
  });

  it('protects event listeners so a throwing listener does not break other listeners or monitoring', async () => {
    const key = generate({ ok: true }, { privateKey });
    const errors = [];
    let secondListenerRan = false;

    const watcher = watch(key, { publicKey, interval: 0.05, autoStart: false });
    watcher.on('error', (err) => errors.push(err));
    watcher.on('valid', () => {
      throw new Error('Sync listener boom');
    });
    watcher.on('valid', async () => {
      throw new Error('Async listener boom');
    });
    watcher.on('valid', () => {
      secondListenerRan = true;
    });

    watcher.start();
    await delay(30);
    watcher.destroy();

    assert.equal(secondListenerRan, true);
    assert.equal(errors.length, 2);
    assert.equal(errors[0].message, 'Sync listener boom');
    assert.equal(errors[1].message, 'Async listener boom');
  });

  it('tracks lastCheckedAt, lastValidStatus, and distinguishes internal check failures via lastCheckFailed', async () => {
    const key = generate({ ok: true }, { privateKey });
    let failClock = false;

    const watcher = watch(key, {
      publicKey,
      interval: 0.05,
      autoStart: false,
      now: () => {
        if (failClock) throw new Error('Clock RPC timeout');
        return Date.now();
      },
    });

    watcher.start();
    assert.equal(watcher.lastCheckFailed, false);
    assert.ok(typeof watcher.lastCheckedAt === 'number');
    assert.equal(watcher.lastValidStatus.valid, true);

    failClock = true;
    watcher.check();
    assert.equal(watcher.lastCheckFailed, true);
    assert.equal(watcher.lastError.message, 'Clock RPC timeout');
    // Previous license status remains intact and distinct from the internal error
    assert.equal(watcher.status.valid, true);

    watcher.destroy();
  });

  it('supports repeated stop() calls and unref()/ref() timer controls safely', () => {
    const key = generate({ ok: true }, { privateKey, expiry: Date.now() + 60_000 });
    const watcher = watch(key, { publicKey, interval: 5, unref: true });
    assert.equal(watcher.isRunning, true);
    watcher.ref().unref();
    watcher.stop().stop().stop();
    assert.equal(watcher.isRunning, false);
    watcher.destroy();
  });

  it('defaults interval to 1 second (1000ms) and validates watcher options including static clocks and updateKey()', () => {
    const key = generate({ ok: true }, { privateKey });
    const watcher = watch(key, { publicKey, autoStart: false });
    assert.equal(watcher.interval, 1);
    assert.equal(watcher.intervalMs, 1000);
    assert.throws(() => watcher.updateKey(''), LicenseValidationError);
    assert.throws(() => watcher.updateKey(null), LicenseValidationError);
    assert.throws(() => watcher.updateKey(12345), LicenseValidationError);
    watcher.destroy();

    const watcher30 = watch(key, { publicKey, interval: 30, autoStart: false });
    assert.equal(watcher30.interval, 30);
    assert.equal(watcher30.intervalMs, 30000);
    watcher30.destroy();

    // Reject static Date / timestamp for watcher `now`
    assert.throws(() => watch(key, { publicKey, now: new Date() }), LicenseValidationError);
    assert.throws(() => watch(key, { publicKey, now: Date.now() }), LicenseValidationError);

    assert.throws(() => watch(key, {}), LicenseValidationError);
    assert.throws(() => watch(key, { publicKey, interval: 0 }), LicenseValidationError);
    assert.throws(() => watch(key, { publicKey, interval: -50 }), LicenseValidationError);
    assert.throws(() => watch(key, { publicKey }, 'not-a-fn'), LicenseValidationError);
    assert.throws(() => watch(key, { publicKey, onError: 'not-a-fn' }), LicenseValidationError);
  });
});
