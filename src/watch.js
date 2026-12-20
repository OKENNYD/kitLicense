'use strict';

const { EventEmitter } = require('node:events');
const { verifyInternal } = require('./verify');
const {
  normalizeVerificationKeys,
  validateSalt,
  validateV2EncryptionKey,
} = require('./crypto/keys');
const {
  MAX_INTERVAL_MS,
  assertAllowedOptionKeys,
  validateOptionalBoolean,
  resolveOptionalEncryptionKeyWithSource,
  validateLength,
  validateIntervalSeconds,
  validateMaxPayloadBytes,
  validateClockTolerance,
  validateVerificationConstraints,
  resolveNow,
} = require('./utils/validation');
const { mergeWithConfig, getDefaultConfig } = require('./config');
const { LicenseError, LicenseValidationError } = require('./errors');

const DEFAULT_RUNTIME_ROLLBACK_TOLERANCE_MS = 5000;

const WATCH_ALLOWED_OPTIONS = new Set([
  'interval',
  'publicKey',
  'publicKeys',
  'encryptionKey',
  'secret',
  'salt',
  'length',
  'strictLength',
  'maxPayloadBytes',
  'clockToleranceMs',
  'now',
  'allowLegacyV1',
  'licenseId',
  'revokedLicenseIds',
  'autoStart',
  'unref',
  'detectClockRollback',
  'onError',
]);

function isLicenseRenewal(prevStatus, nextStatus, prevKey, nextKey) {
  if (!prevStatus || !prevStatus.valid || !nextStatus || !nextStatus.valid) {
    return false;
  }
  if (prevStatus.licenseId !== nextStatus.licenseId) return true;
  if (prevStatus.expiresAt !== nextStatus.expiresAt) return true;
  if (prevStatus.version !== nextStatus.version) return true;
  if (JSON.stringify(prevStatus.metadata) !== JSON.stringify(nextStatus.metadata)) return true;
  if (prevKey !== null && prevKey !== nextKey) return true;
  return false;
}

/**
 * Periodically monitors a numeric license key's validity, expiration (via both
 * periodic checks configured in **seconds** and a direct expiration deadline timer),
 * renewals, and clock integrity.
 *
 * Events:
 * - 'valid'   (status)
 * - 'expired' (status)
 * - 'invalid' (status)
 * - 'renewed' (status, previousStatus)
 * - 'change'  (status, previousStatus)
 * - 'error'   (error)
 */
class LicenseWatcher extends EventEmitter {
  /**
   * @param {string} key
   * @param {object} [options]
   * @param {(status: object, watcher: LicenseWatcher) => (void|Promise<void>)} [callback]
   * @param {object} [baseConfig]
   */
  constructor(key, options, callback, baseConfig = getDefaultConfig()) {
    super();

    // Support 2-arg shorthand: new LicenseWatcher(key, callback)
    let explicitOptions = options;
    let resolvedCallback = callback;
    if (typeof options === 'function' && callback === undefined) {
      explicitOptions = undefined;
      resolvedCallback = options;
    }

    const opts = mergeWithConfig(baseConfig, explicitOptions, WATCH_ALLOWED_OPTIONS);
    assertAllowedOptionKeys(opts, WATCH_ALLOWED_OPTIONS, 'watch()');

    validateSalt(opts.salt);
    const verificationKeys = normalizeVerificationKeys(opts);
    const { key: encryptionKey, source: encryptionKeySource } =
      resolveOptionalEncryptionKeyWithSource(opts);
    validateLength(opts.length);
    const { intervalSeconds, intervalMs } = validateIntervalSeconds(opts.interval);
    validateMaxPayloadBytes(opts.maxPayloadBytes);
    validateClockTolerance(opts.clockToleranceMs);
    validateVerificationConstraints(opts);

    validateOptionalBoolean(opts.strictLength, 'strictLength', false);
    validateOptionalBoolean(opts.allowLegacyV1, 'allowLegacyV1', true);
    const autoStart = validateOptionalBoolean(opts.autoStart, 'autoStart', true);
    const unref = validateOptionalBoolean(opts.unref, 'unref', false);
    const detectClockRollback = validateOptionalBoolean(
      opts.detectClockRollback,
      'detectClockRollback',
      true
    );

    if (encryptionKeySource === 'encryptionKey') {
      validateV2EncryptionKey(encryptionKey);
    }

    if (verificationKeys.entries.length === 0 && encryptionKey === null) {
      throw new LicenseValidationError(
        'A verification public key is required. Pass "publicKey" (or "publicKeys") or configure defaults via configure().'
      );
    }

    if (opts.now !== undefined && opts.now !== null && typeof opts.now !== 'function') {
      throw new LicenseValidationError(
        'Watcher option "now" must be a clock function returning a Date or timestamp (e.g. () => Date.now()). Static timestamps do not advance during monitoring.'
      );
    }

    if (
      resolvedCallback !== undefined &&
      resolvedCallback !== null &&
      typeof resolvedCallback !== 'function'
    ) {
      throw new LicenseValidationError('Watcher callback must be a function.');
    }

    if (
      opts.onError !== undefined &&
      opts.onError !== null &&
      typeof opts.onError !== 'function'
    ) {
      throw new LicenseValidationError('Option "onError" must be a function.');
    }

    this._key = key;
    this._lastCheckedKey = null;

    // Build clean verify-only options snapshot (excludes watcher-only keys)
    const verifyOpts = {};
    for (const k of [
      'publicKey',
      'publicKeys',
      'encryptionKey',
      'secret',
      'salt',
      'length',
      'strictLength',
      'maxPayloadBytes',
      'clockToleranceMs',
      'now',
      'allowLegacyV1',
      'licenseId',
      'revokedLicenseIds',
    ]) {
      if (opts[k] !== undefined) {
        verifyOpts[k] = opts[k];
      }
    }
    this._verifyOptions = verifyOpts;

    this._interval = intervalSeconds;
    this._intervalMs = intervalMs;
    this._callback = resolvedCallback || null;
    this._onError = opts.onError || null;
    this._unref = unref;
    this._detectClockRollback = detectClockRollback;
    this._rollbackToleranceMs =
      opts.clockToleranceMs !== undefined && opts.clockToleranceMs !== null
        ? opts.clockToleranceMs
        : DEFAULT_RUNTIME_ROLLBACK_TOLERANCE_MS;

    // Instance-scoped derived key cache (cleared & zero-filled on updateKey() and destroy())
    this._kdfCache = new Map();

    this._timer = null;
    this._expiryTimer = null;
    this._scheduledExpiresAt = null;
    this._running = false;
    this._destroyed = false;
    this._status = null;
    this._lastValidStatus = null;
    this._lastState = null;
    this._lastError = null;
    this._lastCheckedAt = null;
    this._lastCheckFailed = false;
    this._maxObservedNowMs = null;
    this._generation = 0;

    if (autoStart) {
      this._startInternal(true);
    }
  }

  get isRunning() {
    return this._running;
  }

  get isDestroyed() {
    return this._destroyed;
  }

  get status() {
    return this._status;
  }

  get lastValidStatus() {
    return this._lastValidStatus;
  }

  get lastError() {
    return this._lastError;
  }

  get lastCheckedAt() {
    return this._lastCheckedAt;
  }

  get lastCheckFailed() {
    return this._lastCheckFailed;
  }

  get lastCheckSucceeded() {
    return this._lastCheckedAt !== null && !this._lastCheckFailed;
  }

  get statusStale() {
    return this._lastCheckFailed && this._status !== null;
  }

  /** Configured polling interval in seconds. */
  get interval() {
    return this._interval;
  }

  /** Internal polling interval in milliseconds (`interval * 1000`). */
  get intervalMs() {
    return this._intervalMs;
  }

  getStatus() {
    return this._status;
  }

  getLastValidStatus() {
    return this._lastValidStatus;
  }

  start() {
    this._assertNotDestroyed();
    return this._startInternal(false);
  }

  stop() {
    this._running = false;
    this._generation += 1;
    this._clearTimers();
    return this;
  }

  destroy() {
    if (this._destroyed) {
      return this;
    }
    this.stop();
    this._clearKdfCache();
    this._destroyed = true;
    this._callback = null;
    this._onError = null;
    this.removeAllListeners();
    return this;
  }

  check() {
    this._assertNotDestroyed();
    return this._runCheck(false);
  }

  updateKey(newKey) {
    this._assertNotDestroyed();
    if (typeof newKey !== 'string' || newKey.trim().length === 0) {
      throw new LicenseValidationError('New license key for updateKey() must be a non-empty string.');
    }
    this._clearKdfCache();
    this._key = newKey;
    this._clearExpiryTimer();
    return this._runCheck(false);
  }

  unref() {
    this._unref = true;
    if (this._timer && typeof this._timer.unref === 'function') {
      this._timer.unref();
    }
    if (this._expiryTimer && typeof this._expiryTimer.unref === 'function') {
      this._expiryTimer.unref();
    }
    return this;
  }

  ref() {
    this._unref = false;
    if (this._timer && typeof this._timer.ref === 'function') {
      this._timer.ref();
    }
    if (this._expiryTimer && typeof this._expiryTimer.ref === 'function') {
      this._expiryTimer.ref();
    }
    return this;
  }

  _assertNotDestroyed() {
    if (this._destroyed) {
      throw new LicenseError(
        'Cannot operate on a destroyed LicenseWatcher.',
        'LICENSE_WATCHER_DESTROYED'
      );
    }
  }

  _clearKdfCache() {
    for (const buf of this._kdfCache.values()) {
      if (Buffer.isBuffer(buf)) {
        buf.fill(0);
      }
    }
    this._kdfCache.clear();
  }

  _clearExpiryTimer() {
    if (this._expiryTimer !== null) {
      clearTimeout(this._expiryTimer);
      this._expiryTimer = null;
    }
    this._scheduledExpiresAt = null;
  }

  _clearTimers() {
    if (this._timer !== null) {
      clearInterval(this._timer);
      this._timer = null;
    }
    this._clearExpiryTimer();
  }

  _syncExpiryTimer(status) {
    if (!this._running || this._destroyed) {
      this._clearExpiryTimer();
      return;
    }

    if (
      !status ||
      !status.valid ||
      status.expiresAt === null ||
      status.remainingMs === null ||
      status.remainingMs <= 0
    ) {
      this._clearExpiryTimer();
      return;
    }

    if (this._expiryTimer !== null && this._scheduledExpiresAt === status.expiresAt) {
      return;
    }

    this._clearExpiryTimer();
    this._scheduledExpiresAt = status.expiresAt;

    const delayMs = Math.min(Math.max(1, Math.ceil(status.remainingMs) + 1), MAX_INTERVAL_MS);

    this._expiryTimer = setTimeout(() => {
      this._expiryTimer = null;
      this._scheduledExpiresAt = null;
      if (!this._running || this._destroyed) {
        return;
      }
      this._runCheck(false);
    }, delayMs);

    if (this._unref && typeof this._expiryTimer.unref === 'function') {
      this._expiryTimer.unref();
    }
  }

  _startInternal(deferEvents) {
    if (this._running || this._timer !== null) {
      return this;
    }

    this._running = true;
    const initialStatus = this._runCheck(deferEvents);

    if (!this._running || this._destroyed) {
      this._clearTimers();
      return this;
    }

    this._timer = setInterval(() => {
      if (!this._running || this._destroyed) {
        this._clearTimers();
        return;
      }
      this._runCheck(false);
    }, this._intervalMs);

    if (this._unref && typeof this._timer.unref === 'function') {
      this._timer.unref();
    }

    if (initialStatus) {
      this._syncExpiryTimer(initialStatus);
    }

    return this;
  }

  _runCheck(deferEvents) {
    let nextStatus;
    let currentNowMs;

    try {
      currentNowMs = resolveNow(this._verifyOptions.now);

      if (
        this._detectClockRollback &&
        this._maxObservedNowMs !== null &&
        currentNowMs < this._maxObservedNowMs - this._rollbackToleranceMs
      ) {
        nextStatus = {
          valid: false,
          status: 'invalid',
          version: this._status ? this._status.version : null,
          expired: false,
          encrypted: this._status ? this._status.encrypted : false,
          licenseId: this._status ? this._status.licenseId : null,
          issuedAt: this._status ? this._status.issuedAt : null,
          issuedAtMs: this._status ? this._status.issuedAtMs : null,
          expiry: this._status ? this._status.expiry : null,
          expiresAt: this._status ? this._status.expiresAt : null,
          remainingMs: null,
          metadata: this._status ? this._status.metadata : null,
          data: null,
          reason: 'System clock rollback detected during license monitoring.',
          errorCode: 'LICENSE_CLOCK_ERROR',
        };
      } else {
        if (this._maxObservedNowMs === null || currentNowMs > this._maxObservedNowMs) {
          this._maxObservedNowMs = currentNowMs;
        }
        // Pass empty baseConfig since watcher already resolved its configuration snapshot
        nextStatus = verifyInternal(
          this._key,
          { ...this._verifyOptions, now: currentNowMs },
          this._kdfCache,
          {}
        );
      }
    } catch (err) {
      this._lastCheckFailed = true;
      this._handleError(err, deferEvents);
      return null;
    }

    this._lastCheckFailed = false;
    this._lastCheckedAt = currentNowMs;

    const prevStatus = this._status;
    const prevState = this._lastState;
    const prevKey = this._lastCheckedKey;

    const stateChanged = nextStatus.status !== prevState;
    const renewed = !stateChanged && isLicenseRenewal(prevStatus, nextStatus, prevKey, this._key);

    if (nextStatus.valid) {
      this._lastValidStatus = nextStatus;
    }

    this._status = nextStatus;
    this._lastCheckedKey = this._key;
    this._syncExpiryTimer(nextStatus);

    if (stateChanged || renewed) {
      this._lastState = nextStatus.status;
      const gen = ++this._generation;

      const dispatchTransition = () => {
        if (this._destroyed) {
          return;
        }
        if (this._callback) {
          this._invokeCallback(nextStatus, false);
        }
        if (this._destroyed) {
          return;
        }
        if (renewed) {
          this._safeEmit('renewed', nextStatus, prevStatus);
        } else {
          this._safeEmit(nextStatus.status, nextStatus);
        }
        this._safeEmit('change', nextStatus, prevStatus);
      };

      if (deferEvents) {
        queueMicrotask(() => {
          if (!this._running || this._destroyed || this._generation !== gen) {
            return;
          }
          dispatchTransition();
        });
      } else {
        dispatchTransition();
      }
    }

    return nextStatus;
  }

  _safeEmit(eventName, ...args) {
    if (this._destroyed) {
      return;
    }

    const listeners = this.rawListeners(eventName);
    for (const listener of listeners) {
      if (this._destroyed) {
        return;
      }
      try {
        const result = listener.apply(this, args);
        if (result && typeof result.then === 'function') {
          result.then(undefined, (err) => {
            this._handleError(err, false);
          });
        }
      } catch (err) {
        this._handleError(err, false);
      }
    }
  }

  _invokeCallback(status, deferEvents) {
    try {
      const result = this._callback(status, this);
      if (result && typeof result.then === 'function') {
        result.then(undefined, (err) => {
          this._handleError(err, false);
        });
      }
    } catch (err) {
      this._handleError(err, deferEvents);
    }
  }

  _handleError(rawError, deferEvents) {
    const err = rawError instanceof Error ? rawError : new Error(String(rawError));
    this._lastError = err;

    if (this._onError && !this._destroyed) {
      try {
        const res = this._onError(err);
        if (res && typeof res.then === 'function') {
          res.then(undefined, () => {});
        }
      } catch {
        // Isolate onError failures
      }
    }

    const emitIfListened = () => {
      if (this._destroyed || this.listenerCount('error') === 0) {
        return;
      }
      const errorListeners = this.rawListeners('error');
      for (const listener of errorListeners) {
        try {
          const result = listener.call(this, err);
          if (result && typeof result.then === 'function') {
            result.then(undefined, () => {});
          }
        } catch {
          // Suppress recursive throws
        }
      }
    };

    if (deferEvents) {
      queueMicrotask(emitIfListened);
    } else {
      emitIfListened();
    }
  }
}

function watchWithConfig(key, options, callback, baseConfig) {
  return new LicenseWatcher(key, options, callback, baseConfig);
}

/**
 * Create and start a watcher that periodically checks license validity and expiration.
 * `options.interval` is specified in **seconds** (default `1` second) and converted
 * to milliseconds internally.
 *
 * @param {string} key Numeric license key to monitor.
 * @param {object|((status: object, watcher: LicenseWatcher) => (void|Promise<void>))} [options]
 * @param {(status: object, watcher: LicenseWatcher) => (void|Promise<void>)} [callback]
 * @returns {LicenseWatcher}
 */
function watch(key, options, callback) {
  return new LicenseWatcher(key, options, callback, getDefaultConfig());
}

module.exports = {
  WATCH_ALLOWED_OPTIONS,
  watch,
  watchWithConfig,
  LicenseWatcher,
};
