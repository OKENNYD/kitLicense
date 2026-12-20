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
  validateOptionsObject,
  validateOptionalBoolean,
  resolveOptionalEncryptionKeyWithSource,
  validateLength,
  validateInterval,
  validateMaxPayloadBytes,
  validateClockTolerance,
  validateMetadataConstraints,
  resolveNow,
} = require('./utils/validation');
const { LicenseError, LicenseValidationError } = require('./errors');

const DEFAULT_RUNTIME_ROLLBACK_TOLERANCE_MS = 5000;

/**
 * Determine whether two consecutive valid license verification results represent
 * a license renewal (changed licenseId, expiresAt, version, metadata, or key).
 *
 * @param {object} prevStatus
 * @param {object} nextStatus
 * @param {string|null} prevKey
 * @param {string} nextKey
 * @returns {boolean}
 */
function isLicenseRenewal(prevStatus, nextStatus, prevKey, nextKey) {
  if (!prevStatus || !prevStatus.valid || !nextStatus || !nextStatus.valid) {
    return false;
  }

  if (prevStatus.licenseId !== nextStatus.licenseId) {
    return true;
  }

  if (prevStatus.expiresAt !== nextStatus.expiresAt) {
    return true;
  }

  if (prevStatus.version !== nextStatus.version) {
    return true;
  }

  if (JSON.stringify(prevStatus.metadata) !== JSON.stringify(nextStatus.metadata)) {
    return true;
  }

  if (prevKey !== null && prevKey !== nextKey) {
    return true;
  }

  return false;
}

/**
 * Periodically monitors a numeric license key's validity, expiration (via both
 * periodic checks and a direct expiration deadline timer), renewals, and clock integrity.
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
   * @param {object} options
   * @param {(status: object) => (void|Promise<void>)} [callback]
   */
  constructor(key, options, callback) {
    super();

    // Validate all configuration upfront before any cryptographic or timer operations
    const opts = validateOptionsObject(options);
    validateSalt(opts.salt);
    const verificationKeys = normalizeVerificationKeys(opts);
    const { key: encryptionKey, source: encryptionKeySource } =
      resolveOptionalEncryptionKeyWithSource(opts);
    validateLength(opts.length);
    const interval = validateInterval(opts.interval);
    validateMaxPayloadBytes(opts.maxPayloadBytes);
    validateClockTolerance(opts.clockToleranceMs);
    validateMetadataConstraints(opts);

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
        'At least one verification credential ("publicKey", "publicKeys", or legacy "secret") must be provided.'
      );
    }

    if (opts.now !== undefined && opts.now !== null && typeof opts.now !== 'function') {
      throw new LicenseValidationError(
        'Watcher option "now" must be a clock function returning a Date or timestamp (e.g. () => Date.now()). Static timestamps do not advance during monitoring.'
      );
    }

    if (callback !== undefined && callback !== null && typeof callback !== 'function') {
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
    this._options = { ...opts };
    this._interval = interval;
    this._callback = callback || null;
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

  /** Whether the watcher polling timer is currently active. */
  get isRunning() {
    return this._running;
  }

  /** Whether this watcher has been permanently destroyed. */
  get isDestroyed() {
    return this._destroyed;
  }

  /** Most recent license verification status, or null before the first check. */
  get status() {
    return this._status;
  }

  /** Most recent verification result where `valid === true`, or null if never valid. */
  get lastValidStatus() {
    return this._lastValidStatus;
  }

  /** Most recent unexpected internal/callback/listener error captured by the watcher, or null. */
  get lastError() {
    return this._lastError;
  }

  /** Epoch millisecond timestamp of the most recent completed check, or null. */
  get lastCheckedAt() {
    return this._lastCheckedAt;
  }

  /** True if the latest check encountered an internal failure rather than producing a license status. */
  get lastCheckFailed() {
    return this._lastCheckFailed;
  }

  /** True if at least one check has completed and the most recent check succeeded without internal error. */
  get lastCheckSucceeded() {
    return this._lastCheckedAt !== null && !this._lastCheckFailed;
  }

  /** True when the cached `status` is stale because the most recent check failed internally. */
  get statusStale() {
    return this._lastCheckFailed && this._status !== null;
  }

  /** Polling interval in milliseconds. */
  get interval() {
    return this._interval;
  }

  /** Get the latest license verification status. */
  getStatus() {
    return this._status;
  }

  /** Get the most recent valid license verification result, or null if never valid. */
  getLastValidStatus() {
    return this._lastValidStatus;
  }

  /**
   * Start (or resume) periodic monitoring and direct expiration scheduling.
   * Safe to call multiple times (idempotent while running; prevents duplicate timers).
   *
   * @returns {this}
   */
  start() {
    this._assertNotDestroyed();
    return this._startInternal(false);
  }

  /**
   * Stop periodic monitoring and clean up both the polling interval and expiry timeout.
   * Safe to call multiple times (idempotent).
   *
   * @returns {this}
   */
  stop() {
    this._running = false;
    this._generation += 1;
    this._clearTimers();
    return this;
  }

  /**
   * Permanently stop monitoring, clean up all timers, zero-fill cached derived keys,
   * release callbacks, and remove all listeners. Safe to call multiple times.
   *
   * @returns {this}
   */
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

  /**
   * Manually trigger an immediate license check.
   *
   * @returns {object|null}
   */
  check() {
    this._assertNotDestroyed();
    return this._runCheck(false);
  }

  /**
   * Replace the watched license key (e.g. after license renewal), re-check immediately,
   * emit `'renewed'` when transitioning from one valid license to a newer valid license,
   * and reschedule the direct expiration timer (if running).
   *
   * @param {string} newKey
   * @returns {object|null}
   */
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

  /**
   * Allow the Node.js event loop to exit even if this watcher is active.
   *
   * @returns {this}
   */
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

  /**
   * Keep the Node.js event loop active while this watcher is running.
   *
   * @returns {this}
   */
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

  /** @private */
  _assertNotDestroyed() {
    if (this._destroyed) {
      throw new LicenseError(
        'Cannot operate on a destroyed LicenseWatcher.',
        'LICENSE_WATCHER_DESTROYED'
      );
    }
  }

  /** @private */
  _clearKdfCache() {
    for (const buf of this._kdfCache.values()) {
      if (Buffer.isBuffer(buf)) {
        buf.fill(0);
      }
    }
    this._kdfCache.clear();
  }

  /** @private */
  _clearExpiryTimer() {
    if (this._expiryTimer !== null) {
      clearTimeout(this._expiryTimer);
      this._expiryTimer = null;
    }
    this._scheduledExpiresAt = null;
  }

  /** @private */
  _clearTimers() {
    if (this._timer !== null) {
      clearInterval(this._timer);
      this._timer = null;
    }
    this._clearExpiryTimer();
  }

  /** @private */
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

  /** @private */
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
    }, this._interval);

    if (this._unref && typeof this._timer.unref === 'function') {
      this._timer.unref();
    }

    if (initialStatus) {
      this._syncExpiryTimer(initialStatus);
    }

    return this;
  }

  /** @private */
  _runCheck(deferEvents) {
    let nextStatus;
    let currentNowMs;

    try {
      currentNowMs = resolveNow(this._options.now);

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
        nextStatus = verifyInternal(
          this._key,
          { ...this._options, now: currentNowMs },
          this._kdfCache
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
        // Defer both callback and event dispatch by one microtask on automatic startup
        // so `const watcher = watch(...)` finishes assignment before callbacks reference `watcher`.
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

  /** @private */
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

  /** @private */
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

  /** @private */
  _handleError(rawError, deferEvents) {
    const err = rawError instanceof Error ? rawError : new Error(String(rawError));
    this._lastError = err;

    if (this._onError && !this._destroyed) {
      try {
        const res = this._onError(err);
        if (res && typeof res.then === 'function') {
          res.then(undefined, () => {
            // Prevent unhandled rejections from async onError handlers
          });
        }
      } catch {
        // Never allow an onError handler to crash the watcher loop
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
            result.then(undefined, () => {
              // Suppress recursive unhandled rejections from error listeners
            });
          }
        } catch {
          // Suppress recursive throws from error listeners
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

/**
 * Create and start a watcher that periodically checks license validity and expiration.
 *
 * @param {string} key Numeric license key to monitor.
 * @param {object} options
 * @param {(status: object) => (void|Promise<void>)} [callback] Optional sync or async callback.
 * @returns {LicenseWatcher}
 */
function watch(key, options, callback) {
  return new LicenseWatcher(key, options, callback);
}

module.exports = {
  watch,
  LicenseWatcher,
};
