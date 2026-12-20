'use strict';

const {
  MAX_INTERVAL_MS,
  BrowserLicenseError,
  mergeBrowserConfig,
  assertAllowedBrowserOptions,
  validateIntervalSecondsBrowser,
  verifyBrowser,
} = require('./browser-verify');

const DEFAULT_RUNTIME_ROLLBACK_TOLERANCE_MS = 5000;

const BROWSER_WATCH_ALLOWED_OPTIONS = new Set([
  'interval',
  'publicKey',
  'publicKeys',
  'verifier',
  'verifyUrl',
  'fetchOptions',
  'fetch',
  'now',
  'clockToleranceMs',
  'length',
  'strictLength',
  'maxPayloadBytes',
  'licenseId',
  'revokedLicenseIds',
  'autoStart',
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
 * Browser-safe asynchronous license watcher with zero Node.js built-ins.
 * `options.interval` is specified in **seconds** (default `1` second) and converted
 * to milliseconds internally.
 */
class BrowserLicenseWatcher {
  constructor(key, options, callback) {
    let explicitOptions = options;
    let resolvedCallback = callback;
    if (typeof options === 'function' && callback === undefined) {
      explicitOptions = undefined;
      resolvedCallback = options;
    }

    const opts = mergeBrowserConfig(explicitOptions, BROWSER_WATCH_ALLOWED_OPTIONS);
    assertAllowedBrowserOptions(opts, BROWSER_WATCH_ALLOWED_OPTIONS, 'watchBrowser()');

    const { intervalSeconds, intervalMs } = validateIntervalSecondsBrowser(opts.interval);

    if (opts.now !== undefined && opts.now !== null && typeof opts.now !== 'function') {
      throw new BrowserLicenseError(
        'Watcher option "now" must be a clock function (e.g. () => Date.now()).',
        'LICENSE_VALIDATION_ERROR'
      );
    }

    if (
      resolvedCallback !== undefined &&
      resolvedCallback !== null &&
      typeof resolvedCallback !== 'function'
    ) {
      throw new BrowserLicenseError('Watcher callback must be a function.', 'LICENSE_VALIDATION_ERROR');
    }

    if (opts.onError !== undefined && opts.onError !== null && typeof opts.onError !== 'function') {
      throw new BrowserLicenseError('Option "onError" must be a function.', 'LICENSE_VALIDATION_ERROR');
    }

    const autoStart = opts.autoStart === undefined ? true : opts.autoStart;
    if (typeof autoStart !== 'boolean') {
      throw new BrowserLicenseError('Option "autoStart" must be a boolean.', 'LICENSE_VALIDATION_ERROR');
    }

    const detectClockRollback =
      opts.detectClockRollback === undefined ? true : opts.detectClockRollback;
    if (typeof detectClockRollback !== 'boolean') {
      throw new BrowserLicenseError(
        'Option "detectClockRollback" must be a boolean.',
        'LICENSE_VALIDATION_ERROR'
      );
    }

    // Build clean verify-only snapshot
    const verifyOpts = {};
    for (const k of [
      'publicKey',
      'publicKeys',
      'verifier',
      'verifyUrl',
      'fetchOptions',
      'fetch',
      'now',
      'clockToleranceMs',
      'length',
      'strictLength',
      'maxPayloadBytes',
      'licenseId',
      'revokedLicenseIds',
    ]) {
      if (opts[k] !== undefined) {
        verifyOpts[k] = opts[k];
      }
    }

    this._key = key;
    this._lastCheckedKey = null;
    this._verifyOptions = verifyOpts;
    this._interval = intervalSeconds;
    this._intervalMs = intervalMs;
    this._callback = resolvedCallback || null;
    this._onError = opts.onError || null;
    this._detectClockRollback = detectClockRollback;
    this._rollbackToleranceMs =
      opts.clockToleranceMs !== undefined && opts.clockToleranceMs !== null
        ? opts.clockToleranceMs
        : DEFAULT_RUNTIME_ROLLBACK_TOLERANCE_MS;

    this._listeners = new Map();
    this._timer = null;
    this._expiryTimer = null;
    this._scheduledExpiresAt = null;
    this._abortController = null;

    this._running = false;
    this._destroyed = false;
    this._status = null;
    this._lastValidStatus = null;
    this._lastState = null;
    this._lastError = null;
    this._lastCheckedAt = null;
    this._lastCheckFailed = false;
    this._maxObservedNowMs = null;
    this._checkSeq = 0;

    if (autoStart) {
      this.start();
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

  on(event, listener) {
    if (typeof listener !== 'function') {
      throw new TypeError('Event listener must be a function.');
    }
    if (!this._listeners.has(event)) {
      this._listeners.set(event, new Set());
    }
    this._listeners.get(event).add(listener);
    return this;
  }

  once(event, listener) {
    const wrapped = (...args) => {
      this.off(event, wrapped);
      return listener.apply(this, args);
    };
    return this.on(event, wrapped);
  }

  off(event, listener) {
    const set = this._listeners.get(event);
    if (set) {
      set.delete(listener);
    }
    return this;
  }

  start() {
    this._assertNotDestroyed();
    if (this._running || this._timer !== null) {
      return this;
    }

    this._running = true;
    void this._runCheck();

    if (!this._running || this._destroyed) {
      this._clearTimers();
      return this;
    }

    this._timer = setInterval(() => {
      if (!this._running || this._destroyed) {
        this._clearTimers();
        return;
      }
      void this._runCheck();
    }, this._intervalMs);

    return this;
  }

  stop() {
    this._running = false;
    this._checkSeq += 1;
    this._abortInFlight();
    this._clearTimers();
    return this;
  }

  destroy() {
    if (this._destroyed) return this;
    this.stop();
    this._destroyed = true;
    this._callback = null;
    this._onError = null;
    this._listeners.clear();
    return this;
  }

  check() {
    this._assertNotDestroyed();
    return this._runCheck();
  }

  updateKey(newKey) {
    this._assertNotDestroyed();
    if (typeof newKey !== 'string' || newKey.trim().length === 0) {
      throw new BrowserLicenseError(
        'New license key for updateKey() must be a non-empty string.',
        'LICENSE_VALIDATION_ERROR'
      );
    }
    this._key = newKey;
    this._abortInFlight();
    this._clearExpiryTimer();
    return this._runCheck();
  }

  _assertNotDestroyed() {
    if (this._destroyed) {
      throw new BrowserLicenseError(
        'Cannot operate on a destroyed BrowserLicenseWatcher.',
        'LICENSE_WATCHER_DESTROYED'
      );
    }
  }

  _abortInFlight() {
    if (this._abortController) {
      this._abortController.abort();
      this._abortController = null;
    }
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
    if (!status || !status.valid || status.expiresAt === null || status.remainingMs === null || status.remainingMs <= 0) {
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
      if (!this._running || this._destroyed) return;
      void this._runCheck();
    }, delayMs);
  }

  async _runCheck() {
    const seq = ++this._checkSeq;
    const checkedKey = this._key;
    this._abortInFlight();

    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    this._abortController = controller;

    let nextStatus;
    let currentNowMs;

    try {
      const rawNow = this._verifyOptions.now ? this._verifyOptions.now() : Date.now();
      currentNowMs = rawNow instanceof Date ? rawNow.getTime() : rawNow;
      if (typeof currentNowMs !== 'number' || !Number.isSafeInteger(currentNowMs)) {
        throw new BrowserLicenseError('Clock function returned an invalid timestamp.', 'LICENSE_VALIDATION_ERROR');
      }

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
        nextStatus = await verifyBrowser(
          checkedKey,
          { ...this._verifyOptions, now: currentNowMs },
          controller ? controller.signal : undefined
        );
      }
    } catch (err) {
      if (this._destroyed || seq !== this._checkSeq) {
        return null;
      }
      if (err && err.name === 'AbortError') {
        return null;
      }
      this._lastCheckFailed = true;
      this._handleError(err);
      return null;
    }

    if (this._destroyed || seq !== this._checkSeq) {
      return null;
    }

    this._lastCheckFailed = false;
    this._lastCheckedAt = currentNowMs;

    const prevStatus = this._status;
    const prevState = this._lastState;
    const prevKey = this._lastCheckedKey;

    const stateChanged = nextStatus.status !== prevState;
    const renewed = !stateChanged && isLicenseRenewal(prevStatus, nextStatus, prevKey, checkedKey);

    if (nextStatus.valid) {
      this._lastValidStatus = nextStatus;
    }

    this._status = nextStatus;
    this._lastCheckedKey = checkedKey;
    this._syncExpiryTimer(nextStatus);

    if (stateChanged || renewed) {
      this._lastState = nextStatus.status;

      if (this._callback) {
        try {
          const res = this._callback(nextStatus, this);
          if (res && typeof res.then === 'function') {
            res.then(undefined, (err) => this._handleError(err));
          }
        } catch (err) {
          this._handleError(err);
        }
      }

      if (!this._destroyed) {
        if (renewed) {
          this._safeEmit('renewed', nextStatus, prevStatus);
        } else {
          this._safeEmit(nextStatus.status, nextStatus);
        }
        this._safeEmit('change', nextStatus, prevStatus);
      }
    }

    return nextStatus;
  }

  _safeEmit(event, ...args) {
    if (this._destroyed) return;
    const set = this._listeners.get(event);
    if (!set || set.size === 0) return;

    for (const listener of Array.from(set)) {
      if (this._destroyed) return;
      try {
        const res = listener.apply(this, args);
        if (res && typeof res.then === 'function') {
          res.then(undefined, (err) => this._handleError(err));
        }
      } catch (err) {
        this._handleError(err);
      }
    }
  }

  _handleError(rawError) {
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

    const errListeners = this._listeners.get('error');
    if (!this._destroyed && errListeners && errListeners.size > 0) {
      for (const listener of Array.from(errListeners)) {
        try {
          const res = listener.call(this, err);
          if (res && typeof res.then === 'function') {
            res.then(undefined, () => {});
          }
        } catch {
          // Suppress recursive throws
        }
      }
    }
  }
}

function watchBrowser(key, options, callback) {
  return new BrowserLicenseWatcher(key, options, callback);
}

module.exports = {
  BROWSER_WATCH_ALLOWED_OPTIONS,
  BrowserLicenseWatcher,
  watchBrowser,
};
