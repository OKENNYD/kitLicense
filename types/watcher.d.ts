import type { EventEmitter } from 'node:events';
import type { LicenseEvent, LicenseEventListener } from './events.js';
import type { LicenseData, LicenseResult } from './license.js';
import type { WatchOptions } from './options.js';

/**
 * Sync or async callback invoked on initial verification and whenever the
 * monitored license's status changes (`'valid'`, `'expired'`, or `'invalid'`)
 * or is renewed.
 */
export type LicenseCallback<T extends LicenseData = LicenseData> = (
  status: LicenseResult<T>,
  watcher: LicenseWatcher<T>
) => void | Promise<void>;

/** Alias for {@link LicenseCallback}. */
export type WatchCallback<T extends LicenseData = LicenseData> = LicenseCallback<T>;

/**
 * Periodically monitors a numeric license key's validity, expiration (using both
 * a configurable polling interval in seconds and a direct expiration deadline timer),
 * and runtime clock integrity.
 *
 * Safely isolates synchronous throws and rejected Promises from callbacks and
 * event listeners, preventing unhandled errors from crashing the host process.
 */
export declare class LicenseWatcher<T extends LicenseData = LicenseData> extends EventEmitter {
  constructor(
    key: string,
    options?: WatchOptions | LicenseCallback<T>,
    callback?: LicenseCallback<T>
  );

  /** Whether periodic monitoring and expiration timers are currently active. */
  readonly isRunning: boolean;

  /** Whether {@link destroy} has permanently closed this watcher. */
  readonly isDestroyed: boolean;

  /** Most recent verification result, or `null` before the first check (`autoStart: false`). */
  readonly status: LicenseResult<T> | null;

  /** Most recent verification result where `valid === true`, or `null` if never valid. */
  readonly lastValidStatus: LicenseResult<T> | null;

  /** Most recent unexpected internal, callback, or listener error captured, or `null`. */
  readonly lastError: Error | null;

  /** Epoch millisecond timestamp of the most recent completed check, or `null`. */
  readonly lastCheckedAt: number | null;

  /**
   * `true` if the most recent check encountered an internal error (e.g. a failing
   * clock function) rather than producing a normal license status result.
   */
  readonly lastCheckFailed: boolean;

  /**
   * `true` if at least one check has completed and the most recent check succeeded
   * without an internal error.
   */
  readonly lastCheckSucceeded: boolean;

  /**
   * `true` when the stored {@link status} is stale because the most recent check
   * failed internally.
   */
  readonly statusStale: boolean;

  /** Configured polling interval in **seconds**. */
  readonly interval: number;

  /** Configured polling interval converted to **milliseconds**. */
  readonly intervalMs: number;

  /**
   * Returns the most recent license verification result, or `null` before the first check.
   */
  getStatus(): LicenseResult<T> | null;

  /**
   * Returns the most recent valid verification result, or `null` if the license has never verified as valid.
   */
  getLastValidStatus(): LicenseResult<T> | null;

  /**
   * Starts (or resumes) periodic monitoring and direct expiration scheduling.
   * Idempotent while running; prevents duplicate timers.
   *
   * @throws {LicenseError} With code `'LICENSE_WATCHER_DESTROYED'` if called after `destroy()`.
   */
  start(): this;

  /**
   * Pauses monitoring and clears both the polling interval and expiration timeout.
   * Safe to call repeatedly.
   */
  stop(): this;

  /**
   * Permanently stops monitoring, clears all timers, releases callbacks, and removes all listeners.
   * Safe to call repeatedly.
   */
  destroy(): this;

  /**
   * Triggers an immediate manual verification check and returns the resulting status
   * (or `null` if an internal checking error occurred).
   *
   * @throws {LicenseError} With code `'LICENSE_WATCHER_DESTROYED'` if called after `destroy()`.
   */
  check(): LicenseResult<T> | null;

  /**
   * Replaces the monitored license key (e.g. after license renewal), re-verifies immediately,
   * and reschedules the direct expiration timeout.
   *
   * @param newKey - Non-empty replacement numeric license key.
   * @throws {LicenseValidationError} If `newKey` is not a non-empty string.
   * @throws {LicenseError} With code `'LICENSE_WATCHER_DESTROYED'` if called after `destroy()`.
   */
  updateKey(newKey: string): LicenseResult<T> | null;

  /**
   * Calls `unref()` on internal timers so the watcher does not prevent Node.js from exiting.
   */
  unref(): this;

  /**
   * Calls `ref()` on internal timers so Node.js stays active while the watcher is running.
   */
  ref(): this;

  /** Registers a typed listener for a {@link LicenseEvent}. */
  on<K extends LicenseEvent>(event: K, listener: LicenseEventListener<K, T>): this;
  /** Registers a one-time typed listener for a {@link LicenseEvent}. */
  once<K extends LicenseEvent>(event: K, listener: LicenseEventListener<K, T>): this;
  /** Removes a previously registered listener for a {@link LicenseEvent}. */
  off<K extends LicenseEvent>(event: K, listener: LicenseEventListener<K, T>): this;
  /** Alias for {@link on}. */
  addListener<K extends LicenseEvent>(event: K, listener: LicenseEventListener<K, T>): this;
  /** Alias for {@link off}. */
  removeListener<K extends LicenseEvent>(event: K, listener: LicenseEventListener<K, T>): this;
  /** Prepends a typed listener to the beginning of the listener list. */
  prependListener<K extends LicenseEvent>(event: K, listener: LicenseEventListener<K, T>): this;
  /** Prepends a one-time typed listener to the beginning of the listener list. */
  prependOnceListener<K extends LicenseEvent>(
    event: K,
    listener: LicenseEventListener<K, T>
  ): this;
}

/** Alias for {@link LicenseWatcher}. */
export type Watcher<T extends LicenseData = LicenseData> = LicenseWatcher<T>;

/**
 * Creates and starts a {@link LicenseWatcher} using configured default keys.
 *
 * @typeParam T - Expected shape of the embedded license payload object.
 * @param key - Numeric license key to monitor.
 */
export declare function watch<T extends LicenseData = LicenseData>(
  key: string
): LicenseWatcher<T>;

/**
 * Creates and starts a {@link LicenseWatcher} using configured default keys and a callback.
 *
 * @typeParam T - Expected shape of the embedded license payload object.
 * @param key - Numeric license key to monitor.
 * @param callback - Sync or async callback invoked on initial verification, status changes, and renewals.
 */
export declare function watch<T extends LicenseData = LicenseData>(
  key: string,
  callback: LicenseCallback<T>
): LicenseWatcher<T>;

/**
 * Creates and starts a {@link LicenseWatcher} that validates a license immediately,
 * schedules a direct expiration deadline timer, and periodically rechecks validity.
 *
 * `options.interval` is specified in **seconds** (e.g. `{ interval: 30 }` for every 30 seconds).
 *
 * @typeParam T - Expected shape of the embedded license payload object.
 * @param key - Numeric license key to monitor.
 * @param options - Watcher and verification options (`interval` in seconds, `publicKey`, etc.).
 * @returns A controllable {@link LicenseWatcher} instance.
 *
 * @example
 * ```js
 * const watcher = watch(key, { interval: 30 });
 * watcher.on('valid', (status) => console.log('Active:', status.licenseId));
 * watcher.on('renewed', (status) => console.log('Renewed:', status.expiry));
 * watcher.on('expired', (status) => console.log('Expired at:', status.expiry));
 * watcher.on('error', (err) => console.error('Watcher error:', err));
 * ```
 */
export declare function watch<T extends LicenseData = LicenseData>(
  key: string,
  options?: WatchOptions
): LicenseWatcher<T>;

/**
 * Creates and starts a {@link LicenseWatcher} with options (`interval` in seconds)
 * and a sync or async status-change callback.
 *
 * @typeParam T - Expected shape of the embedded license payload object.
 * @param key - Numeric license key to monitor.
 * @param options - Watcher and verification options (`interval` in seconds, `publicKey`, etc.).
 * @param callback - Sync or async callback invoked on initial verification, status changes, and renewals.
 * @returns A controllable {@link LicenseWatcher} instance.
 *
 * @example
 * ```js
 * const watcher = watch(key, { interval: 30 }, async (status, w) => {
 *   await persistLicenseState(status);
 * });
 * ```
 */
export declare function watch<T extends LicenseData = LicenseData>(
  key: string,
  options: WatchOptions | undefined,
  callback: LicenseCallback<T>
): LicenseWatcher<T>;
