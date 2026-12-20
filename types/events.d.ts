import type { LicenseData, LicenseResult } from './license.js';

/**
 * Event names emitted by {@link LicenseWatcher}.
 *
 * - `'valid'` — License transitioned to active/valid.
 * - `'expired'` — License transitioned to expired.
 * - `'invalid'` — License failed format, signature, decryption, metadata, revocation, or clock checks.
 * - `'renewed'` — License remained valid while its identity, expiration, or metadata changed (e.g. renewal via `updateKey()`).
 * - `'change'` — Any status transition or renewal occurred (`(nextStatus, previousStatus)`).
 * - `'error'` — An unexpected internal checking, callback, or listener error occurred.
 */
export type LicenseEvent = 'valid' | 'expired' | 'invalid' | 'renewed' | 'change' | 'error';

/**
 * Exact event payload tuples for each {@link LicenseEvent}.
 */
export interface LicenseEventMap<T extends LicenseData = LicenseData> {
  /** Emitted when the license status transitions to `'valid'`. */
  valid: [status: LicenseResult<T>];
  /** Emitted when the license status transitions to `'expired'`. */
  expired: [status: LicenseResult<T>];
  /** Emitted when the license status transitions to `'invalid'`. */
  invalid: [status: LicenseResult<T>];
  /** Emitted when a valid license is renewed/replaced with another valid license. */
  renewed: [status: LicenseResult<T>, previousStatus: LicenseResult<T>];
  /** Emitted on any status change or renewal with the new status and previous status (`null` on first check). */
  change: [status: LicenseResult<T>, previousStatus: LicenseResult<T> | null];
  /** Emitted when an unexpected checking, callback, or listener error occurs. */
  error: [error: Error];
}

/**
 * Listener signature corresponding to a specific {@link LicenseEvent}.
 */
export type LicenseEventListener<
  K extends LicenseEvent,
  T extends LicenseData = LicenseData
> = (...args: LicenseEventMap<T>[K]) => void | Promise<void>;
