import type { ReactNode } from 'react';
import type {
  ClockFunction,
  ClockSource,
  LicenseData,
  LicenseErrorCode,
  LicenseEvent,
  LicenseEventListener,
  LicenseResult,
  RevocationChecker,
} from '../types/index.js';

/**
 * Browser-safe Ed25519 public verification key input:
 * SPKI PEM string, SPKI DER `Uint8Array`, or Web Crypto `CryptoKey`.
 *
 * Private signing keys are explicitly rejected.
 */
export type BrowserPublicKeyInput = string | Uint8Array | CryptoKey;

/**
 * Multiple browser Ed25519 public keys for zero-downtime key rotation (max 32 keys).
 */
export type BrowserPublicKeyCollection =
  | BrowserPublicKeyInput[]
  | Record<string, BrowserPublicKeyInput>;

/**
 * Custom asynchronous server-side verifier callback.
 */
export type ServerLicenseVerifier<T extends LicenseData = LicenseData> = (
  license: string,
  context: { signal?: AbortSignal }
) => Promise<LicenseResult<T>>;

/**
 * Browser-safe default configuration for `@okennyd/kisense/react`.
 *
 * Security boundary: `privateKey`, `secret`, and `encryptionKey` are strictly forbidden.
 */
export interface BrowserLicenseConfig<T extends LicenseData = LicenseData> {
  /** Default Ed25519 public verification key (SPKI PEM, SPKI DER `Uint8Array`, or Web Crypto `CryptoKey`). */
  publicKey?: BrowserPublicKeyInput;
  /** Default Ed25519 public key collection for zero-downtime key rotation (max 32 keys). */
  publicKeys?: BrowserPublicKeyCollection;
  /** Default custom async server-side verifier function. */
  verifier?: ServerLicenseVerifier<T>;
  /** Default backend verification endpoint URL (POSTs `{ license }` as JSON). */
  verifyUrl?: string;
  /** Default `fetch` RequestInit overrides used with `verifyUrl`. */
  fetchOptions?: RequestInit;
  /** Default custom `fetch` implementation used with `verifyUrl`. */
  fetch?: typeof globalThis.fetch;
  /** Default watcher polling interval in **seconds**. @default 1 */
  interval?: number;
  /** Default backward clock skew relative to `issuedAt` in ms. @default 60000 */
  clockToleranceMs?: number;
  /** Default maximum allowed payload size in bytes. @default 65536 */
  maxPayloadBytes?: number;
  /** Default revocation list, `Set`, or synchronous boolean predicate. */
  revokedLicenseIds?: RevocationChecker;
}

/**
 * Simplified verification options for browser-side Web Crypto Ed25519 verification
 * or optional server-side verification (`verifier` / `verifyUrl`).
 *
 * Security boundary: `privateKey`, `secret`, and `encryptionKey` are rejected in browser code.
 */
export interface BrowserVerifyOptions<T extends LicenseData = LicenseData> {
  /** Ed25519 public verification key (optional if configured via `configure({ publicKey })`). */
  publicKey?: BrowserPublicKeyInput;
  /** Multiple Ed25519 public keys (array or `{ [keyId]: publicKey }` map, max 32 keys). */
  publicKeys?: BrowserPublicKeyCollection;
  /** Optional custom async server-side verifier function. */
  verifier?: ServerLicenseVerifier<T>;
  /** Optional backend verification endpoint URL (POSTs `{ license }` as JSON). */
  verifyUrl?: string;
  /** Optional `fetch` RequestInit overrides (headers, credentials, method) used with `verifyUrl`. */
  fetchOptions?: RequestInit;
  /** Optional custom `fetch` implementation used with `verifyUrl`. */
  fetch?: typeof globalThis.fetch;
  /** Require exact signed `licenseId` match. */
  licenseId?: string;
  /** Optional array, `Set`, or synchronous boolean predicate of revoked license IDs. */
  revokedLicenseIds?: RevocationChecker;
  /** Optional clock override (`Date`, safe integer ms, or clock function). */
  now?: ClockSource;
  /** Allowed backward clock skew relative to `issuedAt` in ms. @default 60000 */
  clockToleranceMs?: number;
  /** Optional expected numeric digit length (enforced when `strictLength` is `true`). */
  length?: number | null;
  /** Reject keys whose digit length does not match `length`. @default false */
  strictLength?: boolean;
  /** Maximum allowed payload size in bytes (enforced on decoding and decompression). @default 65536 */
  maxPayloadBytes?: number;
}

/**
 * Options for {@link watchBrowser}.
 *
 * `interval` is specified in **seconds** (converted to milliseconds internally).
 */
export interface BrowserWatchOptions<T extends LicenseData = LicenseData>
  extends Omit<BrowserVerifyOptions<T>, 'now'> {
  /** Dynamic clock function returning a `Date` or epoch ms. @default () => Date.now() */
  now?: ClockFunction;
  /** Periodic polling interval in **seconds** (e.g. `30` for 30 seconds). @default 1 */
  interval?: number;
  /** Automatically start monitoring on creation. @default true */
  autoStart?: boolean;
  /** Detect backward clock jumps during a running session. @default true */
  detectClockRollback?: boolean;
  /** Optional sync or async error handler for unexpected verification/callback errors. */
  onError?: (error: Error) => void | Promise<void>;
}

/**
 * Options for the {@link useLicense} React hook.
 */
export interface UseLicenseOptions<T extends LicenseData = LicenseData>
  extends BrowserWatchOptions<T> {
  /** Alias for `interval`: how frequently to recheck the license in **seconds**. @default 1 */
  checkInterval?: number;
  /** Callback invoked when the license status changes or is renewed. */
  onStatusChange?: (
    status: LicenseResult<T>,
    previousStatus: LicenseResult<T> | null
  ) => void | Promise<void>;
  /** Callback invoked specifically when a valid license is renewed/replaced with another valid license. */
  onRenewed?: (
    status: LicenseResult<T>,
    previousStatus: LicenseResult<T>
  ) => void | Promise<void>;
}

/**
 * Return value of {@link useLicense}.
 */
export interface UseLicenseResult<T extends LicenseData = LicenseData> {
  /** Latest verification result, or `null` while initial verification is pending. */
  readonly status: LicenseResult<T> | null;
  /** `true` while initial asynchronous verification is pending. */
  readonly loading: boolean;
  /** `true` only when the license is verified as valid and no infrastructure error is active. */
  readonly valid: boolean;
  /** `true` when the verified license has expired. */
  readonly expired: boolean;
  /** `true` when the license failed format, signature, revocation, or clock checks. */
  readonly invalid: boolean;
  /** Verification infrastructure, network, or configuration error (distinct from invalid/expired). */
  readonly error: Error | null;
  /** `true` if a previous status exists but the most recent recheck failed internally. */
  readonly statusStale: boolean;
  /** Most recent valid verification result, or `null` if never valid. */
  readonly lastValidStatus: LicenseResult<T> | null;
  /** Manually trigger an immediate re-verification check. */
  readonly recheck: () => Promise<LicenseResult<T> | null>;
}

/**
 * Props for the {@link LicenseGuard} React component.
 */
export interface LicenseGuardProps<T extends LicenseData = LicenseData> {
  /** Numeric license key to verify and monitor. */
  license: string;
  /**
   * Verification configuration (`publicKey` / `publicKeys`, or `verifyUrl` / `verifier`).
   * Optional when default public verification keys have been configured via `configure()`.
   */
  options?: BrowserVerifyOptions<T>;
  /** Path to redirect to when the license is invalid or expired (e.g. `"/license-status"`). */
  redirectTo?: string;
  /** Protected application content rendered only when the license is valid. */
  children?: ReactNode;
  /** Periodic recheck interval in **seconds** (overrides `options.interval`). @default 1 */
  checkInterval?: number;
  /** Callback invoked when license status changes or a renewed license is applied. */
  onStatusChange?: (
    status: LicenseResult<T>,
    previousStatus: LicenseResult<T> | null
  ) => void | Promise<void>;
  /** Callback invoked specifically when a valid license is renewed with another valid license. */
  onRenewed?: (
    status: LicenseResult<T>,
    previousStatus: LicenseResult<T>
  ) => void | Promise<void>;
  /** Callback invoked on unexpected verification/infrastructure/configuration errors. */
  onError?: (error: Error) => void | Promise<void>;
  /**
   * Optional custom router redirect handler (e.g. React Router `navigate` or Next.js `router.replace`).
   * Defaults to `window.location.replace(redirectTo)` in browser environments.
   */
  navigate?: (path: string, status: LicenseResult<T>) => void;
  /**
   * Optional pathname resolver used to avoid redirect loops when already on `redirectTo`.
   * Defaults to `() => window.location.pathname` in browser environments.
   */
  getCurrentPath?: () => string;
  /** Content displayed while initial verification is pending (including SSR). @default null */
  fallback?: ReactNode;
  /**
   * Optional content (or render function) displayed when the license is invalid or expired.
   * Allows displaying a custom status interface without forcing a redirect, while still
   * preventing access to protected `children`. @default null
   */
  invalidFallback?: ReactNode | ((status: LicenseResult<T>) => ReactNode);
  /**
   * Content displayed when an internal verification/infrastructure error occurs (distinct from expired/invalid).
   * Protected `children` remain blocked. @default null
   */
  errorFallback?: ReactNode | ((error: Error) => ReactNode);
}

/**
 * Browser-safe error class thrown on configuration, key, or verification-infrastructure failures.
 */
export declare class BrowserLicenseError extends Error {
  readonly code:
    | LicenseErrorCode
    | 'LICENSE_CRYPTO_UNAVAILABLE'
    | 'LICENSE_VERIFICATION_UNAVAILABLE'
    | string;
  readonly details?: Record<string, unknown>;
  constructor(message: string, code?: string, details?: Record<string, unknown>);
}

/**
 * Browser-safe asynchronous license watcher using Web Crypto / fetch,
 * polling (`interval` in seconds) + direct expiration timeout, and AbortController cleanup.
 */
export declare class BrowserLicenseWatcher<T extends LicenseData = LicenseData> {
  constructor(
    key: string,
    options?: BrowserWatchOptions<T> | ((status: LicenseResult<T>, watcher: BrowserLicenseWatcher<T>) => void | Promise<void>),
    callback?: (status: LicenseResult<T>, watcher: BrowserLicenseWatcher<T>) => void | Promise<void>
  );

  readonly isRunning: boolean;
  readonly isDestroyed: boolean;
  readonly status: LicenseResult<T> | null;
  readonly lastValidStatus: LicenseResult<T> | null;
  readonly lastError: Error | null;
  readonly lastCheckedAt: number | null;
  readonly lastCheckFailed: boolean;
  readonly lastCheckSucceeded: boolean;
  readonly statusStale: boolean;
  /** Configured polling interval in **seconds**. */
  readonly interval: number;
  /** Configured polling interval converted to **milliseconds**. */
  readonly intervalMs: number;

  getStatus(): LicenseResult<T> | null;
  getLastValidStatus(): LicenseResult<T> | null;
  start(): this;
  stop(): this;
  destroy(): this;
  check(): Promise<LicenseResult<T> | null>;
  updateKey(newKey: string): Promise<LicenseResult<T> | null>;

  on<K extends LicenseEvent>(event: K, listener: LicenseEventListener<K, T>): this;
  once<K extends LicenseEvent>(event: K, listener: LicenseEventListener<K, T>): this;
  off<K extends LicenseEvent>(event: K, listener: LicenseEventListener<K, T>): this;
}

/**
 * Configures browser-safe default public verification keys for `@okennyd/kisense/react`.
 * Rejects `privateKey`, `secret`, and `encryptionKey`.
 */
export declare function configure<T extends LicenseData = LicenseData>(
  config: BrowserLicenseConfig<T>
): void;

/**
 * Clears browser-level default configuration set via {@link configure}.
 */
export declare function resetConfiguration(): void;

/**
 * Verifies a v2 Ed25519 numeric license key in browser environments using Web Crypto API
 * (or optional server-side verification via `verifier` / `verifyUrl`).
 */
export declare function verifyBrowser<T extends LicenseData = LicenseData>(
  key: string,
  options?: BrowserVerifyOptions<T>,
  signal?: AbortSignal
): Promise<LicenseResult<T>>;

/**
 * Creates and starts a browser-safe {@link BrowserLicenseWatcher} (`interval` in seconds).
 */
export declare function watchBrowser<T extends LicenseData = LicenseData>(
  key: string,
  options?: BrowserWatchOptions<T> | ((status: LicenseResult<T>, watcher: BrowserLicenseWatcher<T>) => void | Promise<void>),
  callback?: (status: LicenseResult<T>, watcher: BrowserLicenseWatcher<T>) => void | Promise<void>
): BrowserLicenseWatcher<T>;

/**
 * Imports an Ed25519 SPKI PEM, DER `Uint8Array`, or `CryptoKey` for Web Crypto verification.
 */
export declare function importEd25519PublicKey(keyInput: BrowserPublicKeyInput): Promise<CryptoKey>;

/**
 * Parses and validates a 4-digit numeric license key into a raw `Uint8Array` envelope.
 */
export declare function parseNumericLicenseBrowser(
  key: string,
  maxPayloadBytes?: number,
  expectedLength?: number | null
): { envelope: Uint8Array; digitLength: number };

/**
 * React hook that verifies and monitors a numeric license key, returning reactive status
 * and handling Strict Mode, renewals, expiration, and clean unmount teardown.
 *
 * @example
 * ```tsx
 * import { useLicense } from '@okennyd/kisense/react';
 *
 * const { valid, expired, status, error, recheck } = useLicense(licenseKey, {
 *   publicKey,
 *   checkInterval: 30,
 * });
 * ```
 */
export declare function useLicense<T extends LicenseData = LicenseData>(
  license: string,
  options?: UseLicenseOptions<T>
): UseLicenseResult<T>;

/**
 * React license guard component that verifies the supplied license, protects `children`
 * while valid, redirects to `redirectTo` on expiration or invalidity (preventing redirect
 * loops), and blocks protected content without misrepresenting verification errors as expired.
 *
 * @example
 * ```tsx
 * import { LicenseGuard } from '@okennyd/kisense/react';
 *
 * <LicenseGuard
 *   license={licenseKey}
 *   options={{ publicKey }}
 *   checkInterval={30}
 *   redirectTo="/license-status"
 * >
 *   <Dashboard />
 * </LicenseGuard>
 * ```
 */
export declare function LicenseGuard<T extends LicenseData = LicenseData>(
  props: LicenseGuardProps<T>
): ReactNode;

declare const kisenseReact: {
  readonly configure: typeof configure;
  readonly resetConfiguration: typeof resetConfiguration;
  readonly LicenseGuard: typeof LicenseGuard;
  readonly useLicense: typeof useLicense;
  readonly verifyBrowser: typeof verifyBrowser;
  readonly watchBrowser: typeof watchBrowser;
  readonly BrowserLicenseWatcher: typeof BrowserLicenseWatcher;
  readonly BrowserLicenseError: typeof BrowserLicenseError;
  readonly importEd25519PublicKey: typeof importEd25519PublicKey;
  readonly parseNumericLicenseBrowser: typeof parseNumericLicenseBrowser;
};

export default kisenseReact;
