import type { KeyObject } from 'node:crypto';

/** Supported license binary envelope versions (`2` = Ed25519 signed; `1` = legacy symmetric). */
export type LicenseVersion = 1 | 2;

/**
 * Dynamic clock function returning the current time as a `Date` or epoch
 * milliseconds (e.g. `() => Date.now()` or a trusted server time provider).
 */
export type ClockFunction = () => Date | number;

/**
 * Clock override accepted by one-shot operations (`generate`, `verify`, `dcrypt`).
 */
export type ClockSource = Date | number | ClockFunction;

/**
 * Accepted Ed25519 key representations: PEM string, DER `Buffer` (PKCS8 for
 * private keys, SPKI for public keys), or Node.js `crypto.KeyObject`.
 */
export type Ed25519KeyInput = string | Buffer | KeyObject;

/**
 * Multiple Ed25519 public keys for zero-downtime key rotation (max 32 keys):
 * - An array of public keys (tried in order), or
 * - A `{ [keyId]: publicKey }` map matched against the license's signed `keyId`.
 */
export type PublicKeyCollection = Ed25519KeyInput[] | Record<string, Ed25519KeyInput>;

/** Supported output encodings for `generateKeyPair()` and `derivePublicKey()`. */
export type KeyFormat = 'pem' | 'der' | 'keyObject';

/**
 * Revocation checker accepting an array of revoked license IDs, a `Set`, or a
 * synchronous predicate `(licenseId: string) => boolean`.
 */
export type RevocationChecker = string[] | Set<string> | ((licenseId: string) => boolean);

/**
 * Options for {@link generateKeyPair}.
 */
export interface GenerateKeyPairOptions<F extends KeyFormat = 'pem'> {
  /**
   * Key serialization format.
   * @default 'pem'
   */
  format?: F;
}

/**
 * Configuration object accepted by {@link configure} and {@link createLicenseClient}.
 *
 * Explicit function-level options always override configured defaults.
 * Keep `privateKey` strictly server-side; never configure it in browser environments.
 */
export interface LicenseConfig {
  /** Default Ed25519 private signing key for `generate()` / `generateAsync()`. Server-side only. */
  privateKey?: Ed25519KeyInput;
  /** Default Ed25519 public verification key for `verify()`, `dcrypt()`, and `watch()`. */
  publicKey?: Ed25519KeyInput;
  /** Default collection of Ed25519 public keys for zero-downtime key rotation (max 32 keys). */
  publicKeys?: PublicKeyCollection;
  /** Default AES-256-GCM encryption key (32-byte `Buffer` or `>= 12`-char passphrase). */
  encryptionKey?: string | Buffer;
  /**
   * Default legacy v1 symmetric secret.
   * @deprecated Prefer Ed25519 `privateKey`/`publicKey` and `encryptionKey`.
   */
  secret?: string | Buffer;
  /** Default HKDF salt for binary AES keys or legacy v1 keys. */
  salt?: string | Buffer;
  /** Default watcher polling interval in **seconds** (e.g. `30` for 30 seconds). @default 1 */
  interval?: number;
  /** Default backward clock skew tolerance relative to `issuedAt` in ms. @default 60000 */
  clockToleranceMs?: number;
  /** Default maximum allowed raw JSON payload size in bytes. @default 65536 */
  maxPayloadBytes?: number;
  /** Default policy for accepting legacy v1 symmetric licenses. @default true */
  allowLegacyV1?: boolean;
  /** Default revocation list, `Set`, or synchronous boolean predicate. */
  revokedLicenseIds?: RevocationChecker;
}

/**
 * Shared cryptographic, formatting, and resource-limit options across license operations.
 */
export interface BaseLicenseOptions {
  /**
   * Symmetric secret material for legacy v1 AES-256-GCM licenses.
   *
   * @deprecated For signing/verification, migrate to Ed25519 `privateKey`/`publicKey` (v2).
   * For confidential v2 payload encryption, use `encryptionKey` with a 32-byte `Buffer`
   * from `generateEncryptionKey()` or a `>= 12`-character passphrase.
   */
  secret?: string | Buffer;

  /**
   * Optional symmetric AES-256-GCM key for encrypting confidential `data` inside
   * a v2 Ed25519-signed license.
   *
   * Must be either a `>= 32`-byte `Buffer` (recommended, from `generateEncryptionKey()`)
   * or a passphrase string of at least 12 characters (hardened via `scrypt` with a
   * unique 16-byte random salt per license).
   */
  encryptionKey?: string | Buffer;

  /**
   * Optional custom HKDF salt used with binary AES keys or legacy v1 keys.
   * @default 'kit-license:v1:salt'
   */
  salt?: string | Buffer;

  /**
   * Optional numeric digit target (must be a positive multiple of 4).
   *
   * Acts as a minimum formatting target by default (adding authenticated random
   * padding when larger than the payload and expanding cleanly when smaller).
   * Set {@link BaseLicenseOptions.strictLength} to `true` to enforce an exact length.
   */
  length?: number | null;

  /**
   * When `true`:
   * - `generate()` throws `LicenseLengthError` if the payload exceeds `length` digits.
   * - `verify()` and `dcrypt()` reject keys whose digit count does not match `length`.
   * @default false
   */
  strictLength?: boolean;

  /**
   * Maximum allowed raw JSON payload size in bytes (enforced on generation,
   * numeric key decoding, and decompression to prevent DoS / zip-bomb attacks).
   * Hard upper limit is `1048576` (1 MiB).
   * @default 65536
   */
  maxPayloadBytes?: number;
}

/**
 * Options for {@link generate} when issuing a v2 Ed25519-signed license (recommended).
 *
 * Pass all application-specific metadata (`product`, `customer`, `plan`, `features`,
 * `machineId`, `seats`, `region`, `limits`, etc.) in the first `data` argument.
 */
export interface GenerateV2Options extends BaseLicenseOptions {
  /**
   * Ed25519 private signing key (PEM, PKCS8 DER `Buffer`, or `KeyObject`).
   * Keep strictly server-side; never distribute with client applications.
   * Optional if configured via `configure({ privateKey })`.
   */
  privateKey?: Ed25519KeyInput;

  /**
   * License envelope format version.
   * @default 2
   */
  version?: 2;

  /**
   * Unique license identifier (1–128 UTF-8 bytes).
   * @default crypto.randomUUID()
   */
  licenseId?: string;

  /**
   * Issuance timestamp (`Date`, strict ISO-8601 string with timezone, or safe integer epoch ms).
   * @default Date.now()
   */
  issuedAt?: Date | string | number;

  /**
   * Optional expiration timestamp (`Date`, strict ISO-8601 string with timezone such as
   * `"2027-12-31T23:59:59Z"`, or safe integer epoch ms). Embedded inside the signed payload.
   */
  expiry?: Date | string | number | null;

  /**
   * When `false`, throws `LicenseValidationError` if `expiry` is already in the past.
   * @default true
   */
  allowPastExpiry?: boolean;

  /**
   * Optional clock override used for default `issuedAt` and `allowPastExpiry` checks.
   */
  now?: ClockSource;

  /** Signing key identifier embedded in signed v2 envelope for zero-downtime key rotation (max 64 chars). */
  keyId?: string;
}

/**
 * Legacy v1 options for {@link generate} using symmetric AES-256-GCM only.
 *
 * @deprecated Migrate to {@link GenerateV2Options} with Ed25519 `privateKey`.
 */
export interface GenerateLegacyV1Options extends BaseLicenseOptions {
  /** Symmetric secret key material for legacy v1 AES-256-GCM licenses. */
  secret: string | Buffer;
  /** Legacy v1 does not accept `privateKey`. */
  privateKey?: undefined;
  /** Explicit legacy format version `1`. */
  version?: 1;
  /** Optional expiration timestamp. */
  expiry?: Date | string | number | null;
  /** When `false`, throws `LicenseValidationError` if `expiry` is already in the past. @default true */
  allowPastExpiry?: boolean;
  /** Optional clock override used for `allowPastExpiry`. */
  now?: ClockSource;
}

/**
 * Cryptographic and generation configuration options for {@link generate} and {@link generateAsync}.
 *
 * Application-specific metadata (`product`, `customer`, `plan`, `features`, `machineId`,
 * `seats`, `region`, `limits`, etc.) must be placed in the first `data` argument.
 */
export interface GenerateOptions extends BaseLicenseOptions {
  /**
   * Ed25519 private signing key for v2 licenses (recommended). Keep server-side only.
   * Optional when a default `privateKey` has been set via `configure()`.
   */
  privateKey?: Ed25519KeyInput;
  /** Explicit format version (`2` with `privateKey`, or `1` legacy symmetric with `secret`). */
  version?: LicenseVersion;
  /** Unique license identifier (v2 only; defaults to a random UUID v4). */
  licenseId?: string;
  /** Issuance timestamp (v2 only; defaults to current time). */
  issuedAt?: Date | string | number;
  /** Expiration timestamp (`Date`, strict ISO-8601 string with timezone, or safe integer ms). */
  expiry?: Date | string | number | null;
  /** When `false`, throws `LicenseValidationError` if `expiry` is already in the past. @default true */
  allowPastExpiry?: boolean;
  /** Optional clock override used for default `issuedAt` and `allowPastExpiry`. */
  now?: ClockSource;
  /** Signing key identifier embedded in signed v2 envelope for key rotation. */
  keyId?: string;
}

/**
 * Simplified cryptographic verification options for {@link verify} and {@link verifyAsync}.
 */
export interface VerifyOptions extends BaseLicenseOptions {
  /**
   * Ed25519 public verification key (PEM, SPKI DER `Buffer`, or `KeyObject`).
   * Optional if configured via `configure({ publicKey })`.
   * Private keys are explicitly rejected with `LicenseKeyError`.
   */
  publicKey?: Ed25519KeyInput;

  /**
   * Multiple Ed25519 public keys (array or `{ [keyId]: publicKey }` map, max 32 keys) for key rotation.
   */
  publicKeys?: PublicKeyCollection;

  /**
   * Optional clock override (e.g. a trusted server timestamp or test clock).
   * @default Date.now
   */
  now?: ClockSource;

  /**
   * Allowed backward clock skew tolerance in milliseconds relative to `issuedAt`.
   * @default 60000
   */
  clockToleranceMs?: number;

  /**
   * Whether legacy v1 symmetric licenses are accepted when `secret` is provided.
   * Set to `false` to enforce Ed25519-signed v2 licenses exclusively.
   * @default true
   */
  allowLegacyV1?: boolean;

  /** Require exact `licenseId` match. */
  licenseId?: string;

  /** Optional list, `Set`, or synchronous boolean predicate identifying revoked license IDs. */
  revokedLicenseIds?: RevocationChecker;
}

/**
 * Simplified decryption options for {@link dcrypt} and {@link dcryptAsync}.
 */
export interface DcryptOptions extends VerifyOptions {
  /**
   * When `true`, throws `LicenseExpiredError` if the license has expired or
   * `LicenseClockError` if system clock rollback is detected.
   * @default false
   */
  checkExpiry?: boolean;
}

/**
 * Simplified watcher configuration options for {@link watch}.
 *
 * `interval` is specified in **seconds** (converted to milliseconds internally).
 */
export interface WatchOptions extends Omit<VerifyOptions, 'now'> {
  /**
   * Optional dynamic clock function returning a `Date` or epoch ms (e.g. `() => Date.now()`).
   * Static `Date` instances or numbers are rejected because time must advance during monitoring.
   * @default () => Date.now()
   */
  now?: ClockFunction;

  /**
   * Periodic checking interval in **seconds** (e.g. `30` for 30 seconds).
   * Converted to milliseconds internally. A direct expiration timeout is also scheduled
   * automatically for `expiresAt`.
   * @default 1
   */
  interval?: number;

  /**
   * Automatically perform initial verification and start timers on creation.
   * @default true
   */
  autoStart?: boolean;

  /**
   * Call `unref()` on internal timers so monitoring does not keep the Node.js event loop alive.
   * @default false
   */
  unref?: boolean;

  /**
   * Detect backward system clock jumps between checks during a running session.
   * @default true
   */
  detectClockRollback?: boolean;

  /**
   * Optional sync or async error callback invoked for unexpected internal, callback, or
   * listener errors alongside `'error'` event listeners.
   */
  onError?: (err: Error) => void | Promise<void>;
}

/**
 * General convenience union covering options across `generate`, `verify`, `dcrypt`, and `watch`.
 */
export type LicenseOptions = GenerateOptions & VerifyOptions & DcryptOptions;
