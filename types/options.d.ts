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
 * Multiple Ed25519 public keys for zero-downtime key rotation:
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
 * Shared cryptographic, formatting, and resource-limit options across license operations.
 */
export interface BaseLicenseOptions {
  /**
   * Symmetric secret material for AES-256-GCM encryption.
   *
   * - For **v2** confidential payloads, prefer {@link BaseLicenseOptions.encryptionKey}
   *   paired with Ed25519 `privateKey`/`publicKey`.
   * - For **legacy v1** symmetric licenses (without `privateKey`/`publicKey`), this
   *   provides symmetric authenticated encryption.
   *
   * @deprecated For signing/verification, migrate to Ed25519 `privateKey`/`publicKey` (v2).
   * For confidential v2 payload encryption, prefer `encryptionKey` with a 32-byte `Buffer`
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
 */
export interface GenerateV2Options extends BaseLicenseOptions {
  /**
   * Ed25519 private signing key (PEM, PKCS8 DER `Buffer`, or `KeyObject`).
   * Keep strictly server-side; never distribute with client applications.
   */
  privateKey: Ed25519KeyInput;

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

  /** Product identifier embedded in signed v2 metadata (max 128 chars). */
  product?: string;

  /** Customer or organization identifier embedded in signed v2 metadata (max 128 chars). */
  customer?: string;

  /** License tier or plan name (e.g. `'free'`, `'pro'`, `'enterprise'`; max 64 chars). */
  plan?: string;

  /** Enabled feature permissions embedded in signed v2 metadata (deduplicated; max 256 entries). */
  features?: string[];

  /** Optional device/machine binding identifier embedded in signed v2 metadata (max 128 chars). */
  machineId?: string;

  /** Signing key identifier embedded in signed v2 metadata for zero-downtime key rotation (max 64 chars). */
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
 * Configuration options for {@link generate}.
 */
export interface GenerateOptions extends BaseLicenseOptions {
  /**
   * Ed25519 private signing key for v2 licenses (recommended). Keep server-side only.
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
  /** Product identifier embedded in signed v2 metadata. */
  product?: string;
  /** Customer identifier embedded in signed v2 metadata. */
  customer?: string;
  /** Subscription/tier plan name embedded in signed v2 metadata. */
  plan?: string;
  /** Enabled feature permissions embedded in signed v2 metadata. */
  features?: string[];
  /** Device/machine binding identifier embedded in signed v2 metadata. */
  machineId?: string;
  /** Signing key identifier embedded in signed v2 metadata for key rotation. */
  keyId?: string;
}

/**
 * Configuration options for {@link verify}.
 */
export interface VerifyOptions extends BaseLicenseOptions {
  /**
   * Ed25519 public verification key (PEM, SPKI DER `Buffer`, or `KeyObject`).
   * Private keys are explicitly rejected with `LicenseKeyError`.
   */
  publicKey?: Ed25519KeyInput;

  /**
   * Multiple Ed25519 public keys (array or `{ [keyId]: publicKey }` map) for key rotation.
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

  /** Require exact `product` match against signed v2 metadata. */
  product?: string;

  /** Require exact `customer` match against signed v2 metadata. */
  customer?: string;

  /** Require `plan` match (exact string or any of the listed allowed plans). */
  plan?: string | string[];

  /** Require every listed feature permission to be present in signed v2 metadata. */
  requiredFeatures?: string[];

  /** Require exact `licenseId` match. */
  licenseId?: string;

  /** Require exact `machineId` match against signed v2 metadata. */
  machineId?: string;

  /** Optional list, `Set`, or predicate identifying revoked license IDs. */
  revokedLicenseIds?: RevocationChecker;
}

/**
 * Configuration options for {@link dcrypt}.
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
 * Configuration options for {@link watch}.
 */
export interface WatchOptions extends Omit<VerifyOptions, 'now'> {
  /**
   * Optional dynamic clock function returning a `Date` or epoch ms (e.g. `() => Date.now()`).
   * Static `Date` instances or numbers are rejected because time must advance during monitoring.
   * @default () => Date.now()
   */
  now?: ClockFunction;

  /**
   * Periodic checking interval in milliseconds.
   * A direct expiration timeout is also scheduled automatically for `expiresAt`.
   * @default 1000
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
