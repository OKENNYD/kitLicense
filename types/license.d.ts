import type { KeyObject } from 'node:crypto';
import type { LicenseErrorCode } from './errors.js';
import type {
  DcryptOptions,
  Ed25519KeyInput,
  GenerateKeyPairOptions,
  GenerateLegacyV1Options,
  GenerateOptions,
  GenerateV2Options,
  KeyFormat,
  LicenseConfig,
  LicenseVersion,
  VerifyOptions,
  WatchOptions,
} from './options.js';
import type { LicenseCallback, LicenseWatcher } from './watcher.js';

/**
 * Plain JSON-compatible object embedded inside a license payload.
 *
 * Place all application-specific information here (`product`, `customer`, `plan`,
 * `features`, `machineId`, `seats`, `region`, `limits`, etc.).
 *
 * Nested objects are validated recursively: circular references, `BigInt`,
 * functions, symbols, and custom class instances are rejected.
 */
export interface LicenseData {
  [key: string]: unknown;
}

/**
 * Possible lifecycle states returned by {@link verify} and monitored by {@link watch}.
 */
export type LicenseStatusType = 'valid' | 'expired' | 'invalid';

/** Alias for {@link LicenseStatusType}. */
export type LicenseStatus = LicenseStatusType;

/**
 * Signed envelope header metadata (preserved for key rotation and backward
 * compatibility with pre-existing v2 envelopes).
 */
export interface LicenseMetadata {
  /** Legacy header product identifier, or `null` if unspecified. */
  product: string | null;
  /** Legacy header customer identifier, or `null` if unspecified. */
  customer: string | null;
  /** Legacy header plan name, or `null` if unspecified. */
  plan: string | null;
  /** Legacy header feature list. */
  features: string[];
  /** Signing key ID used for key rotation, or `null` if unspecified. */
  keyId: string | null;
  /** Legacy header machine/device identifier, or `null` if unspecified. */
  machineId: string | null;
}

/**
 * Verification result when a license is authentic, passes clock and revocation
 * checks, and has not expired.
 */
export interface ValidLicenseResult<T extends LicenseData = LicenseData> {
  readonly valid: true;
  readonly status: 'valid';
  readonly version: LicenseVersion;
  readonly expired: false;
  /** `true` if the payload body is AES-256-GCM encrypted (`v1` or encrypted `v2`). */
  readonly encrypted: boolean;
  /** Unique license identifier (`v2`), or `null` (`v1`). */
  readonly licenseId: string | null;
  /** ISO-8601 issuance timestamp (`v2`), or `null` (`v1`). */
  readonly issuedAt: string | null;
  /** Epoch millisecond issuance timestamp (`v2`), or `null` (`v1`). */
  readonly issuedAtMs: number | null;
  /** ISO-8601 expiration timestamp, or `null` for perpetual licenses. */
  readonly expiry: string | null;
  /** Epoch millisecond expiration timestamp, or `null` for perpetual licenses. */
  readonly expiresAt: number | null;
  /** Remaining milliseconds until expiration, or `null` for perpetual licenses. */
  readonly remainingMs: number | null;
  /** Signed envelope metadata (`v2`), or `null` (`v1`). */
  readonly metadata: LicenseMetadata | null;
  /**
   * Decrypted/recovered application payload object, or `null` when verifying an
   * encrypted v2 license with only `publicKey` (without `encryptionKey`).
   */
  readonly data: T | null;
  readonly reason: null;
  readonly errorCode?: undefined;
}

/**
 * Verification result when a license is authentic and passes clock/revocation
 * checks, but its expiration timestamp has been reached or passed.
 */
export interface ExpiredLicenseResult<T extends LicenseData = LicenseData> {
  readonly valid: false;
  readonly status: 'expired';
  readonly version: LicenseVersion;
  readonly expired: true;
  readonly encrypted: boolean;
  readonly licenseId: string | null;
  readonly issuedAt: string | null;
  readonly issuedAtMs: number | null;
  readonly expiry: string;
  readonly expiresAt: number;
  readonly remainingMs: 0;
  readonly metadata: LicenseMetadata | null;
  readonly data: T | null;
  readonly reason: string;
  readonly errorCode?: undefined;
}

/**
 * Verification result when a license fails format, signature, decryption,
 * version, revocation, or clock-rollback validation.
 */
export interface InvalidLicenseResult {
  readonly valid: false;
  readonly status: 'invalid';
  /** Detected envelope format version (`1` or `2`) when safely identifiable, otherwise `null`. */
  readonly version: LicenseVersion | null;
  readonly expired: false;
  readonly encrypted: false;
  readonly licenseId: null;
  readonly issuedAt: null;
  readonly issuedAtMs: null;
  readonly expiry: null;
  readonly expiresAt: null;
  readonly remainingMs: null;
  readonly metadata: null;
  readonly data: null;
  readonly reason: string;
  readonly errorCode: LicenseErrorCode | string;
}

/**
 * Discriminated union representing the structured result returned by {@link verify}.
 *
 * Narrow safely using `if (result.valid)` or `switch (result.status)`.
 */
export type LicenseResult<T extends LicenseData = LicenseData> =
  | ValidLicenseResult<T>
  | ExpiredLicenseResult<T>
  | InvalidLicenseResult;

/** Alias for {@link LicenseResult}. */
export type LicenseVerificationResult<T extends LicenseData = LicenseData> = LicenseResult<T>;

/**
 * Ed25519 asymmetric key pair returned by {@link generateKeyPair}.
 */
export interface Ed25519KeyPair<F extends KeyFormat = 'pem'> {
  /** Ed25519 public verification key safe to embed in client applications. */
  publicKey: F extends 'pem' ? string : F extends 'der' ? Buffer : KeyObject;
  /** Ed25519 private signing key; keep strictly on your secure license server. */
  privateKey: F extends 'pem' ? string : F extends 'der' ? Buffer : KeyObject;
  /** Cryptographic algorithm identifier. */
  algorithm: 'ed25519';
}

/**
 * Isolated license SDK instance returned by {@link createLicenseClient}.
 *
 * Keeps default cryptographic keys and settings strictly scoped to this instance
 * so configuration never leaks across independent applications or tenants.
 */
export interface LicenseClient {
  /** Replace this client instance's default configuration. */
  configure(config: LicenseConfig): void;
  /** Clear this client instance's default configuration. */
  resetConfiguration(): void;
  /** Generate a license using this client's configured keys (explicit options override). */
  generate<T extends LicenseData>(data: T, options?: GenerateOptions): string;
  /** Asynchronously generate a license using this client's configured keys. */
  generateAsync<T extends LicenseData>(data: T, options?: GenerateOptions): Promise<string>;
  /** Verify a license using this client's configured keys (explicit options override). */
  verify<T extends LicenseData = LicenseData>(key: string, options?: VerifyOptions): LicenseResult<T>;
  /** Asynchronously verify a license using this client's configured keys. */
  verifyAsync<T extends LicenseData = LicenseData>(
    key: string,
    options?: VerifyOptions
  ): Promise<LicenseResult<T>>;
  /** Recover license payload data using this client's configured keys. */
  dcrypt<T extends LicenseData = LicenseData>(key: string, options?: DcryptOptions): T;
  /** Asynchronously recover license payload data using this client's configured keys. */
  dcryptAsync<T extends LicenseData = LicenseData>(key: string, options?: DcryptOptions): Promise<T>;
  /** Monitor a license using this client's configured keys (`interval` in seconds). */
  watch<T extends LicenseData = LicenseData>(
    key: string,
    options?: WatchOptions | LicenseCallback<T>,
    callback?: LicenseCallback<T>
  ): LicenseWatcher<T>;
}

/**
 * Configures default cryptographic keys and settings for `@okennyd/kisense`.
 *
 * Explicit options passed directly to `generate()`, `verify()`, `dcrypt()`, or `watch()`
 * always override configured defaults. Configuration is validated immediately.
 *
 * For multi-tenant or isolated instances, prefer {@link createLicenseClient}.
 *
 * @param config - Default cryptographic keys and settings.
 * @throws {LicenseValidationError} If `config` is empty, contains unsupported fields, or has invalid settings.
 * @throws {LicenseKeyError} If key material is invalid or `privateKey` is configured in a browser context.
 *
 * @example
 * ```js
 * const license = require('@okennyd/kisense');
 * license.configure({ publicKey, encryptionKey });
 *
 * const status = license.verify(key);
 * const payload = license.dcrypt(key);
 * const watcher = license.watch(key, { interval: 30 }, (s) => console.log(s.status));
 * ```
 */
export declare function configure(config: LicenseConfig): void;

/**
 * Clears all module-level default keys and settings previously set by {@link configure}.
 */
export declare function resetConfiguration(): void;

/**
 * Creates an isolated, instance-scoped license client bound strictly to its own configuration.
 * Prevents default configuration from leaking between independent application instances or tenants.
 *
 * @param config - Validated default configuration for this client instance.
 * @returns An isolated {@link LicenseClient}.
 *
 * @example
 * ```js
 * const tenantA = createLicenseClient({ publicKey: publicKeyA });
 * const tenantB = createLicenseClient({ publicKey: publicKeyB });
 * ```
 */
export declare function createLicenseClient(config: LicenseConfig): LicenseClient;

/**
 * Generates a fresh Ed25519 signing/verification key pair for v2 licenses.
 *
 * Keep `privateKey` strictly on your secure license-issuing server; distribute
 * only `publicKey` inside client applications.
 *
 * @param options - Optional key encoding configuration (`format`: `'pem'`, `'der'`, or `'keyObject'`).
 * @returns An object containing `{ publicKey, privateKey, algorithm: 'ed25519' }`.
 * @throws {LicenseValidationError} If `options.format` is invalid.
 *
 * @example
 * ```js
 * const { publicKey, privateKey } = generateKeyPair();
 * ```
 */
export declare function generateKeyPair<F extends KeyFormat = 'pem'>(
  options?: GenerateKeyPairOptions<F>
): Ed25519KeyPair<F>;

/**
 * Derives the matching Ed25519 public verification key from an Ed25519 private key.
 * Intended for server-side key management tooling, never inside distributed clients.
 *
 * @param privateKey - Ed25519 private key (PEM, PKCS8 DER `Buffer`, or `KeyObject`).
 * @param format - Desired output encoding (`'pem'`, `'der'`, or `'keyObject'`). Defaults to `'pem'`.
 * @returns The derived Ed25519 public key in the requested format.
 * @throws {LicenseKeyError} If `privateKey` is invalid or not Ed25519.
 */
export declare function derivePublicKey<F extends KeyFormat = 'pem'>(
  privateKey: Ed25519KeyInput,
  format?: F
): F extends 'pem' ? string : F extends 'der' ? Buffer : KeyObject;

/**
 * Generates a cryptographically secure random 32-byte (256-bit) symmetric key
 * suitable for optional AES-256-GCM confidential payload encryption (`options.encryptionKey`).
 *
 * @returns A 32-byte random `Buffer`.
 *
 * @example
 * ```js
 * const encryptionKey = generateEncryptionKey();
 * ```
 */
export declare function generateEncryptionKey(): Buffer;

/**
 * Generates a formatted four-digit numeric software license key (v2 Ed25519 signed).
 *
 * Pass all application-specific metadata (`product`, `customer`, `plan`, `features`,
 * `machineId`, `seats`, `region`, `limits`, etc.) inside `data`, and pass cryptographic
 * and generation settings inside `options`.
 *
 * @typeParam T - Shape of the plain JSON-compatible payload object.
 * @param data - Plain object containing application-specific license data.
 * @param options - Cryptographic and generation configuration (optional when `privateKey` is configured).
 * @returns A canonical hyphen-separated four-digit numeric license key (`XXXX-XXXX-...`).
 * @throws {LicenseValidationError} For non-plain objects, misplaced application fields in `options`, invalid dates, or oversized payloads.
 * @throws {LicenseKeyError} For invalid or missing cryptographic keys.
 * @throws {LicenseLengthError} When `strictLength: true` and the payload exceeds `length`.
 *
 * @example
 * ```js
 * const key = generate(
 *   {
 *     product: 'acme-studio',
 *     customer: 'acme-corp',
 *     plan: 'enterprise',
 *     features: ['sso', 'audit'],
 *     seats: 25,
 *   },
 *   {
 *     privateKey,
 *     expiry: '2027-12-31T23:59:59Z',
 *   }
 * );
 * ```
 */
export declare function generate<T extends LicenseData>(
  data: T,
  options?: GenerateV2Options
): string;

/**
 * Generates a legacy v1 symmetric AES-256-GCM numeric license key.
 *
 * @deprecated Prefer v2 Ed25519-signed licenses by passing `options.privateKey`.
 */
export declare function generate<T extends LicenseData>(
  data: T,
  options: GenerateLegacyV1Options
): string;

/**
 * Generates a formatted four-digit numeric software license key.
 */
export declare function generate<T extends LicenseData>(
  data: T,
  options?: GenerateOptions
): string;

/**
 * Verifies a numeric license key's format, digital signature (v2 Ed25519) or
 * authentication tag (legacy v1), revocation status, clock integrity, and expiration.
 *
 * `options` may be omitted when default verification keys have been configured via {@link configure}.
 *
 * @typeParam T - Expected shape of the embedded application payload object.
 * @param key - Hyphen-separated four-digit numeric license key.
 * @param options - Optional verification credentials (`publicKey` / `publicKeys` or legacy `secret`).
 * @returns Structured {@link LicenseResult} discriminating `'valid'`, `'expired'`, and `'invalid'`.
 * @throws {LicenseValidationError} If configuration options are invalid or contain misplaced application fields.
 * @throws {LicenseKeyError} If provided/configured key material is missing, invalid, or a private key is passed as `publicKey`.
 *
 * @example
 * ```js
 * const result = verify(key, { publicKey });
 * if (result.valid) {
 *   console.log('Active license:', result.licenseId, result.data);
 * }
 * ```
 */
export declare function verify<T extends LicenseData = LicenseData>(
  key: string,
  options?: VerifyOptions
): LicenseResult<T>;

/**
 * Authenticates, decrypts (when encrypted), and recovers the original JSON payload
 * object from a numeric license key.
 *
 * - Encrypted v2 licenses can be decrypted directly with `{ encryptionKey }` (and also
 *   verify the Ed25519 signature automatically when `publicKey` is passed or configured).
 * - Signed-only (unencrypted) v2 licenses require `publicKey` (or `publicKeys`).
 * - Legacy v1 licenses require `secret` (unless `allowLegacyV1: false`).
 * - `options` may be omitted when default keys have been configured via {@link configure}.
 *
 * @typeParam T - Expected shape of the recovered application payload object.
 * @param key - Hyphen-separated four-digit numeric license key.
 * @param options - Optional decryption/verification credentials (`encryptionKey`, `publicKey`, `checkExpiry`).
 * @returns The original plain payload object.
 * @throws {LicenseValidationError} For invalid options or misplaced application fields.
 * @throws {LicenseKeyError} For invalid or missing required keys.
 * @throws {LicenseFormatError} For malformed numeric keys.
 * @throws {LicenseVersionError} For unsupported format/schema versions or disallowed v1 keys.
 * @throws {LicenseSignatureError} When Ed25519 signature verification fails.
 * @throws {LicenseDecryptionError} When AES-256-GCM authentication, decompression, or JSON parsing fails.
 * @throws {LicenseMetadataError} When `licenseId` mismatches or the license is revoked.
 * @throws {LicenseClockError} When `checkExpiry: true` and clock rollback is detected.
 * @throws {LicenseExpiredError} When `checkExpiry: true` and the license has expired.
 *
 * @example
 * ```js
 * const payload = dcrypt(key, { encryptionKey });
 * ```
 */
export declare function dcrypt<T extends LicenseData = LicenseData>(
  key: string,
  options?: DcryptOptions
): T;

/**
 * Asynchronously generates a formatted four-digit numeric license key using
 * non-blocking `crypto.scrypt` when passphrase encryption is enabled.
 */
export declare function generateAsync<T extends LicenseData>(
  data: T,
  options?: GenerateV2Options
): Promise<string>;
export declare function generateAsync<T extends LicenseData>(
  data: T,
  options: GenerateLegacyV1Options
): Promise<string>;
export declare function generateAsync<T extends LicenseData>(
  data: T,
  options?: GenerateOptions
): Promise<string>;

/**
 * Asynchronously verifies a numeric license key using non-blocking `crypto.scrypt`
 * when decrypting passphrase-encrypted v2 payloads.
 */
export declare function verifyAsync<T extends LicenseData = LicenseData>(
  key: string,
  options?: VerifyOptions
): Promise<LicenseResult<T>>;

/**
 * Asynchronously authenticates, decrypts (using non-blocking `crypto.scrypt`),
 * and recovers the original JSON payload object from a numeric license key.
 */
export declare function dcryptAsync<T extends LicenseData = LicenseData>(
  key: string,
  options?: DcryptOptions
): Promise<T>;
