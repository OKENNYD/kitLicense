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
  LicenseVersion,
  VerifyOptions,
} from './options.js';

/**
 * Plain JSON-compatible object embedded inside a license payload.
 *
 * Note: JSON serialization converts nested `Date` values to ISO strings, omits
 * `undefined` and function properties, and rejects circular references and `BigInt`.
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
 * Signed metadata embedded in v2 Ed25519 licenses.
 */
export interface LicenseMetadata {
  /** Bound product identifier, or `null` if unspecified. */
  product: string | null;
  /** Customer or organization identifier, or `null` if unspecified. */
  customer: string | null;
  /** Subscription/license tier name, or `null` if unspecified. */
  plan: string | null;
  /** List of enabled feature permissions. */
  features: string[];
  /** Signing key ID used for key rotation, or `null` if unspecified. */
  keyId: string | null;
  /** Bound machine/device identifier, or `null` if unspecified. */
  machineId: string | null;
}

/**
 * Verification result when a license is authentic, passes all metadata/clock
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
  /** Signed metadata (`v2`), or `null` (`v1`). */
  readonly metadata: LicenseMetadata | null;
  /**
   * Decrypted/recovered payload object, or `null` when verifying an encrypted v2
   * license with only `publicKey` (without `encryptionKey`).
   */
  readonly data: T | null;
  readonly reason: null;
  readonly errorCode?: undefined;
}

/**
 * Verification result when a license is authentic and passes metadata/clock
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
 * version, metadata, revocation, or clock-rollback validation.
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
 * Embeds a unique `licenseId`, `issuedAt`, optional `expiry`, optional signed metadata
 * (`product`, `customer`, `plan`, `features`, `machineId`, `keyId`), and optional
 * AES-256-GCM confidential payload encryption without ever truncating signed data.
 *
 * @typeParam T - Shape of the plain JSON-compatible payload object.
 * @param data - Plain object containing the license payload.
 * @param options - v2 signing and metadata configuration (requires `privateKey`).
 * @returns A canonical hyphen-separated four-digit numeric license key (`XXXX-XXXX-...`).
 * @throws {LicenseValidationError} For non-plain objects, invalid dates, or oversized payloads.
 * @throws {LicenseKeyError} For invalid or weak cryptographic keys.
 * @throws {LicenseLengthError} When `strictLength: true` and the payload exceeds `length`.
 *
 * @example
 * ```js
 * const key = generate(
 *   { seats: 25, region: 'eu-west' },
 *   {
 *     privateKey,
 *     product: 'acme-studio',
 *     plan: 'enterprise',
 *     features: ['sso', 'audit'],
 *     expiry: '2027-12-31T23:59:59Z',
 *   }
 * );
 * ```
 */
export declare function generate<T extends LicenseData>(
  data: T,
  options: GenerateV2Options
): string;

/**
 * Generates a legacy v1 symmetric AES-256-GCM numeric license key.
 *
 * @deprecated Prefer v2 Ed25519-signed licenses by passing `options.privateKey`.
 * @typeParam T - Shape of the plain JSON-compatible payload object.
 * @param data - Plain object containing the license payload.
 * @param options - Legacy v1 symmetric options (`secret`).
 * @returns A canonical hyphen-separated four-digit numeric license key.
 */
export declare function generate<T extends LicenseData>(
  data: T,
  options: GenerateLegacyV1Options
): string;

/**
 * Generates a formatted four-digit numeric software license key.
 *
 * @typeParam T - Shape of the plain JSON-compatible payload object.
 * @param data - Plain object containing the license payload.
 * @param options - License generation options.
 * @returns A canonical hyphen-separated four-digit numeric license key.
 */
export declare function generate<T extends LicenseData>(
  data: T,
  options: GenerateOptions
): string;

/**
 * Verifies a numeric license key's format, digital signature (v2 Ed25519) or
 * authentication tag (legacy v1), metadata constraints, revocation status,
 * clock integrity, and expiration.
 *
 * Configuration errors (such as missing keys, invalid PEMs, private keys passed
 * as `publicKey`, or invalid `salt`) throw synchronously before cryptographic work.
 * License defects return `{ valid: false, status: 'invalid', errorCode, reason }`.
 *
 * @typeParam T - Expected shape of the embedded license payload object.
 * @param key - Hyphen-separated four-digit numeric license key.
 * @param options - Verification credentials (`publicKey`/`publicKeys` or legacy `secret`) and constraints.
 * @returns Structured {@link LicenseResult} discriminating `'valid'`, `'expired'`, and `'invalid'`.
 * @throws {LicenseValidationError} If configuration options are invalid.
 * @throws {LicenseKeyError} If provided key material is invalid or a private key is passed as `publicKey`.
 *
 * @example
 * ```js
 * const result = verify(key, {
 *   publicKey,
 *   product: 'acme-studio',
 *   requiredFeatures: ['sso'],
 * });
 * if (result.valid) {
 *   console.log('Active license:', result.licenseId, result.data);
 * }
 * ```
 */
export declare function verify<T extends LicenseData = LicenseData>(
  key: string,
  options: VerifyOptions
): LicenseResult<T>;

/**
 * Authenticates, optionally decrypts, and recovers the original JSON payload object
 * from a numeric license key.
 *
 * - Signed-only v2 licenses require `publicKey` (or `publicKeys`).
 * - Signed + encrypted v2 licenses require both `publicKey` and `encryptionKey` (or `secret`).
 * - Legacy v1 licenses require `secret` (unless `allowLegacyV1: false`).
 *
 * @typeParam T - Expected shape of the recovered license payload object.
 * @param key - Hyphen-separated four-digit numeric license key.
 * @param options - Verification/decryption credentials and optional `checkExpiry` / metadata constraints.
 * @returns The original plain payload object.
 * @throws {LicenseValidationError} For invalid options.
 * @throws {LicenseKeyError} For invalid or missing required keys.
 * @throws {LicenseFormatError} For malformed numeric keys.
 * @throws {LicenseVersionError} For unsupported format/schema versions or disallowed v1 keys.
 * @throws {LicenseSignatureError} When Ed25519 signature verification fails.
 * @throws {LicenseDecryptionError} When AES-256-GCM authentication, decompression, or JSON parsing fails.
 * @throws {LicenseMetadataError} When metadata constraints fail or the license is revoked.
 * @throws {LicenseClockError} When `checkExpiry: true` and clock rollback is detected.
 * @throws {LicenseExpiredError} When `checkExpiry: true` and the license has expired.
 *
 * @example
 * ```js
 * const payload = dcrypt(key, { publicKey, checkExpiry: true });
 * ```
 */
export declare function dcrypt<T extends LicenseData = LicenseData>(
  key: string,
  options: DcryptOptions
): T;

/**
 * Asynchronously generates a formatted four-digit numeric license key using
 * non-blocking `crypto.scrypt` when passphrase encryption is enabled.
 *
 * Ideal for Node.js servers issuing encrypted licenses concurrently without
 * blocking the event loop.
 */
export declare function generateAsync<T extends LicenseData>(
  data: T,
  options: GenerateV2Options
): Promise<string>;
export declare function generateAsync<T extends LicenseData>(
  data: T,
  options: GenerateLegacyV1Options
): Promise<string>;
export declare function generateAsync<T extends LicenseData>(
  data: T,
  options: GenerateOptions
): Promise<string>;

/**
 * Asynchronously verifies a numeric license key using non-blocking `crypto.scrypt`
 * when decrypting passphrase-encrypted v2 payloads.
 */
export declare function verifyAsync<T extends LicenseData = LicenseData>(
  key: string,
  options: VerifyOptions
): Promise<LicenseResult<T>>;

/**
 * Asynchronously authenticates, decrypts (using non-blocking `crypto.scrypt`),
 * and recovers the original JSON payload object from a numeric license key.
 */
export declare function dcryptAsync<T extends LicenseData = LicenseData>(
  key: string,
  options: DcryptOptions
): Promise<T>;
