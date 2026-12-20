/**
 * Machine-readable error codes emitted by `kit-license` error classes and
 * returned in `LicenseResult.errorCode` on invalid licenses.
 */
export type LicenseErrorCode =
  | 'LICENSE_ERROR'
  | 'LICENSE_VALIDATION_ERROR'
  | 'LICENSE_KEY_ERROR'
  | 'LICENSE_FORMAT_ERROR'
  | 'LICENSE_LENGTH_ERROR'
  | 'LICENSE_VERSION_ERROR'
  | 'LICENSE_SIGNATURE_ERROR'
  | 'LICENSE_DECRYPTION_ERROR'
  | 'LICENSE_METADATA_ERROR'
  | 'LICENSE_CLOCK_ERROR'
  | 'LICENSE_EXPIRED_ERROR'
  | 'LICENSE_WATCHER_DESTROYED';

/**
 * Base error class for all errors thrown by `kit-license`.
 *
 * Every subclass exposes a stable {@link LicenseError.code} string and
 * optional structured {@link LicenseError.details}.
 */
export declare class LicenseError extends Error {
  /** Machine-readable error code. */
  readonly code: LicenseErrorCode | string;
  /** Optional structured diagnostic metadata. */
  readonly details?: Record<string, unknown>;

  constructor(message: string, code?: LicenseErrorCode | string, details?: Record<string, unknown>);
}

/**
 * Thrown when input payload data or configuration options fail validation
 * prior to cryptographic operations.
 */
export declare class LicenseValidationError extends LicenseError {
  constructor(message: string, details?: Record<string, unknown>, code?: LicenseErrorCode | string);
}

/**
 * Thrown when cryptographic key material is missing, malformed, too weak,
 * uses an unsupported algorithm (non-Ed25519), or when a private key is
 * accidentally passed as `publicKey`.
 */
export declare class LicenseKeyError extends LicenseValidationError {
  constructor(message: string, details?: Record<string, unknown>);
}

/**
 * Thrown when a license key does not match the canonical four-digit numeric
 * group format (`XXXX-XXXX-...`), contains non-canonical leading zeros, or
 * exceeds the maximum permitted key length.
 */
export declare class LicenseFormatError extends LicenseError {
  constructor(message: string, details?: Record<string, unknown>);
}

/**
 * Thrown by `generate()` when `strictLength: true` is enabled and the signed
 * or encrypted payload cannot fit within `options.length` digits.
 */
export declare class LicenseLengthError extends LicenseError {
  constructor(message: string, details?: Record<string, unknown>);
}

/**
 * Thrown when a license uses an unsupported envelope or payload schema version,
 * or when a legacy v1 license is rejected by `allowLegacyV1: false`.
 */
export declare class LicenseVersionError extends LicenseError {
  constructor(message: string, details?: Record<string, unknown>);
}

/**
 * Thrown when Ed25519 digital signature verification fails (modified key,
 * forged payload, or untrusted signing key).
 */
export declare class LicenseSignatureError extends LicenseError {
  constructor(message: string, details?: Record<string, unknown>);
}

/**
 * Thrown when AES-256-GCM authentication/decryption, decompression, trailing
 * padding boundary checks, or JSON payload parsing fails.
 */
export declare class LicenseDecryptionError extends LicenseError {
  constructor(message: string, details?: Record<string, unknown>);
}

/**
 * Thrown when signed metadata constraints (`product`, `customer`, `plan`,
 * `requiredFeatures`, `machineId`, `licenseId`) fail or the license has been
 * revoked via `revokedLicenseIds`.
 */
export declare class LicenseMetadataError extends LicenseError {
  constructor(message: string, details?: Record<string, unknown>);
}

/**
 * Thrown when system clock rollback is detected (current clock precedes
 * `issuedAt` beyond `clockToleranceMs` or jumps backward during monitoring).
 */
export declare class LicenseClockError extends LicenseError {
  constructor(message: string, details?: Record<string, unknown>);
}

/**
 * Thrown by `dcrypt()` when `checkExpiry: true` is enabled and the license
 * expiration timestamp has passed.
 */
export declare class LicenseExpiredError extends LicenseError {
  constructor(message: string, details?: Record<string, unknown>);
}
