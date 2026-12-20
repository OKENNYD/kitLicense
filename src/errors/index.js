'use strict';

/**
 * Base error class for all kit-license errors.
 */
class LicenseError extends Error {
  /**
   * @param {string} message
   * @param {string} [code]
   * @param {object} [details]
   */
  constructor(message, code = 'LICENSE_ERROR', details = undefined) {
    super(message);
    this.name = this.constructor.name;
    this.code = code;
    if (details !== undefined) {
      this.details = details;
    }
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, this.constructor);
    }
  }
}

/**
 * Thrown when input data or options fail validation.
 */
class LicenseValidationError extends LicenseError {
  constructor(message, details, code = 'LICENSE_VALIDATION_ERROR') {
    super(message, code, details);
  }
}

/**
 * Thrown when cryptographic key material is invalid, malformed, or of the wrong type.
 */
class LicenseKeyError extends LicenseValidationError {
  constructor(message, details) {
    super(message, details, 'LICENSE_KEY_ERROR');
  }
}

/**
 * Thrown when a license key does not match the expected numeric group format.
 */
class LicenseFormatError extends LicenseError {
  constructor(message, details) {
    super(message, 'LICENSE_FORMAT_ERROR', details);
  }
}

/**
 * Thrown when the license payload cannot fit within a strictly enforced digit length.
 */
class LicenseLengthError extends LicenseError {
  constructor(message, details) {
    super(message, 'LICENSE_LENGTH_ERROR', details);
  }
}

/**
 * Thrown when a license payload uses an unsupported or disallowed format version.
 */
class LicenseVersionError extends LicenseError {
  constructor(message, details) {
    super(message, 'LICENSE_VERSION_ERROR', details);
  }
}

/**
 * Thrown when Ed25519 digital signature verification fails.
 */
class LicenseSignatureError extends LicenseError {
  constructor(message, details) {
    super(message, 'LICENSE_SIGNATURE_ERROR', details);
  }
}

/**
 * Thrown when decryption or GCM authentication fails (tampered key or wrong secret).
 */
class LicenseDecryptionError extends LicenseError {
  constructor(message, details) {
    super(message, 'LICENSE_DECRYPTION_ERROR', details);
  }
}

/**
 * Thrown when license metadata (product, customer, plan, features, licenseId) fails validation.
 */
class LicenseMetadataError extends LicenseError {
  constructor(message, details) {
    super(message, 'LICENSE_METADATA_ERROR', details);
  }
}

/**
 * Thrown when system clock rollback or invalid clock skew is detected.
 */
class LicenseClockError extends LicenseError {
  constructor(message, details) {
    super(message, 'LICENSE_CLOCK_ERROR', details);
  }
}

/**
 * Thrown when a license has passed its expiration timestamp.
 */
class LicenseExpiredError extends LicenseError {
  constructor(message, details) {
    super(message, 'LICENSE_EXPIRED_ERROR', details);
  }
}

module.exports = {
  LicenseError,
  LicenseValidationError,
  LicenseKeyError,
  LicenseFormatError,
  LicenseLengthError,
  LicenseVersionError,
  LicenseSignatureError,
  LicenseDecryptionError,
  LicenseMetadataError,
  LicenseClockError,
  LicenseExpiredError,
};
