'use strict';

const { decryptPayload } = require('./crypto/decrypt');
const {
  normalizeVerificationKeys,
  validateSalt,
  validateV2EncryptionKey,
} = require('./crypto/keys');
const {
  FORMAT_VERSION_V1,
  FORMAT_VERSION_V2,
  verifyAndUnpackV2Envelope,
  decodeV2Body,
  decodeV2BodyAsync,
} = require('./crypto/envelope');
const { parseNumericLicense } = require('./utils/parser');
const {
  validateOptionsObject,
  validateOptionalBoolean,
  resolveOptionalEncryptionKeyWithSource,
  validateLength,
  validateMaxPayloadBytes,
  validateClockTolerance,
  validateMetadataConstraints,
  assertMetadataMatches,
  resolveNow,
} = require('./utils/validation');
const {
  LicenseValidationError,
  LicenseKeyError,
  LicenseFormatError,
  LicenseVersionError,
  LicenseClockError,
  LicenseExpiredError,
} = require('./errors');

/**
 * Shared upfront validation and envelope verification for `dcrypt()` and `dcryptAsync()`.
 *
 * @param {string} key
 * @param {object} options
 */
function prepareDcrypt(key, options) {
  const opts = validateOptionsObject(options);
  validateSalt(opts.salt);
  const targetLength = validateLength(opts.length);
  const strictLength = validateOptionalBoolean(opts.strictLength, 'strictLength', false);
  const allowLegacyV1 = validateOptionalBoolean(opts.allowLegacyV1, 'allowLegacyV1', true);
  const checkExpiry = validateOptionalBoolean(opts.checkExpiry, 'checkExpiry', false);
  const maxPayloadBytes = validateMaxPayloadBytes(opts.maxPayloadBytes);
  const clockToleranceMs = validateClockTolerance(opts.clockToleranceMs);
  const verificationKeys = normalizeVerificationKeys(opts);
  const { key: encryptionKey, source: encryptionKeySource } =
    resolveOptionalEncryptionKeyWithSource(opts);
  const constraints = validateMetadataConstraints(opts);

  if (encryptionKeySource === 'encryptionKey') {
    validateV2EncryptionKey(encryptionKey);
  }

  if (verificationKeys.entries.length === 0 && encryptionKey === null) {
    throw new LicenseValidationError(
      'At least one credential ("publicKey", "publicKeys", or "secret"/"encryptionKey") must be provided.'
    );
  }

  const { envelope, digitLength } = parseNumericLicense(key, {
    maxPayloadBytes,
    expectedLength: targetLength,
  });

  if (strictLength && targetLength !== null && digitLength !== targetLength) {
    throw new LicenseFormatError(
      `License key length mismatch: expected ${targetLength} digits, received ${digitLength}.`,
      { expectedLength: targetLength, actualLength: digitLength }
    );
  }

  const version = envelope.readUInt8(0);

  if (version === FORMAT_VERSION_V2) {
    if (verificationKeys.entries.length === 0) {
      throw new LicenseKeyError(
        'Cannot authenticate a v2 signed license without "publicKey" or "publicKeys".'
      );
    }

    const unpacked = verifyAndUnpackV2Envelope(envelope, verificationKeys);
    assertMetadataMatches(unpacked, constraints);

    if (checkExpiry) {
      const nowMs = resolveNow(opts.now);
      if (nowMs < unpacked.issuedAtMs - clockToleranceMs) {
        throw new LicenseClockError(
          'System clock appears to be set before the license issuance timestamp.',
          { nowMs, issuedAtMs: unpacked.issuedAtMs, clockToleranceMs }
        );
      }
      if (unpacked.expiryMs !== null && nowMs >= unpacked.expiryMs) {
        throw new LicenseExpiredError('License has expired.', {
          expiry: new Date(unpacked.expiryMs).toISOString(),
          expiresAt: unpacked.expiryMs,
        });
      }
    }

    if (unpacked.isEncrypted && encryptionKey === null) {
      throw new LicenseKeyError(
        'This v2 license payload is encrypted; provide "encryptionKey" or "secret" alongside "publicKey" to decrypt it.'
      );
    }

    return {
      version: FORMAT_VERSION_V2,
      unpacked,
      encryptionKey,
      salt: opts.salt,
      maxPayloadBytes,
    };
  }

  if (version === FORMAT_VERSION_V1) {
    if (!allowLegacyV1) {
      throw new LicenseVersionError(
        'Legacy v1 licenses are disabled by configuration. Re-issue this license in v2 format signed with Ed25519.',
        { version: FORMAT_VERSION_V1 }
      );
    }

    if (encryptionKey === null) {
      throw new LicenseVersionError(
        'Cannot decrypt a legacy v1 symmetric license without "secret".',
        { version: FORMAT_VERSION_V1 }
      );
    }

    const { data, expiryMs } = decryptPayload(envelope, encryptionKey, {
      salt: opts.salt,
      maxPayloadBytes,
    });

    assertMetadataMatches({ licenseId: null, metadata: null }, constraints);

    if (checkExpiry && expiryMs !== null) {
      const nowMs = resolveNow(opts.now);
      if (nowMs >= expiryMs) {
        throw new LicenseExpiredError('License has expired.', {
          expiry: new Date(expiryMs).toISOString(),
          expiresAt: expiryMs,
        });
      }
    }

    return { version: FORMAT_VERSION_V1, data };
  }

  throw new LicenseVersionError(`Unsupported license format version: ${version}.`, {
    version,
  });
}

/**
 * Synchronously authenticate, optionally decrypt, and recover the original JSON payload object.
 *
 * @param {string} key
 * @param {object} options
 * @returns {object}
 */
function dcrypt(key, options) {
  const prepared = prepareDcrypt(key, options);
  if (prepared.version === FORMAT_VERSION_V1) {
    return prepared.data;
  }
  return decodeV2Body(prepared.unpacked, {
    encryptionKey: prepared.encryptionKey,
    salt: prepared.salt,
    maxPayloadBytes: prepared.maxPayloadBytes,
  });
}

/**
 * Asynchronously authenticate, optionally decrypt (using non-blocking scrypt), and recover
 * the original JSON payload object.
 *
 * @param {string} key
 * @param {object} options
 * @returns {Promise<object>}
 */
async function dcryptAsync(key, options) {
  const prepared = prepareDcrypt(key, options);
  if (prepared.version === FORMAT_VERSION_V1) {
    return prepared.data;
  }
  return decodeV2BodyAsync(prepared.unpacked, {
    encryptionKey: prepared.encryptionKey,
    salt: prepared.salt,
    maxPayloadBytes: prepared.maxPayloadBytes,
  });
}

module.exports = {
  dcrypt,
  dcryptAsync,
};
