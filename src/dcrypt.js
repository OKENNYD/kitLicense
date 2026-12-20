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
  unpackV2Envelope,
  decodeV2Body,
  decodeV2BodyAsync,
} = require('./crypto/envelope');
const { parseNumericLicense } = require('./utils/parser');
const {
  assertAllowedOptionKeys,
  validateOptionalBoolean,
  resolveOptionalEncryptionKeyWithSource,
  validateLength,
  validateMaxPayloadBytes,
  validateClockTolerance,
  validateVerificationConstraints,
  assertVerificationConstraintsMatch,
  resolveNow,
} = require('./utils/validation');
const { mergeWithConfig, getDefaultConfig } = require('./config');
const {
  LicenseValidationError,
  LicenseKeyError,
  LicenseFormatError,
  LicenseVersionError,
  LicenseClockError,
  LicenseExpiredError,
} = require('./errors');

const DCRYPT_ALLOWED_OPTIONS = new Set([
  'encryptionKey',
  'publicKey',
  'publicKeys',
  'secret',
  'salt',
  'checkExpiry',
  'now',
  'clockToleranceMs',
  'length',
  'strictLength',
  'maxPayloadBytes',
  'allowLegacyV1',
  'licenseId',
  'revokedLicenseIds',
]);

/**
 * Shared upfront validation and envelope authentication for `dcrypt()` and `dcryptAsync()`.
 *
 * - For **encrypted v2** licenses: verifies Ed25519 signature first whenever `publicKey`
 *   (or `publicKeys`) is provided or configured; also supports direct decryption with
 *   `{ encryptionKey }` alone (authenticated via AES-256-GCM ciphertext + header AAD).
 * - For **signed-only (unencrypted) v2** licenses: requires `publicKey` (or `publicKeys`).
 * - For **legacy v1** licenses: requires `secret`.
 */
function prepareDcrypt(key, options, baseConfig) {
  const opts = mergeWithConfig(baseConfig, options, DCRYPT_ALLOWED_OPTIONS);
  assertAllowedOptionKeys(opts, DCRYPT_ALLOWED_OPTIONS, 'dcrypt()');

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
  const constraints = validateVerificationConstraints(opts);

  if (encryptionKeySource === 'encryptionKey') {
    validateV2EncryptionKey(encryptionKey);
  }

  if (verificationKeys.entries.length === 0 && encryptionKey === null) {
    throw new LicenseValidationError(
      'At least one credential ("encryptionKey", "publicKey"/"publicKeys", or legacy "secret") must be provided or configured via configure().'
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
    let unpacked;

    if (verificationKeys.entries.length > 0) {
      // Verify Ed25519 signature FIRST before parsing whenever a public key is available
      unpacked = verifyAndUnpackV2Envelope(envelope, verificationKeys);
    } else {
      // No publicKey supplied: only allowed for encrypted v2 licenses (AES-256-GCM authenticates header AAD + body)
      unpacked = unpackV2Envelope(envelope);
      if (!unpacked.isEncrypted) {
        throw new LicenseKeyError(
          'This v2 license is not encrypted; provide "publicKey" (or "publicKeys") to authenticate and recover its data.'
        );
      }
    }

    assertVerificationConstraintsMatch(unpacked, constraints);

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
        'This v2 license payload is encrypted; provide "encryptionKey" (or configure it via configure()) to decrypt it.'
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

    assertVerificationConstraintsMatch({ licenseId: null }, constraints);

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

function dcryptWithConfig(key, options, baseConfig) {
  const prepared = prepareDcrypt(key, options, baseConfig);
  if (prepared.version === FORMAT_VERSION_V1) {
    return prepared.data;
  }
  return decodeV2Body(prepared.unpacked, {
    encryptionKey: prepared.encryptionKey,
    salt: prepared.salt,
    maxPayloadBytes: prepared.maxPayloadBytes,
  });
}

async function dcryptAsyncWithConfig(key, options, baseConfig) {
  const prepared = prepareDcrypt(key, options, baseConfig);
  if (prepared.version === FORMAT_VERSION_V1) {
    return prepared.data;
  }
  return decodeV2BodyAsync(prepared.unpacked, {
    encryptionKey: prepared.encryptionKey,
    salt: prepared.salt,
    maxPayloadBytes: prepared.maxPayloadBytes,
  });
}

/**
 * Synchronously decrypt and recover the original JSON payload object.
 *
 * @param {string} key
 * @param {object} [options]
 * @returns {object}
 */
function dcrypt(key, options) {
  return dcryptWithConfig(key, options, getDefaultConfig());
}

/**
 * Asynchronously decrypt (using non-blocking scrypt) and recover the original JSON payload object.
 *
 * @param {string} key
 * @param {object} [options]
 * @returns {Promise<object>}
 */
async function dcryptAsync(key, options) {
  return dcryptAsyncWithConfig(key, options, getDefaultConfig());
}

module.exports = {
  DCRYPT_ALLOWED_OPTIONS,
  dcrypt,
  dcryptAsync,
  dcryptWithConfig,
  dcryptAsyncWithConfig,
};
