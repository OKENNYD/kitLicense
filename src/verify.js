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
  LicenseFormatError,
  LicenseVersionError,
  LicenseSignatureError,
  LicenseDecryptionError,
  LicenseMetadataError,
  LicenseClockError,
  LicenseExpiredError,
} = require('./errors');

const VERIFY_ALLOWED_OPTIONS = new Set([
  'publicKey',
  'publicKeys',
  'encryptionKey',
  'secret',
  'salt',
  'length',
  'strictLength',
  'maxPayloadBytes',
  'clockToleranceMs',
  'now',
  'allowLegacyV1',
  'licenseId',
  'revokedLicenseIds',
]);

function isLicenseDefectError(err) {
  return (
    err instanceof LicenseFormatError ||
    err instanceof LicenseVersionError ||
    err instanceof LicenseSignatureError ||
    err instanceof LicenseDecryptionError ||
    err instanceof LicenseMetadataError ||
    err instanceof LicenseClockError ||
    err instanceof LicenseExpiredError
  );
}

/**
 * Validate all verification configuration upfront before touching the license key.
 */
function prepareVerificationOptions(options, baseConfig) {
  const opts = mergeWithConfig(baseConfig, options, VERIFY_ALLOWED_OPTIONS);
  assertAllowedOptionKeys(opts, VERIFY_ALLOWED_OPTIONS, 'verify()');

  validateSalt(opts.salt);
  const targetLength = validateLength(opts.length);
  const strictLength = validateOptionalBoolean(opts.strictLength, 'strictLength', false);
  const allowLegacyV1 = validateOptionalBoolean(opts.allowLegacyV1, 'allowLegacyV1', true);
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
      'A verification public key is required. Pass "publicKey" (or "publicKeys") or configure defaults via configure().'
    );
  }

  const nowMs = resolveNow(opts.now);

  return {
    opts,
    targetLength,
    strictLength,
    allowLegacyV1,
    maxPayloadBytes,
    clockToleranceMs,
    verificationKeys,
    encryptionKey,
    constraints,
    nowMs,
  };
}

function buildInvalidResult(err, detectedVersion) {
  return {
    valid: false,
    status: 'invalid',
    version: detectedVersion,
    expired: false,
    encrypted: false,
    licenseId: null,
    issuedAt: null,
    issuedAtMs: null,
    expiry: null,
    expiresAt: null,
    remainingMs: null,
    metadata: null,
    data: null,
    reason: err.message,
    errorCode: err.code,
  };
}

function buildV2Result(unpacked, data, nowMs) {
  const issuedAtIso = new Date(unpacked.issuedAtMs).toISOString();
  const expiryIso =
    unpacked.expiryMs !== null ? new Date(unpacked.expiryMs).toISOString() : null;

  if (unpacked.expiryMs !== null && nowMs >= unpacked.expiryMs) {
    return {
      valid: false,
      status: 'expired',
      version: FORMAT_VERSION_V2,
      expired: true,
      encrypted: unpacked.isEncrypted,
      licenseId: unpacked.licenseId,
      issuedAt: issuedAtIso,
      issuedAtMs: unpacked.issuedAtMs,
      expiry: expiryIso,
      expiresAt: unpacked.expiryMs,
      remainingMs: 0,
      metadata: unpacked.metadata,
      data,
      reason: 'License has expired.',
    };
  }

  return {
    valid: true,
    status: 'valid',
    version: FORMAT_VERSION_V2,
    expired: false,
    encrypted: unpacked.isEncrypted,
    licenseId: unpacked.licenseId,
    issuedAt: issuedAtIso,
    issuedAtMs: unpacked.issuedAtMs,
    expiry: expiryIso,
    expiresAt: unpacked.expiryMs,
    remainingMs: unpacked.expiryMs !== null ? unpacked.expiryMs - nowMs : null,
    metadata: unpacked.metadata,
    data,
    reason: null,
  };
}

function buildV1Result(data, expiryMs, nowMs) {
  const expiryIso = expiryMs !== null ? new Date(expiryMs).toISOString() : null;

  if (expiryMs !== null && nowMs >= expiryMs) {
    return {
      valid: false,
      status: 'expired',
      version: FORMAT_VERSION_V1,
      expired: true,
      encrypted: true,
      licenseId: null,
      issuedAt: null,
      issuedAtMs: null,
      expiry: expiryIso,
      expiresAt: expiryMs,
      remainingMs: 0,
      metadata: null,
      data,
      reason: 'License has expired.',
    };
  }

  return {
    valid: true,
    status: 'valid',
    version: FORMAT_VERSION_V1,
    expired: false,
    encrypted: true,
    licenseId: null,
    issuedAt: null,
    issuedAtMs: null,
    expiry: expiryIso,
    expiresAt: expiryMs,
    remainingMs: expiryMs !== null ? expiryMs - nowMs : null,
    metadata: null,
    data,
    reason: null,
  };
}

/**
 * Internal verification supporting custom baseConfig and instance-scoped keyCache.
 */
function verifyInternal(key, options, keyCache, baseConfig = getDefaultConfig()) {
  const ctx = prepareVerificationOptions(options, baseConfig);
  let detectedVersion = null;

  try {
    const { envelope, digitLength } = parseNumericLicense(key, {
      maxPayloadBytes: ctx.maxPayloadBytes,
      expectedLength: ctx.targetLength,
    });

    if (ctx.strictLength && ctx.targetLength !== null && digitLength !== ctx.targetLength) {
      throw new LicenseFormatError(
        `License key length mismatch: expected ${ctx.targetLength} digits, received ${digitLength}.`,
        { expectedLength: ctx.targetLength, actualLength: digitLength }
      );
    }

    const version = envelope.readUInt8(0);
    if (version === FORMAT_VERSION_V1 || version === FORMAT_VERSION_V2) {
      detectedVersion = version;
    }

    if (version === FORMAT_VERSION_V2) {
      if (ctx.verificationKeys.entries.length === 0) {
        throw new LicenseVersionError(
          'Cannot verify a v2 signed license without "publicKey" or "publicKeys".',
          { version: FORMAT_VERSION_V2 }
        );
      }

      const unpacked = verifyAndUnpackV2Envelope(envelope, ctx.verificationKeys);
      assertVerificationConstraintsMatch(unpacked, ctx.constraints);

      if (ctx.nowMs < unpacked.issuedAtMs - ctx.clockToleranceMs) {
        throw new LicenseClockError(
          'System clock appears to be set before the license issuance timestamp.',
          {
            nowMs: ctx.nowMs,
            issuedAtMs: unpacked.issuedAtMs,
            clockToleranceMs: ctx.clockToleranceMs,
          }
        );
      }

      let data = null;
      if (!unpacked.isEncrypted) {
        data = decodeV2Body(unpacked, { maxPayloadBytes: ctx.maxPayloadBytes });
      } else if (ctx.encryptionKey !== null) {
        data = decodeV2Body(unpacked, {
          encryptionKey: ctx.encryptionKey,
          salt: ctx.opts.salt,
          maxPayloadBytes: ctx.maxPayloadBytes,
          keyCache,
        });
      }

      return buildV2Result(unpacked, data, ctx.nowMs);
    }

    if (version === FORMAT_VERSION_V1) {
      if (!ctx.allowLegacyV1) {
        throw new LicenseVersionError(
          'Legacy v1 licenses are disabled by configuration. Re-issue this license in v2 format signed with Ed25519.',
          { version: FORMAT_VERSION_V1 }
        );
      }

      if (ctx.encryptionKey === null) {
        throw new LicenseVersionError(
          'Cannot verify a legacy v1 symmetric license without "secret". Provide "secret" or migrate the license to v2.',
          { version: FORMAT_VERSION_V1 }
        );
      }

      const { data, expiryMs } = decryptPayload(envelope, ctx.encryptionKey, {
        salt: ctx.opts.salt,
        maxPayloadBytes: ctx.maxPayloadBytes,
      });

      assertVerificationConstraintsMatch({ licenseId: null }, ctx.constraints);
      return buildV1Result(data, expiryMs, ctx.nowMs);
    }

    throw new LicenseVersionError(`Unsupported license format version: ${version}.`, {
      version,
    });
  } catch (err) {
    if (isLicenseDefectError(err)) {
      return buildInvalidResult(err, detectedVersion);
    }
    throw err;
  }
}

async function verifyAsyncWithConfig(key, options, baseConfig) {
  const ctx = prepareVerificationOptions(options, baseConfig);
  let detectedVersion = null;

  try {
    const { envelope, digitLength } = parseNumericLicense(key, {
      maxPayloadBytes: ctx.maxPayloadBytes,
      expectedLength: ctx.targetLength,
    });

    if (ctx.strictLength && ctx.targetLength !== null && digitLength !== ctx.targetLength) {
      throw new LicenseFormatError(
        `License key length mismatch: expected ${ctx.targetLength} digits, received ${digitLength}.`,
        { expectedLength: ctx.targetLength, actualLength: digitLength }
      );
    }

    const version = envelope.readUInt8(0);
    if (version === FORMAT_VERSION_V1 || version === FORMAT_VERSION_V2) {
      detectedVersion = version;
    }

    if (version === FORMAT_VERSION_V2) {
      if (ctx.verificationKeys.entries.length === 0) {
        throw new LicenseVersionError(
          'Cannot verify a v2 signed license without "publicKey" or "publicKeys".',
          { version: FORMAT_VERSION_V2 }
        );
      }

      const unpacked = verifyAndUnpackV2Envelope(envelope, ctx.verificationKeys);
      assertVerificationConstraintsMatch(unpacked, ctx.constraints);

      if (ctx.nowMs < unpacked.issuedAtMs - ctx.clockToleranceMs) {
        throw new LicenseClockError(
          'System clock appears to be set before the license issuance timestamp.',
          {
            nowMs: ctx.nowMs,
            issuedAtMs: unpacked.issuedAtMs,
            clockToleranceMs: ctx.clockToleranceMs,
          }
        );
      }

      let data = null;
      if (!unpacked.isEncrypted) {
        data = await decodeV2BodyAsync(unpacked, { maxPayloadBytes: ctx.maxPayloadBytes });
      } else if (ctx.encryptionKey !== null) {
        data = await decodeV2BodyAsync(unpacked, {
          encryptionKey: ctx.encryptionKey,
          salt: ctx.opts.salt,
          maxPayloadBytes: ctx.maxPayloadBytes,
        });
      }

      return buildV2Result(unpacked, data, ctx.nowMs);
    }

    if (version === FORMAT_VERSION_V1) {
      if (!ctx.allowLegacyV1) {
        throw new LicenseVersionError(
          'Legacy v1 licenses are disabled by configuration. Re-issue this license in v2 format signed with Ed25519.',
          { version: FORMAT_VERSION_V1 }
        );
      }

      if (ctx.encryptionKey === null) {
        throw new LicenseVersionError(
          'Cannot verify a legacy v1 symmetric license without "secret". Provide "secret" or migrate the license to v2.',
          { version: FORMAT_VERSION_V1 }
        );
      }

      const { data, expiryMs } = decryptPayload(envelope, ctx.encryptionKey, {
        salt: ctx.opts.salt,
        maxPayloadBytes: ctx.maxPayloadBytes,
      });

      assertVerificationConstraintsMatch({ licenseId: null }, ctx.constraints);
      return buildV1Result(data, expiryMs, ctx.nowMs);
    }

    throw new LicenseVersionError(`Unsupported license format version: ${version}.`, {
      version,
    });
  } catch (err) {
    if (isLicenseDefectError(err)) {
      return buildInvalidResult(err, detectedVersion);
    }
    throw err;
  }
}

/**
 * Synchronously verify a numeric license key.
 * Uses `options.publicKey` (or configured defaults from `configure()`).
 *
 * @param {string} key
 * @param {object} [options]
 */
function verify(key, options) {
  return verifyInternal(key, options, undefined, getDefaultConfig());
}

/**
 * Asynchronously verify a numeric license key using non-blocking scrypt when
 * decrypting passphrase-encrypted v2 payloads.
 *
 * @param {string} key
 * @param {object} [options]
 * @returns {Promise<object>}
 */
async function verifyAsync(key, options) {
  return verifyAsyncWithConfig(key, options, getDefaultConfig());
}

module.exports = {
  VERIFY_ALLOWED_OPTIONS,
  verify,
  verifyAsync,
  verifyInternal,
  verifyAsyncWithConfig,
};
