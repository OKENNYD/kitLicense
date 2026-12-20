'use strict';

const {
  ENVELOPE_OVERHEAD,
  buildPlaintextBase,
  encryptPayload,
} = require('./crypto/encrypt');
const {
  normalizePrivateKey,
  validateSalt,
  validateV2EncryptionKey,
} = require('./crypto/keys');
const {
  ED25519_SIGNATURE_LENGTH,
  buildV2Parts,
  finalizeAndSignV2Envelope,
  finalizeAndSignV2EnvelopeAsync,
} = require('./crypto/envelope');
const {
  maxBytesForDigits,
  requiredDigitLength,
  encodeNumericLicense,
} = require('./utils/formatter');
const {
  validateOptionsObject,
  validateOptionalBoolean,
  validateData,
  resolveOptionalEncryptionKey,
  parseTimestamp,
  parseExpiry,
  validateLength,
  validateMaxPayloadBytes,
  validateLicenseId,
  validateMetadataOptions,
  resolveNow,
} = require('./utils/validation');
const { LicenseValidationError, LicenseLengthError } = require('./errors');

/**
 * Compute padding bytes to satisfy `length` without ever truncating payload bytes.
 *
 * @param {number} minEnvelopeBytes
 * @param {number|null} targetLength
 * @param {boolean} strictLength
 * @returns {number}
 */
function computePaddingBytes(minEnvelopeBytes, targetLength, strictLength) {
  if (targetLength === null) {
    return 0;
  }

  const maxBytes = maxBytesForDigits(targetLength);
  if (minEnvelopeBytes <= maxBytes) {
    return maxBytes - minEnvelopeBytes;
  }

  if (strictLength) {
    const requiredLength = requiredDigitLength(minEnvelopeBytes);
    throw new LicenseLengthError(
      `License payload requires at least ${requiredLength} digits, which exceeds the strict length limit of ${targetLength} digits.`,
      {
        configuredLength: targetLength,
        requiredLength,
      }
    );
  }

  return 0;
}

/**
 * Validate and prepare shared inputs for both `generate()` and `generateAsync()`.
 *
 * @param {object} data
 * @param {object} options
 */
function prepareGeneration(data, options) {
  validateData(data);
  const opts = validateOptionsObject(options);

  validateSalt(opts.salt);
  const expiryMs = parseExpiry(opts.expiry);
  const targetLength = validateLength(opts.length);
  const strictLength = validateOptionalBoolean(opts.strictLength, 'strictLength', false);
  const allowPastExpiry = validateOptionalBoolean(opts.allowPastExpiry, 'allowPastExpiry', true);
  const maxPayloadBytes = validateMaxPayloadBytes(opts.maxPayloadBytes);
  const encryptionKey = resolveOptionalEncryptionKey(opts);
  const hasPrivateKey = opts.privateKey !== undefined && opts.privateKey !== null;

  if (opts.version !== undefined && opts.version !== 1 && opts.version !== 2) {
    throw new LicenseValidationError('Option "version" must be 1 or 2.');
  }

  if (!allowPastExpiry && expiryMs !== null) {
    const nowMs = resolveNow(opts.now);
    if (expiryMs <= nowMs) {
      throw new LicenseValidationError(
        'Option "expiry" must be in the future when "allowPastExpiry" is false.',
        { expiry: new Date(expiryMs).toISOString(), now: new Date(nowMs).toISOString() }
      );
    }
  }

  const useV2 = opts.version === 2 || (opts.version === undefined && hasPrivateKey);

  if (useV2) {
    const privateKeyObj = normalizePrivateKey(opts.privateKey);
    if (encryptionKey !== null) {
      validateV2EncryptionKey(encryptionKey);
    }

    const licenseId = validateLicenseId(opts.licenseId);
    const issuedAtMs =
      opts.issuedAt !== undefined && opts.issuedAt !== null
        ? parseTimestamp(opts.issuedAt, 'issuedAt')
        : resolveNow(opts.now);

    if (issuedAtMs < 0) {
      throw new LicenseValidationError('Option "issuedAt" must not be negative.');
    }

    if (expiryMs !== null) {
      if (expiryMs < 0) {
        throw new LicenseValidationError('Option "expiry" must not be negative for v2 licenses.');
      }
      if (expiryMs < issuedAtMs) {
        throw new LicenseValidationError(
          'Option "expiry" must not be earlier than "issuedAt".',
          {
            issuedAt: new Date(issuedAtMs).toISOString(),
            expiry: new Date(expiryMs).toISOString(),
          }
        );
      }
    }

    const metadata = validateMetadataOptions(opts);
    const parts = buildV2Parts({
      data,
      licenseId,
      issuedAtMs,
      expiryMs,
      metadata,
      encryptionKey,
      salt: opts.salt,
      maxPayloadBytes,
    });

    const minEnvelopeBytes =
      parts.header.length + 4 + parts.estimatedBodyLen + 2 + ED25519_SIGNATURE_LENGTH;
    const paddingBytes = computePaddingBytes(minEnvelopeBytes, targetLength, strictLength);

    return { useV2: true, parts, privateKeyObj, paddingBytes };
  }

  // Legacy v1 path
  if (hasPrivateKey) {
    throw new LicenseValidationError(
      'Version 1 licenses do not support "privateKey". Use version 2 (default with privateKey) for Ed25519 signatures.'
    );
  }

  if (encryptionKey === null) {
    throw new LicenseValidationError(
      'Either "privateKey" (for v2 Ed25519 signed licenses) or "secret" (for legacy v1 licenses) is required.'
    );
  }

  const hasV2OnlyFields =
    opts.licenseId !== undefined ||
    opts.issuedAt !== undefined ||
    opts.product !== undefined ||
    opts.customer !== undefined ||
    opts.plan !== undefined ||
    opts.features !== undefined ||
    opts.machineId !== undefined ||
    opts.keyId !== undefined;

  if (hasV2OnlyFields) {
    throw new LicenseValidationError(
      'Options "licenseId", "issuedAt", "product", "customer", "plan", "features", "machineId", and "keyId" require a v2 signed license (provide options.privateKey).'
    );
  }

  const plaintextBase = buildPlaintextBase(data, expiryMs, maxPayloadBytes);
  const minEnvelopeBytes = ENVELOPE_OVERHEAD + plaintextBase.length;
  const paddingBytes = computePaddingBytes(minEnvelopeBytes, targetLength, strictLength);

  return {
    useV2: false,
    plaintextBase,
    encryptionKey,
    salt: opts.salt,
    paddingBytes,
  };
}

/**
 * Synchronously generate a formatted numeric license key.
 *
 * @param {object} data Plain JSON-compatible object to embed in the license.
 * @param {object} options
 * @returns {string} Hyphen-separated 4-digit numeric license key.
 */
function generate(data, options) {
  const prepared = prepareGeneration(data, options);

  if (prepared.useV2) {
    const envelope = finalizeAndSignV2Envelope(
      prepared.parts,
      prepared.privateKeyObj,
      prepared.paddingBytes
    );
    return encodeNumericLicense(envelope);
  }

  const envelope = encryptPayload(prepared.plaintextBase, prepared.encryptionKey, {
    salt: prepared.salt,
    paddingBytes: prepared.paddingBytes,
  });
  return encodeNumericLicense(envelope);
}

/**
 * Asynchronously generate a formatted numeric license key using non-blocking scrypt
 * when passphrase-based confidential payload encryption is used.
 *
 * @param {object} data Plain JSON-compatible object to embed in the license.
 * @param {object} options
 * @returns {Promise<string>}
 */
async function generateAsync(data, options) {
  const prepared = prepareGeneration(data, options);

  if (prepared.useV2) {
    const envelope = await finalizeAndSignV2EnvelopeAsync(
      prepared.parts,
      prepared.privateKeyObj,
      prepared.paddingBytes
    );
    return encodeNumericLicense(envelope);
  }

  const envelope = encryptPayload(prepared.plaintextBase, prepared.encryptionKey, {
    salt: prepared.salt,
    paddingBytes: prepared.paddingBytes,
  });
  return encodeNumericLicense(envelope);
}

module.exports = {
  generate,
  generateAsync,
};
