'use strict';

const { SENTINEL_BYTE, GROUP_SIZE } = require('./formatter');
const { DEFAULT_MAX_PAYLOAD_BYTES } = require('./validation');
const { LicenseFormatError } = require('../errors');

const NUMERIC_GROUPS_REGEX = /^\d{4}(-\d{4})*$/;

/**
 * Validate and decode a formatted numeric license key back into its binary envelope.
 *
 * Rejects:
 * - non-string or empty keys
 * - keys exceeding maximum allowed encoded size (prevents BigInt CPU/memory DoS)
 * - non-numeric characters or malformed hyphen grouping
 * - non-canonical leading zero padding (e.g. prepending "0000-")
 * - missing or invalid sentinel byte
 *
 * @param {unknown} key
 * @param {object} [opts]
 * @param {number} [opts.maxPayloadBytes]
 * @param {number|null} [opts.expectedLength]
 * @returns {{ envelope: Buffer, digitLength: number }}
 */
function parseNumericLicense(key, opts = {}) {
  if (typeof key !== 'string' || key.length === 0) {
    throw new LicenseFormatError('License key must be a non-empty string.');
  }

  const maxPayloadBytes = opts.maxPayloadBytes || DEFAULT_MAX_PAYLOAD_BYTES;
  // Upper bound for legitimate base-10 digits (2.5 digits/byte + generous overhead for metadata/signature/padding)
  const maxDigits = Math.max(
    Math.ceil((maxPayloadBytes + 16384) * 2.5),
    opts.expectedLength || 0
  );
  // Formatted key includes 1 hyphen per 4 digits
  const maxChars = maxDigits + Math.ceil(maxDigits / GROUP_SIZE);

  if (key.length > maxChars) {
    throw new LicenseFormatError(
      `License key exceeds maximum allowed length (${maxDigits} digits).`,
      { maxDigits }
    );
  }

  if (!NUMERIC_GROUPS_REGEX.test(key)) {
    throw new LicenseFormatError(
      'License key must consist exclusively of 4-digit numeric groups separated by hyphens.'
    );
  }

  const digits = key.replace(/-/g, '');
  const numericValue = BigInt(digits);
  const canonicalDigits = numericValue.toString(10);
  const expectedDigitLength = Math.ceil(canonicalDigits.length / GROUP_SIZE) * GROUP_SIZE;

  if (digits.length !== expectedDigitLength) {
    throw new LicenseFormatError(
      'License key contains invalid leading zeros or non-canonical formatting.'
    );
  }

  let hex = numericValue.toString(16);
  if (hex.length % 2 !== 0) {
    hex = '0' + hex;
  }

  const prefixed = Buffer.from(hex, 'hex');
  if (prefixed.length < 2 || prefixed[0] !== SENTINEL_BYTE) {
    throw new LicenseFormatError('License key does not contain a valid encoded payload.');
  }

  return {
    envelope: prefixed.subarray(1),
    digitLength: digits.length,
  };
}

module.exports = {
  NUMERIC_GROUPS_REGEX,
  parseNumericLicense,
};
