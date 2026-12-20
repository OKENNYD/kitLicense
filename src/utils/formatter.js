'use strict';

const SENTINEL_BYTE = 0x01;
const GROUP_SIZE = 4;
const LOG10_256 = Math.log10(256);
const LOG10_2 = Math.log10(2);

/**
 * Compute the exact maximum number of decimal digits needed to encode a
 * sentinel-prefixed buffer of `byteCount` bytes.
 *
 * Because we prepend 0x01, the integer is in [256^B, 2 * 256^B - 1].
 *
 * @param {number} byteCount
 * @returns {number}
 */
function maxDigitsForBytes(byteCount) {
  const maxVal = (2n << BigInt(byteCount * 8)) - 1n;
  return maxVal.toString(10).length;
}

/**
 * Compute the largest envelope byte count `B` whose sentinel-prefixed integer
 * ALWAYS fits inside `targetDigits` decimal digits (2 * 256^B - 1 < 10^targetDigits).
 *
 * Guarantees that the resulting unpadded base-10 string has length in
 * [targetDigits - 2, targetDigits], so rounding up to a multiple of 4 always
 * equals `targetDigits` exactly.
 *
 * @param {number} targetDigits Positive multiple of 4
 * @returns {number}
 */
function maxBytesForDigits(targetDigits) {
  const limit = 10n ** BigInt(targetDigits);
  let bytes = Math.max(0, Math.floor((targetDigits - LOG10_2) / LOG10_256));

  // Refine with exact BigInt arithmetic
  while ((2n << BigInt((bytes + 1) * 8)) - 1n < limit) {
    bytes += 1;
  }
  while (bytes > 0 && (2n << BigInt(bytes * 8)) - 1n >= limit) {
    bytes -= 1;
  }

  return bytes;
}

/**
 * Calculate the required multiple-of-4 digit length for a given envelope byte size.
 *
 * @param {number} byteCount
 * @returns {number}
 */
function requiredDigitLength(byteCount) {
  return Math.ceil(maxDigitsForBytes(byteCount) / GROUP_SIZE) * GROUP_SIZE;
}

/**
 * Group a numeric digit string into 4-digit hyphen-separated blocks.
 *
 * @param {string} digits
 * @returns {string}
 */
function formatDigitGroups(digits) {
  const groups = [];
  for (let i = 0; i < digits.length; i += GROUP_SIZE) {
    groups.push(digits.slice(i, i + GROUP_SIZE));
  }
  return groups.join('-');
}

/**
 * Encode a binary envelope Buffer into a canonical numeric license string
 * formatted as 4-digit groups separated by hyphens.
 *
 * Prepends a 0x01 sentinel byte so leading 0x00 bytes in the envelope are
 * preserved losslessly during BigInt conversion.
 *
 * @param {Buffer} envelope
 * @returns {string}
 */
function encodeNumericLicense(envelope) {
  const prefixed = Buffer.concat([Buffer.from([SENTINEL_BYTE]), envelope]);
  const numericValue = BigInt('0x' + prefixed.toString('hex'));
  const rawDigits = numericValue.toString(10);
  const paddedLength = Math.ceil(rawDigits.length / GROUP_SIZE) * GROUP_SIZE;
  const paddedDigits = rawDigits.padStart(paddedLength, '0');
  return formatDigitGroups(paddedDigits);
}

module.exports = {
  SENTINEL_BYTE,
  GROUP_SIZE,
  maxDigitsForBytes,
  maxBytesForDigits,
  requiredDigitLength,
  formatDigitGroups,
  encodeNumericLicense,
};
