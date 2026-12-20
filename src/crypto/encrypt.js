'use strict';

const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { deriveKey } = require('./keys');
const { LicenseValidationError } = require('../errors');
const { DEFAULT_MAX_PAYLOAD_BYTES } = require('../utils/validation');

const FORMAT_VERSION = 0x01;
const IV_LENGTH = 12; // 96-bit GCM nonce
const AUTH_TAG_LENGTH = 16; // 128-bit GCM auth tag
const ENVELOPE_OVERHEAD = 1 + IV_LENGTH + AUTH_TAG_LENGTH; // 29 bytes

const FLAG_COMPRESSED = 0x01;
const FLAG_HAS_EXPIRY = 0x02;

/**
 * Serialize payload data and optional expiry into a compact binary plaintext buffer.
 *
 * Layout:
 *   [flags: 1 byte]
 *   [expiryMs: 8 bytes BigInt64BE, only if FLAG_HAS_EXPIRY]
 *   [dataLen: 4 bytes UInt32BE]
 *   [dataBytes: dataLen bytes (UTF-8 JSON or deflateRaw)]
 *
 * @param {object} data
 * @param {number|null} expiryMs
 * @returns {Buffer}
 */
function buildPlaintextBase(data, expiryMs, maxPayloadBytes = DEFAULT_MAX_PAYLOAD_BYTES) {
  let jsonStr;
  try {
    jsonStr = JSON.stringify(data);
  } catch (err) {
    throw new LicenseValidationError(`License data could not be serialized to JSON: ${err.message}`);
  }

  if (typeof jsonStr !== 'string') {
    throw new LicenseValidationError('License data must be JSON-serializable.');
  }

  const rawJson = Buffer.from(jsonStr, 'utf8');
  if (rawJson.length > maxPayloadBytes) {
    throw new LicenseValidationError(
      `License payload size (${rawJson.length} bytes) exceeds maximum allowed limit (${maxPayloadBytes} bytes).`,
      { payloadBytes: rawJson.length, maxPayloadBytes }
    );
  }
  let payloadBytes = rawJson;
  let flags = 0;

  // Use raw deflate compression only when it actually reduces payload size
  if (rawJson.length > 24) {
    const compressed = zlib.deflateRawSync(rawJson, { level: zlib.constants.Z_BEST_COMPRESSION });
    if (compressed.length < rawJson.length) {
      payloadBytes = compressed;
      flags |= FLAG_COMPRESSED;
    }
  }

  const hasExpiry = expiryMs !== null && expiryMs !== undefined;
  if (hasExpiry) {
    flags |= FLAG_HAS_EXPIRY;
  }

  const headerSize = 1 + (hasExpiry ? 8 : 0) + 4;
  const result = Buffer.allocUnsafe(headerSize + payloadBytes.length);

  let offset = 0;
  result.writeUInt8(flags, offset);
  offset += 1;

  if (hasExpiry) {
    result.writeBigInt64BE(BigInt(Math.trunc(expiryMs)), offset);
    offset += 8;
  }

  result.writeUInt32BE(payloadBytes.length, offset);
  offset += 4;

  payloadBytes.copy(result, offset);
  return result;
}

/**
 * Encrypt a plaintext buffer using AES-256-GCM and return the binary envelope:
 *   [version: 1 byte] [iv: 12 bytes] [authTag: 16 bytes] [ciphertext: N bytes]
 *
 * @param {Buffer} plaintext
 * @param {string|Buffer} secret
 * @param {object} [opts]
 * @param {string|Buffer} [opts.salt]
 * @param {number} [opts.paddingBytes=0]
 * @returns {Buffer}
 */
function encryptPayload(plaintext, secret, opts = {}) {
  const key = deriveKey(secret, opts.salt);
  const paddingBytes = opts.paddingBytes || 0;

  const fullPlaintext =
    paddingBytes > 0
      ? Buffer.concat([plaintext, crypto.randomBytes(paddingBytes)])
      : plaintext;

  const versionBuf = Buffer.from([FORMAT_VERSION]);
  const iv = crypto.randomBytes(IV_LENGTH);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, {
    authTagLength: AUTH_TAG_LENGTH,
  });
  cipher.setAAD(versionBuf);

  const ciphertext = Buffer.concat([cipher.update(fullPlaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return Buffer.concat([versionBuf, iv, authTag, ciphertext]);
}

module.exports = {
  FORMAT_VERSION,
  IV_LENGTH,
  AUTH_TAG_LENGTH,
  ENVELOPE_OVERHEAD,
  FLAG_COMPRESSED,
  FLAG_HAS_EXPIRY,
  buildPlaintextBase,
  encryptPayload,
};
