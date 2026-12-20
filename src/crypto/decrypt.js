'use strict';

const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { deriveKey } = require('./keys');
const {
  FORMAT_VERSION,
  IV_LENGTH,
  AUTH_TAG_LENGTH,
  ENVELOPE_OVERHEAD,
  FLAG_COMPRESSED,
  FLAG_HAS_EXPIRY,
} = require('./encrypt');
const { LicenseDecryptionError, LicenseVersionError } = require('../errors');
const { DEFAULT_MAX_PAYLOAD_BYTES } = require('../utils/validation');

const MIN_PLAINTEXT_BYTES = 1 + 4; // flags (1) + dataLen (4)
const MAX_DATE_MS_BIGINT = 8640000000000000n;
const MIN_DATE_MS_BIGINT = -8640000000000000n;
const utf8FatalDecoder = new TextDecoder('utf-8', { fatal: true });

/**
 * Decrypt and authenticate a legacy v1 binary license envelope with AES-256-GCM.
 *
 * @param {Buffer} envelope
 * @param {string|Buffer} secret
 * @param {object} [opts]
 * @param {string|Buffer} [opts.salt]
 * @param {number} [opts.maxPayloadBytes]
 * @returns {{ data: object, expiryMs: number|null }}
 */
function decryptPayload(envelope, secret, opts = {}) {
  if (!Buffer.isBuffer(envelope) || envelope.length < ENVELOPE_OVERHEAD + MIN_PLAINTEXT_BYTES) {
    throw new LicenseDecryptionError('Encrypted license payload is truncated or malformed.');
  }

  const version = envelope.readUInt8(0);
  if (version !== FORMAT_VERSION) {
    throw new LicenseVersionError(`Unsupported license format version: ${version}.`, { version });
  }

  const maxPayloadBytes = opts.maxPayloadBytes || DEFAULT_MAX_PAYLOAD_BYTES;

  const key = deriveKey(secret, opts.salt);
  const versionBuf = envelope.subarray(0, 1);
  const iv = envelope.subarray(1, 1 + IV_LENGTH);
  const authTag = envelope.subarray(1 + IV_LENGTH, ENVELOPE_OVERHEAD);
  const ciphertext = envelope.subarray(ENVELOPE_OVERHEAD);

  let plaintext;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, {
      authTagLength: AUTH_TAG_LENGTH,
    });
    decipher.setAAD(versionBuf);
    decipher.setAuthTag(authTag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new LicenseDecryptionError(
      'License authentication failed: the key is invalid, tampered with, or the secret is incorrect.'
    );
  } finally {
    key.fill(0);
  }

  return parsePlaintext(plaintext, maxPayloadBytes);
}

/**
 * Parse decrypted v1 binary plaintext back into `{ data, expiryMs }` with strict
 * UTF-8, timestamp range, root-object, and payload boundary validation.
 *
 * @param {Buffer} plaintext
 * @param {number} [maxPayloadBytes]
 * @returns {{ data: object, expiryMs: number|null }}
 */
function parsePlaintext(plaintext, maxPayloadBytes = DEFAULT_MAX_PAYLOAD_BYTES) {
  if (plaintext.length < MIN_PLAINTEXT_BYTES) {
    throw new LicenseDecryptionError('Decrypted license payload is corrupted.');
  }

  let offset = 0;
  const flags = plaintext.readUInt8(offset);
  offset += 1;

  if ((flags & ~(FLAG_COMPRESSED | FLAG_HAS_EXPIRY)) !== 0) {
    throw new LicenseDecryptionError('Decrypted license payload contains unsupported flags.');
  }

  const isCompressed = (flags & FLAG_COMPRESSED) !== 0;
  const hasExpiry = (flags & FLAG_HAS_EXPIRY) !== 0;

  let expiryMs = null;
  if (hasExpiry) {
    if (offset + 8 > plaintext.length) {
      throw new LicenseDecryptionError('Decrypted license payload is missing expiry metadata.');
    }
    const rawExpiry = plaintext.readBigInt64BE(offset);
    if (rawExpiry < MIN_DATE_MS_BIGINT || rawExpiry > MAX_DATE_MS_BIGINT) {
      throw new LicenseDecryptionError(
        'Decrypted legacy v1 license expiry timestamp is outside the valid Date range.'
      );
    }
    expiryMs = Number(rawExpiry);
    if (!Number.isSafeInteger(expiryMs) || Number.isNaN(new Date(expiryMs).getTime())) {
      throw new LicenseDecryptionError('Decrypted legacy v1 license expiry timestamp is invalid.');
    }
    offset += 8;
  }

  if (offset + 4 > plaintext.length) {
    throw new LicenseDecryptionError('Decrypted license payload is missing length header.');
  }
  const dataLen = plaintext.readUInt32BE(offset);
  offset += 4;

  if (dataLen === 0 || offset + dataLen > plaintext.length) {
    throw new LicenseDecryptionError('Decrypted license payload length is out of bounds.');
  }

  // v1 intentionally supports random AES-GCM authenticated trailing padding for target length,
  // bounded by maxPayloadBytes.
  const trailingPaddingBytes = plaintext.length - (offset + dataLen);
  if (trailingPaddingBytes > maxPayloadBytes) {
    throw new LicenseDecryptionError('Decrypted license trailing padding exceeds allowed bounds.');
  }

  const rawBytes = plaintext.subarray(offset, offset + dataLen);

  let jsonBytes = rawBytes;
  if (isCompressed) {
    try {
      jsonBytes = zlib.inflateRawSync(rawBytes, { maxOutputLength: maxPayloadBytes });
    } catch {
      throw new LicenseDecryptionError(
        'Failed to decompress decrypted license payload: data is corrupted or exceeds allowed payload size.'
      );
    }
  }

  if (jsonBytes.length > maxPayloadBytes) {
    throw new LicenseDecryptionError(
      `Decrypted license payload (${jsonBytes.length} bytes) exceeds maximum allowed limit (${maxPayloadBytes} bytes).`
    );
  }

  let jsonStr;
  try {
    jsonStr = utf8FatalDecoder.decode(jsonBytes);
  } catch {
    throw new LicenseDecryptionError('Decrypted license payload contains invalid UTF-8 bytes.');
  }

  let data;
  try {
    data = JSON.parse(jsonStr);
  } catch {
    throw new LicenseDecryptionError('Decrypted license payload is not valid JSON.');
  }

  if (typeof data !== 'object' || data === null || Array.isArray(data)) {
    throw new LicenseDecryptionError('Decrypted license payload must be a JSON object.');
  }

  return { data, expiryMs };
}

module.exports = {
  decryptPayload,
  parsePlaintext,
};
