'use strict';

const crypto = require('node:crypto');
const zlib = require('node:zlib');
const {
  prepareV2EncryptionKey,
  prepareV2EncryptionKeyAsync,
  resolveV2DecryptionKey,
  resolveV2DecryptionKeyAsync,
  SCRYPT_SALT_LENGTH,
} = require('./keys');
const { signEd25519, ED25519_SIGNATURE_LENGTH } = require('./sign');
const { IV_LENGTH, AUTH_TAG_LENGTH } = require('./encrypt');
const {
  LicenseValidationError,
  LicenseSignatureError,
  LicenseDecryptionError,
  LicenseVersionError,
} = require('../errors');

const FORMAT_VERSION_V1 = 0x01;
const FORMAT_VERSION_V2 = 0x02;
const PAYLOAD_SCHEMA_VERSION = 1;

const V2_FLAG_COMPRESSED = 0x01;
const V2_FLAG_ENCRYPTED = 0x02;
const V2_FLAG_HAS_EXPIRY = 0x04;
const V2_FLAG_HAS_META = 0x08;
const V2_ALL_FLAGS =
  V2_FLAG_COMPRESSED | V2_FLAG_ENCRYPTED | V2_FLAG_HAS_EXPIRY | V2_FLAG_HAS_META;

const V2_KEY_MODE_RAW = 0x00;
const V2_KEY_MODE_SCRYPT = 0x01;

const MAX_DATE_MS_BIGINT = 8640000000000000n;
const MIN_DATE_MS_BIGINT = -8640000000000000n;
const MAX_META_BYTES = 8192;
const MAX_LICENSE_ID_BYTES = 128;

const ALLOWED_META_KEYS = new Set([
  'product',
  'customer',
  'plan',
  'features',
  'keyId',
  'machineId',
]);

const utf8FatalDecoder = new TextDecoder('utf-8', { fatal: true });

/**
 * Decode a Buffer strictly as UTF-8, throwing LicenseDecryptionError on invalid byte sequences.
 *
 * @param {Buffer} buf
 * @param {string} label
 * @returns {string}
 */
function decodeStrictUtf8(buf, label) {
  try {
    return utf8FatalDecoder.decode(buf);
  } catch {
    throw new LicenseDecryptionError(`License envelope ${label} contains invalid UTF-8 bytes.`);
  }
}

/**
 * Validate a signed 64-bit millisecond timestamp read from an envelope.
 *
 * @param {bigint} rawBigInt
 * @param {string} label
 * @param {boolean} allowNegative
 * @returns {number}
 */
function validateEnvelopeTimestamp(rawBigInt, label, allowNegative) {
  if (!allowNegative && rawBigInt < 0n) {
    throw new LicenseDecryptionError(
      `License envelope ${label} timestamp must not be negative.`
    );
  }

  if (rawBigInt < MIN_DATE_MS_BIGINT || rawBigInt > MAX_DATE_MS_BIGINT) {
    throw new LicenseDecryptionError(
      `License envelope ${label} timestamp is outside the valid JavaScript Date range.`
    );
  }

  const ms = Number(rawBigInt);
  if (!Number.isSafeInteger(ms) || Number.isNaN(new Date(ms).getTime())) {
    throw new LicenseDecryptionError(`License envelope ${label} timestamp is invalid.`);
  }

  return ms;
}

/**
 * Strictly validate parsed v2 metadata JSON without silently coercing malformed types.
 *
 * @param {unknown} rawMeta
 * @returns {{ product: string|null, customer: string|null, plan: string|null, features: string[], keyId: string|null, machineId: string|null }}
 */
function validateParsedMetadata(rawMeta) {
  if (typeof rawMeta !== 'object' || rawMeta === null || Array.isArray(rawMeta)) {
    throw new LicenseDecryptionError('License v2 metadata must be a JSON object.');
  }

  const keys = Object.keys(rawMeta);
  for (const key of keys) {
    if (!ALLOWED_META_KEYS.has(key)) {
      throw new LicenseDecryptionError(`License v2 metadata contains unsupported field "${key}".`);
    }
  }

  const checkString = (field, maxLen) => {
    if (!Object.prototype.hasOwnProperty.call(rawMeta, field)) {
      return null;
    }
    const val = rawMeta[field];
    if (typeof val !== 'string' || val.trim().length === 0 || val.length > maxLen) {
      throw new LicenseDecryptionError(
        `License v2 metadata field "${field}" must be a non-empty string up to ${maxLen} characters.`
      );
    }
    return val;
  };

  let features = [];
  if (Object.prototype.hasOwnProperty.call(rawMeta, 'features')) {
    if (!Array.isArray(rawMeta.features) || rawMeta.features.length > 256) {
      throw new LicenseDecryptionError(
        'License v2 metadata field "features" must be an array of up to 256 strings.'
      );
    }
    const seen = new Set();
    for (const item of rawMeta.features) {
      if (typeof item !== 'string' || item.trim().length === 0 || item.length > 64) {
        throw new LicenseDecryptionError(
          'Each entry in license v2 metadata "features" must be a non-empty string up to 64 characters.'
        );
      }
      if (seen.has(item)) {
        throw new LicenseDecryptionError(
          `License v2 metadata "features" contains duplicate entry "${item}".`
        );
      }
      seen.add(item);
    }
    features = rawMeta.features.slice();
  }

  return {
    product: checkString('product', 128),
    customer: checkString('customer', 128),
    plan: checkString('plan', 64),
    features,
    keyId: checkString('keyId', 64),
    machineId: checkString('machineId', 128),
  };
}

/**
 * Serialize payload ONCE, enforce maxPayloadBytes against the actual versioned
 * schema payload (`{ v: 1, d: data }`), and build the v2 header + plain body.
 *
 * @param {object} params
 */
function buildV2Parts({
  data,
  licenseId,
  issuedAtMs,
  expiryMs,
  metadata,
  encryptionKey,
  salt,
  maxPayloadBytes,
}) {
  // Serialize once for both size enforcement and envelope encoding
  let schemaStr;
  try {
    schemaStr = JSON.stringify({ v: PAYLOAD_SCHEMA_VERSION, d: data });
  } catch (err) {
    throw new LicenseValidationError(`License data could not be serialized to JSON: ${err.message}`);
  }

  if (typeof schemaStr !== 'string') {
    throw new LicenseValidationError('License data must be JSON-serializable.');
  }

  const schemaJson = Buffer.from(schemaStr, 'utf8');
  if (schemaJson.length > maxPayloadBytes) {
    throw new LicenseValidationError(
      `Serialized license payload size (${schemaJson.length} bytes) exceeds maximum allowed limit (${maxPayloadBytes} bytes).`,
      { payloadBytes: schemaJson.length, maxPayloadBytes }
    );
  }

  let flags = 0;
  let plainBody = schemaJson;

  if (schemaJson.length > 24) {
    const compressed = zlib.deflateRawSync(schemaJson, {
      level: zlib.constants.Z_BEST_COMPRESSION,
    });
    if (compressed.length < schemaJson.length) {
      plainBody = compressed;
      flags |= V2_FLAG_COMPRESSED;
    }
  }

  const hasExpiry = expiryMs !== null && expiryMs !== undefined;
  if (hasExpiry) {
    flags |= V2_FLAG_HAS_EXPIRY;
  }

  const isEncrypted = encryptionKey !== null && encryptionKey !== undefined;
  if (isEncrypted) {
    flags |= V2_FLAG_ENCRYPTED;
  }

  let metaBuf = null;
  if (metadata !== null && metadata !== undefined) {
    metaBuf = Buffer.from(JSON.stringify(metadata), 'utf8');
    if (metaBuf.length > MAX_META_BYTES) {
      throw new LicenseValidationError(
        `License metadata exceeds maximum allowed size (${MAX_META_BYTES} bytes).`
      );
    }
    flags |= V2_FLAG_HAS_META;
  }

  const licenseIdBuf = Buffer.from(licenseId, 'utf8');
  if (licenseIdBuf.length === 0 || licenseIdBuf.length > MAX_LICENSE_ID_BYTES) {
    throw new LicenseValidationError(
      `License ID must be between 1 and ${MAX_LICENSE_ID_BYTES} UTF-8 bytes.`
    );
  }

  const headerSize =
    1 + // version
    1 + // flags
    8 + // issuedAtMs
    (hasExpiry ? 8 : 0) +
    1 +
    licenseIdBuf.length +
    (metaBuf ? 2 + metaBuf.length : 0);

  const header = Buffer.allocUnsafe(headerSize);
  let offset = 0;

  header.writeUInt8(FORMAT_VERSION_V2, offset);
  offset += 1;

  header.writeUInt8(flags, offset);
  offset += 1;

  header.writeBigInt64BE(BigInt(Math.trunc(issuedAtMs)), offset);
  offset += 8;

  if (hasExpiry) {
    header.writeBigInt64BE(BigInt(Math.trunc(expiryMs)), offset);
    offset += 8;
  }

  header.writeUInt8(licenseIdBuf.length, offset);
  offset += 1;
  licenseIdBuf.copy(header, offset);
  offset += licenseIdBuf.length;

  if (metaBuf) {
    header.writeUInt16BE(metaBuf.length, offset);
    offset += 2;
    metaBuf.copy(header, offset);
    offset += metaBuf.length;
  }

  // Body overhead when encrypted:
  // mode 0 (Buffer): [keyMode(1) | iv(12) | authTag(16) | ciphertext]
  // mode 1 (string): [keyMode(1) | kdfProfile(1) | kdfSalt(16) | iv(12) | authTag(16) | ciphertext]
  const estimatedBodyLen = isEncrypted
    ? 1 +
      (Buffer.isBuffer(encryptionKey) ? 0 : 1 + SCRYPT_SALT_LENGTH) +
      IV_LENGTH +
      AUTH_TAG_LENGTH +
      plainBody.length
    : plainBody.length;

  return {
    header,
    plainBody,
    isEncrypted,
    encryptionKey,
    salt,
    estimatedBodyLen,
  };
}

/**
 * Encrypt plainBody with prepared AES key and sign the complete v2 envelope.
 *
 * @param {ReturnType<typeof buildV2Parts>} parts
 * @param {crypto.KeyObject} privateKeyObj
 * @param {number} paddingBytes
 * @param {{ key: Buffer, keyMode: 0|1, kdfProfile: number|null, kdfSalt: Buffer|null }|null} preparedKey
 * @returns {Buffer}
 */
function assembleAndSignV2(parts, privateKeyObj, paddingBytes, preparedKey) {
  if (!Number.isInteger(paddingBytes) || paddingBytes < 0 || paddingBytes > 65535) {
    throw new LicenseValidationError(
      'Requested target length requires padding outside the supported 0..65535 byte range.'
    );
  }

  const header = parts.header;

  let bodyBytes;
  if (parts.isEncrypted && preparedKey) {
    const { key, keyMode, kdfProfile, kdfSalt } = preparedKey;
    const iv = crypto.randomBytes(IV_LENGTH);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, {
      authTagLength: AUTH_TAG_LENGTH,
    });
    cipher.setAAD(header);
    const ciphertext = Buffer.concat([cipher.update(parts.plainBody), cipher.final()]);
    const authTag = cipher.getAuthTag();

    // Clear ephemeral derived AES key buffer after encryption
    key.fill(0);

    const modeBuf = Buffer.from([keyMode]);
    bodyBytes =
      keyMode === V2_KEY_MODE_SCRYPT
        ? Buffer.concat([modeBuf, Buffer.from([kdfProfile]), kdfSalt, iv, authTag, ciphertext])
        : Buffer.concat([modeBuf, iv, authTag, ciphertext]);
  } else {
    bodyBytes = parts.plainBody;
  }

  const bodyLenBuf = Buffer.allocUnsafe(4);
  bodyLenBuf.writeUInt32BE(bodyBytes.length, 0);

  const padLenBuf = Buffer.allocUnsafe(2);
  padLenBuf.writeUInt16BE(paddingBytes, 0);

  const signedRegion =
    paddingBytes > 0
      ? Buffer.concat([header, bodyLenBuf, bodyBytes, padLenBuf, crypto.randomBytes(paddingBytes)])
      : Buffer.concat([header, bodyLenBuf, bodyBytes, padLenBuf]);

  const signature = signEd25519(signedRegion, privateKeyObj);
  return Buffer.concat([signedRegion, signature]);
}

/**
 * Synchronously finalize and sign a v2 envelope.
 */
function finalizeAndSignV2Envelope(parts, privateKeyObj, paddingBytes = 0) {
  const preparedKey = parts.isEncrypted
    ? prepareV2EncryptionKey(parts.encryptionKey, parts.salt)
    : null;
  return assembleAndSignV2(parts, privateKeyObj, paddingBytes, preparedKey);
}

/**
 * Asynchronously finalize and sign a v2 envelope (non-blocking scrypt).
 */
async function finalizeAndSignV2EnvelopeAsync(parts, privateKeyObj, paddingBytes = 0) {
  const preparedKey = parts.isEncrypted
    ? await prepareV2EncryptionKeyAsync(parts.encryptionKey, parts.salt)
    : null;
  return assembleAndSignV2(parts, privateKeyObj, paddingBytes, preparedKey);
}

/**
 * Convenience helper for signing a raw unsigned prefix directly (used by internal tests).
 *
 * @param {Buffer} unsignedPrefix
 * @param {crypto.KeyObject} privateKeyObj
 * @returns {Buffer}
 */
function signV2Envelope(unsignedPrefix, privateKeyObj) {
  const signature = signEd25519(unsignedPrefix, privateKeyObj);
  return Buffer.concat([unsignedPrefix, signature]);
}

/**
 * Strictly verify the Ed25519 signature on a raw v2 envelope BEFORE parsing ANY
 * untrusted header fields, JSON metadata, or compressed body bytes.
 *
 * Iterates over the bounded list of trusted verification keys (`<= 32`), then—only
 * after cryptographic verification succeeds—unpacks the envelope and verifies that
 * any signed `metadata.keyId` matches the verified key map entry.
 *
 * @param {Buffer} envelope
 * @param {{ entries: Array<{ keyId: string|null, keyObj: crypto.KeyObject }>, keyMap: Map<string, crypto.KeyObject>|null, hasSingleKey: boolean }} verificationKeys
 * @returns {ReturnType<typeof unpackV2Envelope>}
 */
function verifyAndUnpackV2Envelope(envelope, verificationKeys) {
  const minLength = 1 + 1 + 8 + 1 + 1 + 4 + 2 + ED25519_SIGNATURE_LENGTH;
  if (!Buffer.isBuffer(envelope) || envelope.length < minLength) {
    throw new LicenseSignatureError('License v2 envelope is truncated or malformed.');
  }

  const signedRegion = envelope.subarray(0, envelope.length - ED25519_SIGNATURE_LENGTH);
  const signature = envelope.subarray(envelope.length - ED25519_SIGNATURE_LENGTH);

  if (!verificationKeys || !verificationKeys.entries || verificationKeys.entries.length === 0) {
    throw new LicenseSignatureError(
      'No Ed25519 public key was provided to verify this license.'
    );
  }

  // Strictly verify Ed25519 signature over raw bytes BEFORE any parsing
  const matchedEntries = [];
  for (const entry of verificationKeys.entries) {
    if (crypto.verify(null, signedRegion, entry.keyObj, signature)) {
      matchedEntries.push(entry);
    }
  }

  if (matchedEntries.length === 0) {
    throw new LicenseSignatureError(
      'License digital signature verification failed: the key is invalid, modified, or signed by an untrusted key.'
    );
  }

  // Safe to parse authenticated bytes now that Ed25519 signature succeeded
  const unpacked = unpackV2Envelope(envelope);

  // If a keyId map was supplied, confirm the signed keyId corresponds to a verified key entry
  if (verificationKeys.keyMap && unpacked.metadata.keyId !== null) {
    const signedKeyId = unpacked.metadata.keyId;
    const expectedKeyObj = verificationKeys.keyMap.get(signedKeyId);

    if (!expectedKeyObj) {
      if (!verificationKeys.hasSingleKey) {
        throw new LicenseSignatureError(
          `License keyId "${signedKeyId}" is not present in the configured publicKeys map.`
        );
      }
    } else {
      const matchedByKeyId = matchedEntries.some((e) => e.keyId === signedKeyId);
      if (!matchedByKeyId) {
        throw new LicenseSignatureError(
          `License signed keyId "${signedKeyId}" does not match the public key that verified the signature.`
        );
      }
    }
  }

  return unpacked;
}

/**
 * Parse an already-authenticated v2 envelope, enforcing strict UTF-8, safe timestamp
 * ranges, expiry >= issuedAt, strict metadata schema, and exact trailing-padding bounds.
 *
 * @param {Buffer} envelope
 */
function unpackV2Envelope(envelope) {
  const minLength = 1 + 1 + 8 + 1 + 1 + 4 + 2 + ED25519_SIGNATURE_LENGTH;
  if (!Buffer.isBuffer(envelope) || envelope.length < minLength) {
    throw new LicenseDecryptionError('License v2 envelope is truncated or malformed.');
  }

  const version = envelope.readUInt8(0);
  if (version !== FORMAT_VERSION_V2) {
    throw new LicenseVersionError(`Unsupported license format version: ${version}.`, { version });
  }

  const signedRegion = envelope.subarray(0, envelope.length - ED25519_SIGNATURE_LENGTH);
  const signature = envelope.subarray(envelope.length - ED25519_SIGNATURE_LENGTH);

  let offset = 1;
  const flags = signedRegion.readUInt8(offset);
  offset += 1;

  if ((flags & ~V2_ALL_FLAGS) !== 0) {
    throw new LicenseDecryptionError('License v2 envelope contains unsupported flags.');
  }

  const isCompressed = (flags & V2_FLAG_COMPRESSED) !== 0;
  const isEncrypted = (flags & V2_FLAG_ENCRYPTED) !== 0;
  const hasExpiry = (flags & V2_FLAG_HAS_EXPIRY) !== 0;
  const hasMeta = (flags & V2_FLAG_HAS_META) !== 0;

  if (offset + 8 > signedRegion.length) {
    throw new LicenseDecryptionError('License v2 envelope is missing issuance timestamp.');
  }
  const issuedAtMs = validateEnvelopeTimestamp(
    signedRegion.readBigInt64BE(offset),
    'issuedAt',
    false
  );
  offset += 8;

  let expiryMs = null;
  if (hasExpiry) {
    if (offset + 8 > signedRegion.length) {
      throw new LicenseDecryptionError('License v2 envelope is missing expiration timestamp.');
    }
    expiryMs = validateEnvelopeTimestamp(signedRegion.readBigInt64BE(offset), 'expiry', false);
    offset += 8;

    if (expiryMs < issuedAtMs) {
      throw new LicenseDecryptionError(
        'License v2 envelope expiration timestamp is earlier than issuance timestamp.'
      );
    }
  }

  if (offset + 1 > signedRegion.length) {
    throw new LicenseDecryptionError('License v2 envelope is missing license ID header.');
  }
  const licenseIdLen = signedRegion.readUInt8(offset);
  offset += 1;

  if (
    licenseIdLen === 0 ||
    licenseIdLen > MAX_LICENSE_ID_BYTES ||
    offset + licenseIdLen > signedRegion.length
  ) {
    throw new LicenseDecryptionError('License v2 envelope contains an invalid license ID length.');
  }
  const licenseId = decodeStrictUtf8(
    signedRegion.subarray(offset, offset + licenseIdLen),
    'licenseId'
  );
  if (licenseId.trim().length === 0) {
    throw new LicenseDecryptionError('License v2 envelope license ID must not be blank.');
  }
  offset += licenseIdLen;

  let metadata = {
    product: null,
    customer: null,
    plan: null,
    features: [],
    keyId: null,
    machineId: null,
  };

  if (hasMeta) {
    if (offset + 2 > signedRegion.length) {
      throw new LicenseDecryptionError('License v2 envelope is missing metadata length.');
    }
    const metaLen = signedRegion.readUInt16BE(offset);
    offset += 2;
    if (metaLen === 0 || metaLen > MAX_META_BYTES || offset + metaLen > signedRegion.length) {
      throw new LicenseDecryptionError('License v2 envelope metadata length is out of bounds.');
    }
    const metaStr = decodeStrictUtf8(signedRegion.subarray(offset, offset + metaLen), 'metadata');
    let parsedMeta;
    try {
      parsedMeta = JSON.parse(metaStr);
    } catch {
      throw new LicenseDecryptionError('License v2 envelope contains invalid metadata JSON.');
    }
    metadata = validateParsedMetadata(parsedMeta);
    offset += metaLen;
  }

  const header = signedRegion.subarray(0, offset);

  if (offset + 4 > signedRegion.length) {
    throw new LicenseDecryptionError('License v2 envelope is missing body length.');
  }
  const bodyLen = signedRegion.readUInt32BE(offset);
  offset += 4;

  if (offset + bodyLen > signedRegion.length) {
    throw new LicenseDecryptionError('License v2 envelope body length is out of bounds.');
  }
  const bodyBytes = signedRegion.subarray(offset, offset + bodyLen);
  offset += bodyLen;

  // Strict trailing-padding boundary enforcement
  if (offset + 2 > signedRegion.length) {
    throw new LicenseDecryptionError('License v2 envelope is missing padding length header.');
  }
  const declaredPadLen = signedRegion.readUInt16BE(offset);
  offset += 2;
  if (offset + declaredPadLen !== signedRegion.length) {
    throw new LicenseDecryptionError(
      'License v2 envelope trailing padding length does not match envelope boundary.'
    );
  }

  return {
    signedRegion,
    signature,
    header,
    flags,
    isCompressed,
    isEncrypted,
    hasExpiry,
    issuedAtMs,
    expiryMs,
    licenseId,
    metadata,
    bodyBytes,
  };
}

/**
 * Parse encrypted v2 body header into keyMode, kdfProfile, kdfSalt, iv, authTag, ciphertext.
 *
 * @param {Buffer} bodyBytes
 */
function parseEncryptedV2Body(bodyBytes) {
  if (bodyBytes.length < 1 + IV_LENGTH + AUTH_TAG_LENGTH) {
    throw new LicenseDecryptionError('Encrypted v2 license payload is truncated.');
  }

  const keyMode = bodyBytes.readUInt8(0);
  let offset = 1;
  let kdfProfile = null;
  let kdfSalt = null;

  if (keyMode === V2_KEY_MODE_SCRYPT) {
    if (bodyBytes.length < 1 + 1 + SCRYPT_SALT_LENGTH + IV_LENGTH + AUTH_TAG_LENGTH) {
      throw new LicenseDecryptionError(
        'Encrypted v2 license payload is missing scrypt parameters or salt.'
      );
    }
    kdfProfile = bodyBytes.readUInt8(offset);
    offset += 1;
    kdfSalt = bodyBytes.subarray(offset, offset + SCRYPT_SALT_LENGTH);
    offset += SCRYPT_SALT_LENGTH;
  } else if (keyMode !== V2_KEY_MODE_RAW) {
    throw new LicenseDecryptionError(
      `Unsupported v2 encryption key derivation mode: ${keyMode}.`
    );
  }

  const iv = bodyBytes.subarray(offset, offset + IV_LENGTH);
  offset += IV_LENGTH;
  const authTag = bodyBytes.subarray(offset, offset + AUTH_TAG_LENGTH);
  offset += AUTH_TAG_LENGTH;
  const ciphertext = bodyBytes.subarray(offset);

  return { keyMode, kdfProfile, kdfSalt, iv, authTag, ciphertext };
}

/**
 * Inflate (if compressed), decode strictly as UTF-8, and validate versioned JSON schema.
 *
 * @param {Buffer} plainBody
 * @param {boolean} isCompressed
 * @param {number} maxPayloadBytes
 * @returns {object}
 */
function parseV2PlainBody(plainBody, isCompressed, maxPayloadBytes) {
  let jsonBytes = plainBody;

  if (isCompressed) {
    try {
      jsonBytes = zlib.inflateRawSync(plainBody, { maxOutputLength: maxPayloadBytes });
    } catch {
      throw new LicenseDecryptionError(
        'Failed to decompress license payload: data is corrupted or exceeds allowed payload size.'
      );
    }
  }

  if (jsonBytes.length > maxPayloadBytes) {
    throw new LicenseDecryptionError(
      `Decrypted license payload (${jsonBytes.length} bytes) exceeds maximum allowed limit (${maxPayloadBytes} bytes).`
    );
  }

  const jsonStr = decodeStrictUtf8(jsonBytes, 'payload');
  let parsed;
  try {
    parsed = JSON.parse(jsonStr);
  } catch {
    throw new LicenseDecryptionError('License payload is not valid JSON.');
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new LicenseDecryptionError('License payload must be a JSON object.');
  }

  if (parsed.v !== PAYLOAD_SCHEMA_VERSION) {
    throw new LicenseVersionError(
      `Unsupported license payload schema version: ${String(parsed.v)}.`,
      { schemaVersion: parsed.v }
    );
  }

  if (typeof parsed.d !== 'object' || parsed.d === null || Array.isArray(parsed.d)) {
    throw new LicenseDecryptionError('License payload data field is corrupted.');
  }

  return parsed.d;
}

/**
 * Synchronously decrypt (if encrypted) and parse an authenticated v2 envelope body.
 */
function decodeV2Body(unpacked, { encryptionKey, salt, maxPayloadBytes, keyCache }) {
  let plainBody = unpacked.bodyBytes;

  if (unpacked.isEncrypted) {
    const { keyMode, kdfProfile, kdfSalt, iv, authTag, ciphertext } = parseEncryptedV2Body(
      unpacked.bodyBytes
    );
    const aesKey = resolveV2DecryptionKey(
      encryptionKey,
      keyMode,
      kdfProfile,
      kdfSalt,
      salt,
      keyCache
    );

    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, iv, {
        authTagLength: AUTH_TAG_LENGTH,
      });
      decipher.setAAD(unpacked.header);
      decipher.setAuthTag(authTag);
      plainBody = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch {
      throw new LicenseDecryptionError(
        'Failed to decrypt confidential license payload: encryption key is incorrect or ciphertext is corrupted.'
      );
    } finally {
      // Zero ephemeral AES key if it is not owned by a watcher cache
      if (!keyCache) {
        aesKey.fill(0);
      }
    }
  }

  return parseV2PlainBody(plainBody, unpacked.isCompressed, maxPayloadBytes);
}

/**
 * Asynchronously decrypt (if encrypted, using non-blocking scrypt) and parse a v2 envelope body.
 */
async function decodeV2BodyAsync(unpacked, { encryptionKey, salt, maxPayloadBytes }) {
  let plainBody = unpacked.bodyBytes;

  if (unpacked.isEncrypted) {
    const { keyMode, kdfProfile, kdfSalt, iv, authTag, ciphertext } = parseEncryptedV2Body(
      unpacked.bodyBytes
    );
    const aesKey = await resolveV2DecryptionKeyAsync(
      encryptionKey,
      keyMode,
      kdfProfile,
      kdfSalt,
      salt
    );

    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, iv, {
        authTagLength: AUTH_TAG_LENGTH,
      });
      decipher.setAAD(unpacked.header);
      decipher.setAuthTag(authTag);
      plainBody = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch {
      throw new LicenseDecryptionError(
        'Failed to decrypt confidential license payload: encryption key is incorrect or ciphertext is corrupted.'
      );
    } finally {
      aesKey.fill(0);
    }
  }

  return parseV2PlainBody(plainBody, unpacked.isCompressed, maxPayloadBytes);
}

module.exports = {
  FORMAT_VERSION_V1,
  FORMAT_VERSION_V2,
  PAYLOAD_SCHEMA_VERSION,
  V2_FLAG_COMPRESSED,
  V2_FLAG_ENCRYPTED,
  V2_FLAG_HAS_EXPIRY,
  V2_FLAG_HAS_META,
  V2_KEY_MODE_RAW,
  V2_KEY_MODE_SCRYPT,
  ED25519_SIGNATURE_LENGTH,
  decodeStrictUtf8,
  validateEnvelopeTimestamp,
  validateParsedMetadata,
  buildV2Parts,
  finalizeAndSignV2Envelope,
  finalizeAndSignV2EnvelopeAsync,
  signV2Envelope,
  verifyAndUnpackV2Envelope,
  unpackV2Envelope,
  decodeV2Body,
  decodeV2BodyAsync,
};
