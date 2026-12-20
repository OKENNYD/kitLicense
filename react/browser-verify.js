'use strict';

/**
 * Pure Web Standards (Web Crypto Ed25519 + DecompressionStream) browser-compatible
 * v2 license verifier for `@okennyd/kisense/react`.
 * Contains ZERO Node.js built-in imports and ZERO Buffer usage.
 *
 * Security policy:
 * - Never accepts private signing keys, encryption keys, or legacy symmetric secrets in browser code.
 * - Strictly verifies the 64-byte Ed25519 signature over raw envelope bytes BEFORE
 *   parsing any header fields, JSON metadata, or compressed payload bytes.
 * - Supports optional configured defaults via `configure({ publicKey })` and optional
 *   server-side verification via `options.verifier` or `options.verifyUrl`.
 */

const FORMAT_VERSION_V1 = 0x01;
const FORMAT_VERSION_V2 = 0x02;
const PAYLOAD_SCHEMA_VERSION = 1;
const SENTINEL_BYTE = 0x01;
const GROUP_SIZE = 4;
const ED25519_SIGNATURE_LENGTH = 64;

const V2_FLAG_COMPRESSED = 0x01;
const V2_FLAG_ENCRYPTED = 0x02;
const V2_FLAG_HAS_EXPIRY = 0x04;
const V2_FLAG_HAS_META = 0x08;
const V2_ALL_FLAGS =
  V2_FLAG_COMPRESSED | V2_FLAG_ENCRYPTED | V2_FLAG_HAS_EXPIRY | V2_FLAG_HAS_META;

const DEFAULT_MAX_PAYLOAD_BYTES = 64 * 1024;
const MAX_ALLOWED_PAYLOAD_BYTES = 1024 * 1024;
const DEFAULT_CLOCK_TOLERANCE_MS = 60_000;
const MAX_INTERVAL_MS = 2147483647;
const MAX_INTERVAL_SECONDS = Math.floor(MAX_INTERVAL_MS / 1000);
const DEFAULT_INTERVAL_SECONDS = 1;
const MAX_PUBLIC_KEYS = 32;
const MAX_META_BYTES = 8192;
const MAX_LICENSE_ID_BYTES = 128;
const MAX_DATE_MS_BIGINT = 8640000000000000n;
const MIN_DATE_MS_BIGINT = -8640000000000000n;

const NUMERIC_GROUPS_REGEX = /^\d{4}(-\d{4})*$/;
const ALLOWED_META_KEYS = new Set([
  'product',
  'customer',
  'plan',
  'features',
  'keyId',
  'machineId',
]);

const APPLICATION_DATA_FIELDS = new Set([
  'product',
  'customer',
  'plan',
  'features',
  'requiredFeatures',
  'machineId',
  'seats',
  'region',
  'limits',
]);

const BROWSER_VERIFY_ALLOWED_OPTIONS = new Set([
  'publicKey',
  'publicKeys',
  'verifier',
  'verifyUrl',
  'fetchOptions',
  'fetch',
  'now',
  'clockToleranceMs',
  'length',
  'strictLength',
  'maxPayloadBytes',
  'licenseId',
  'revokedLicenseIds',
]);

const BROWSER_CONFIG_ALLOWED_KEYS = new Set([
  'publicKey',
  'publicKeys',
  'verifier',
  'verifyUrl',
  'fetchOptions',
  'fetch',
  'clockToleranceMs',
  'maxPayloadBytes',
  'interval',
  'revokedLicenseIds',
]);

const utf8FatalDecoder = new TextDecoder('utf-8', { fatal: true });

class BrowserLicenseError extends Error {
  constructor(message, code = 'LICENSE_ERROR', details = undefined) {
    super(message);
    this.name = 'BrowserLicenseError';
    this.code = code;
    if (details !== undefined) {
      this.details = details;
    }
  }
}

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isCryptoKey(value) {
  return typeof CryptoKey !== 'undefined' && value instanceof CryptoKey;
}

function assertBrowserSecurityBoundary(options) {
  if (options.privateKey !== undefined && options.privateKey !== null) {
    throw new BrowserLicenseError(
      'Private signing keys must never be exposed in browser/React code. Provide only "publicKey" or "publicKeys".',
      'LICENSE_KEY_ERROR'
    );
  }
  if (options.secret !== undefined && options.secret !== null) {
    throw new BrowserLicenseError(
      'Legacy symmetric secrets must not be exposed in browser/React code. Use Ed25519 public-key verification or server-side verification.',
      'LICENSE_KEY_ERROR'
    );
  }
  if (options.encryptionKey !== undefined && options.encryptionKey !== null) {
    throw new BrowserLicenseError(
      'Encryption keys must not be exposed in browser/React code. Decrypt confidential payloads on the server.',
      'LICENSE_KEY_ERROR'
    );
  }
}

function assertAllowedBrowserOptions(options, allowedSet, contextName) {
  assertBrowserSecurityBoundary(options);
  for (const key of Object.keys(options)) {
    if (allowedSet.has(key)) continue;
    if (APPLICATION_DATA_FIELDS.has(key)) {
      throw new BrowserLicenseError(
        `Option "${key}" is application-specific metadata and is not allowed in ${contextName} options. Inspect "result.data" after verification instead.`,
        'LICENSE_VALIDATION_ERROR',
        { option: key }
      );
    }
    throw new BrowserLicenseError(
      `Unsupported option "${key}" passed to ${contextName}.`,
      'LICENSE_VALIDATION_ERROR',
      { option: key }
    );
  }
}

function validateOptionalBoolean(value, name, defaultValue) {
  if (value === undefined) return defaultValue;
  if (typeof value !== 'boolean') {
    throw new BrowserLicenseError(`Option "${name}" must be a boolean.`, 'LICENSE_VALIDATION_ERROR');
  }
  return value;
}

function validateOptionalString(value, name, maxLen) {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new BrowserLicenseError(
      `Option "${name}" must be a non-empty string.`,
      'LICENSE_VALIDATION_ERROR'
    );
  }
  if (value.length > maxLen) {
    throw new BrowserLicenseError(
      `Option "${name}" must not exceed ${maxLen} characters.`,
      'LICENSE_VALIDATION_ERROR'
    );
  }
  return value;
}

function validateLength(length) {
  if (length === undefined || length === null) return null;
  if (typeof length !== 'number' || !Number.isSafeInteger(length) || length <= 0 || length % 4 !== 0) {
    throw new BrowserLicenseError(
      'Option "length" must be a positive safe integer multiple of 4.',
      'LICENSE_VALIDATION_ERROR'
    );
  }
  return length;
}

function validateIntervalSecondsBrowser(intervalSeconds) {
  if (intervalSeconds === undefined || intervalSeconds === null) {
    return { intervalSeconds: DEFAULT_INTERVAL_SECONDS, intervalMs: 1000 };
  }
  if (
    typeof intervalSeconds !== 'number' ||
    !Number.isFinite(intervalSeconds) ||
    intervalSeconds <= 0 ||
    intervalSeconds > MAX_INTERVAL_SECONDS
  ) {
    throw new BrowserLicenseError(
      `Option "interval" must be a positive number of seconds up to ${MAX_INTERVAL_SECONDS}.`,
      'LICENSE_VALIDATION_ERROR'
    );
  }
  const rawMs = intervalSeconds * 1000;
  const intervalMs = Math.round(rawMs);
  if (intervalMs < 1 || intervalMs > MAX_INTERVAL_MS || Math.abs(rawMs - intervalMs) > 1e-9) {
    throw new BrowserLicenseError(
      'Option "interval" (in seconds) must resolve to a whole positive number of milliseconds (minimum 0.001 seconds).',
      'LICENSE_VALIDATION_ERROR'
    );
  }
  return { intervalSeconds, intervalMs };
}

function validateMaxPayloadBytes(maxPayloadBytes) {
  if (maxPayloadBytes === undefined || maxPayloadBytes === null) {
    return DEFAULT_MAX_PAYLOAD_BYTES;
  }
  if (
    typeof maxPayloadBytes !== 'number' ||
    !Number.isSafeInteger(maxPayloadBytes) ||
    maxPayloadBytes <= 0 ||
    maxPayloadBytes > MAX_ALLOWED_PAYLOAD_BYTES
  ) {
    throw new BrowserLicenseError(
      `Option "maxPayloadBytes" must be a positive integer up to ${MAX_ALLOWED_PAYLOAD_BYTES} bytes.`,
      'LICENSE_VALIDATION_ERROR'
    );
  }
  return maxPayloadBytes;
}

function validateClockTolerance(clockToleranceMs) {
  if (clockToleranceMs === undefined || clockToleranceMs === null) {
    return DEFAULT_CLOCK_TOLERANCE_MS;
  }
  if (typeof clockToleranceMs !== 'number' || !Number.isFinite(clockToleranceMs) || clockToleranceMs < 0) {
    throw new BrowserLicenseError(
      'Option "clockToleranceMs" must be a non-negative finite number.',
      'LICENSE_VALIDATION_ERROR'
    );
  }
  return clockToleranceMs;
}

function resolveNow(now) {
  if (now === undefined || now === null) {
    return Date.now();
  }
  const value = typeof now === 'function' ? now() : now;
  if (value instanceof Date) {
    const ms = value.getTime();
    if (Number.isNaN(ms)) {
      throw new BrowserLicenseError('Option "now" resolved to an invalid Date.', 'LICENSE_VALIDATION_ERROR');
    }
    return ms;
  }
  if (typeof value === 'number' && Number.isSafeInteger(value) && !Number.isNaN(new Date(value).getTime())) {
    return value;
  }
  throw new BrowserLicenseError(
    'Option "now" must be a Date, safe integer timestamp, or function returning one.',
    'LICENSE_VALIDATION_ERROR'
  );
}

/**
 * Decode a Base64 string into Uint8Array using browser-native APIs.
 *
 * @param {string} base64
 * @returns {Uint8Array}
 */
function base64ToBytes(base64) {
  const cleaned = base64.replace(/\s+/g, '');
  if (cleaned.length === 0 || cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) {
    throw new BrowserLicenseError('Invalid Base64 data in public key PEM.', 'LICENSE_KEY_ERROR');
  }
  const binary = globalThis.atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function spkiPemToDer(pem) {
  if (pem.includes('PRIVATE KEY')) {
    throw new BrowserLicenseError(
      'Private keys must not be used in browser verification. Distribute only the Ed25519 public key.',
      'LICENSE_KEY_ERROR'
    );
  }
  const match = /-----BEGIN PUBLIC KEY-----([\s\S]+?)-----END PUBLIC KEY-----/.exec(pem);
  if (!match) {
    throw new BrowserLicenseError(
      'Invalid public key PEM: expected an SPKI "-----BEGIN PUBLIC KEY-----" block.',
      'LICENSE_KEY_ERROR'
    );
  }
  return base64ToBytes(match[1]);
}

function validatePublicKeyFormatSync(keyInput) {
  if (keyInput === undefined || keyInput === null) {
    throw new BrowserLicenseError('Option "publicKey" is required.', 'LICENSE_KEY_ERROR');
  }
  if (isCryptoKey(keyInput)) {
    if (keyInput.type !== 'public') {
      throw new BrowserLicenseError(
        'Private keys must not be passed as "publicKey" in browser code.',
        'LICENSE_KEY_ERROR'
      );
    }
    if (!keyInput.algorithm || keyInput.algorithm.name !== 'Ed25519') {
      throw new BrowserLicenseError(
        `Unsupported CryptoKey algorithm "${keyInput.algorithm?.name}". Only Ed25519 public keys are supported.`,
        'LICENSE_KEY_ERROR'
      );
    }
    return;
  }
  if (typeof keyInput === 'string') {
    spkiPemToDer(keyInput);
    return;
  }
  if (keyInput instanceof Uint8Array) {
    if (keyInput.length === 0) {
      throw new BrowserLicenseError('Public key bytes must not be empty.', 'LICENSE_KEY_ERROR');
    }
    const textPreview = new TextDecoder().decode(keyInput);
    if (textPreview.includes('PRIVATE KEY')) {
      throw new BrowserLicenseError(
        'Private keys must not be passed as "publicKey" in browser code.',
        'LICENSE_KEY_ERROR'
      );
    }
    return;
  }
  throw new BrowserLicenseError(
    'Public key must be an SPKI PEM string, Uint8Array, or Web Crypto CryptoKey.',
    'LICENSE_KEY_ERROR'
  );
}

/**
 * Import an Ed25519 public verification key into Web Crypto SubtleCrypto.
 */
async function importEd25519PublicKey(keyInput) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) {
    throw new BrowserLicenseError(
      'Web Crypto API (crypto.subtle) is unavailable in this environment.',
      'LICENSE_CRYPTO_UNAVAILABLE'
    );
  }

  validatePublicKeyFormatSync(keyInput);

  if (isCryptoKey(keyInput)) {
    return keyInput;
  }

  let derBytes;
  if (typeof keyInput === 'string') {
    derBytes = spkiPemToDer(keyInput);
  } else {
    const textPreview = new TextDecoder().decode(keyInput);
    derBytes = textPreview.includes('-----BEGIN PUBLIC KEY-----')
      ? spkiPemToDer(textPreview)
      : keyInput;
  }

  try {
    return await subtle.importKey('spki', derBytes, { name: 'Ed25519' }, false, ['verify']);
  } catch (err) {
    throw new BrowserLicenseError(
      `Invalid Ed25519 public key: ${err && err.message ? err.message : String(err)}`,
      'LICENSE_KEY_ERROR'
    );
  }
}

// Browser-only default configuration (never stores privateKey, secret, or encryptionKey)
let browserDefaultConfig = Object.freeze({});

/**
 * Configure default browser verification settings for `@okennyd/kisense/react`.
 * Strictly forbids `privateKey`, `secret`, and `encryptionKey`.
 *
 * @param {object} config
 */
function configure(config) {
  if (!isPlainObject(config)) {
    throw new BrowserLicenseError('Configuration must be a non-null plain object.', 'LICENSE_VALIDATION_ERROR');
  }
  assertAllowedBrowserOptions(config, BROWSER_CONFIG_ALLOWED_KEYS, 'configure()');

  if (Object.keys(config).length === 0) {
    throw new BrowserLicenseError(
      'configure() requires at least one option (e.g. "publicKey", "publicKeys", "verifyUrl", or "verifier").',
      'LICENSE_VALIDATION_ERROR'
    );
  }

  if (config.publicKey !== undefined && config.publicKey !== null) {
    validatePublicKeyFormatSync(config.publicKey);
  }
  if (config.publicKeys !== undefined && config.publicKeys !== null) {
    if (Array.isArray(config.publicKeys)) {
      if (config.publicKeys.length === 0 || config.publicKeys.length > MAX_PUBLIC_KEYS) {
        throw new BrowserLicenseError(
          `Option "publicKeys" array must contain between 1 and ${MAX_PUBLIC_KEYS} keys.`,
          'LICENSE_KEY_ERROR'
        );
      }
      for (const k of config.publicKeys) validatePublicKeyFormatSync(k);
    } else if (isPlainObject(config.publicKeys)) {
      const entries = Object.entries(config.publicKeys);
      if (entries.length === 0 || entries.length > MAX_PUBLIC_KEYS) {
        throw new BrowserLicenseError(
          `Option "publicKeys" map must contain between 1 and ${MAX_PUBLIC_KEYS} keys.`,
          'LICENSE_KEY_ERROR'
        );
      }
      for (const [, k] of entries) validatePublicKeyFormatSync(k);
    } else {
      throw new BrowserLicenseError(
        'Option "publicKeys" must be an array or plain keyId-to-publicKey map.',
        'LICENSE_KEY_ERROR'
      );
    }
  }

  if (config.verifier !== undefined && typeof config.verifier !== 'function') {
    throw new BrowserLicenseError('Option "verifier" must be a function.', 'LICENSE_VALIDATION_ERROR');
  }
  if (
    config.verifyUrl !== undefined &&
    (typeof config.verifyUrl !== 'string' || config.verifyUrl.trim().length === 0)
  ) {
    throw new BrowserLicenseError('Option "verifyUrl" must be a non-empty URL string.', 'LICENSE_VALIDATION_ERROR');
  }
  validateIntervalSecondsBrowser(config.interval);
  validateMaxPayloadBytes(config.maxPayloadBytes);
  validateClockTolerance(config.clockToleranceMs);
  normalizeRevocationChecker(config.revokedLicenseIds);

  browserDefaultConfig = Object.freeze({ ...config });
}

function resetConfiguration() {
  browserDefaultConfig = Object.freeze({});
}

function getBrowserDefaultConfig() {
  return browserDefaultConfig;
}

function mergeBrowserConfig(explicitOptions, allowedSet) {
  const merged = {};
  for (const k of Object.keys(browserDefaultConfig)) {
    if (allowedSet.has(k) && browserDefaultConfig[k] !== undefined) {
      merged[k] = browserDefaultConfig[k];
    }
  }

  if (explicitOptions === undefined) {
    return merged;
  }

  if (!isPlainObject(explicitOptions)) {
    throw new BrowserLicenseError('Options must be a non-null plain object.', 'LICENSE_VALIDATION_ERROR');
  }

  if (explicitOptions.publicKey !== undefined || explicitOptions.publicKeys !== undefined) {
    delete merged.publicKey;
    delete merged.publicKeys;
  }
  if (explicitOptions.verifier !== undefined || explicitOptions.verifyUrl !== undefined) {
    delete merged.verifier;
    delete merged.verifyUrl;
  }

  for (const [k, v] of Object.entries(explicitOptions)) {
    merged[k] = v;
  }

  return merged;
}

function parseNumericLicenseBrowser(key, maxPayloadBytes, expectedLength) {
  if (typeof key !== 'string' || key.length === 0) {
    throw new BrowserLicenseError('License key must be a non-empty string.', 'LICENSE_FORMAT_ERROR');
  }

  const maxDigits = Math.max(Math.ceil((maxPayloadBytes + 16384) * 2.5), expectedLength || 0);
  const maxChars = maxDigits + Math.ceil(maxDigits / GROUP_SIZE);

  if (key.length > maxChars) {
    throw new BrowserLicenseError(
      `License key exceeds maximum allowed length (${maxDigits} digits).`,
      'LICENSE_FORMAT_ERROR'
    );
  }

  if (!NUMERIC_GROUPS_REGEX.test(key)) {
    throw new BrowserLicenseError(
      'License key must consist exclusively of 4-digit numeric groups separated by hyphens.',
      'LICENSE_FORMAT_ERROR'
    );
  }

  const digits = key.replace(/-/g, '');
  const numericValue = BigInt(digits);
  const canonicalDigits = numericValue.toString(10);
  const expectedDigitLength = Math.ceil(canonicalDigits.length / GROUP_SIZE) * GROUP_SIZE;

  if (digits.length !== expectedDigitLength) {
    throw new BrowserLicenseError(
      'License key contains invalid leading zeros or non-canonical formatting.',
      'LICENSE_FORMAT_ERROR'
    );
  }

  let hex = numericValue.toString(16);
  if (hex.length % 2 !== 0) {
    hex = '0' + hex;
  }

  const prefixed = new Uint8Array(hex.length / 2);
  for (let i = 0; i < prefixed.length; i += 1) {
    prefixed[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }

  if (prefixed.length < 2 || prefixed[0] !== SENTINEL_BYTE) {
    throw new BrowserLicenseError(
      'License key does not contain a valid encoded payload.',
      'LICENSE_FORMAT_ERROR'
    );
  }

  return {
    envelope: prefixed.subarray(1),
    digitLength: digits.length,
  };
}

function decodeStrictUtf8(bytes, label) {
  try {
    return utf8FatalDecoder.decode(bytes);
  } catch {
    throw new BrowserLicenseError(
      `License envelope ${label} contains invalid UTF-8 bytes.`,
      'LICENSE_DECRYPTION_ERROR'
    );
  }
}

function validateEnvelopeTimestamp(rawBigInt, label) {
  if (rawBigInt < 0n) {
    throw new BrowserLicenseError(
      `License envelope ${label} timestamp must not be negative.`,
      'LICENSE_DECRYPTION_ERROR'
    );
  }
  if (rawBigInt < MIN_DATE_MS_BIGINT || rawBigInt > MAX_DATE_MS_BIGINT) {
    throw new BrowserLicenseError(
      `License envelope ${label} timestamp is outside the valid JavaScript Date range.`,
      'LICENSE_DECRYPTION_ERROR'
    );
  }
  const ms = Number(rawBigInt);
  if (!Number.isSafeInteger(ms) || Number.isNaN(new Date(ms).getTime())) {
    throw new BrowserLicenseError(
      `License envelope ${label} timestamp is invalid.`,
      'LICENSE_DECRYPTION_ERROR'
    );
  }
  return ms;
}

function validateParsedMetadata(rawMeta) {
  if (!isPlainObject(rawMeta)) {
    throw new BrowserLicenseError(
      'License v2 metadata must be a JSON object.',
      'LICENSE_DECRYPTION_ERROR'
    );
  }

  for (const k of Object.keys(rawMeta)) {
    if (!ALLOWED_META_KEYS.has(k)) {
      throw new BrowserLicenseError(
        `License v2 metadata contains unsupported field "${k}".`,
        'LICENSE_DECRYPTION_ERROR'
      );
    }
  }

  const checkStr = (field, maxLen) => {
    if (!Object.prototype.hasOwnProperty.call(rawMeta, field)) return null;
    const val = rawMeta[field];
    if (typeof val !== 'string' || val.trim().length === 0 || val.length > maxLen) {
      throw new BrowserLicenseError(
        `License v2 metadata field "${field}" must be a non-empty string up to ${maxLen} characters.`,
        'LICENSE_DECRYPTION_ERROR'
      );
    }
    return val;
  };

  let features = [];
  if (Object.prototype.hasOwnProperty.call(rawMeta, 'features')) {
    if (!Array.isArray(rawMeta.features) || rawMeta.features.length > 256) {
      throw new BrowserLicenseError(
        'License v2 metadata field "features" must be an array of up to 256 strings.',
        'LICENSE_DECRYPTION_ERROR'
      );
    }
    const seen = new Set();
    for (const item of rawMeta.features) {
      if (typeof item !== 'string' || item.trim().length === 0 || item.length > 64) {
        throw new BrowserLicenseError(
          'Each entry in license v2 metadata "features" must be a non-empty string up to 64 characters.',
          'LICENSE_DECRYPTION_ERROR'
        );
      }
      if (seen.has(item)) {
        throw new BrowserLicenseError(
          `License v2 metadata "features" contains duplicate entry "${item}".`,
          'LICENSE_DECRYPTION_ERROR'
        );
      }
      seen.add(item);
    }
    features = rawMeta.features.slice();
  }

  return {
    product: checkStr('product', 128),
    customer: checkStr('customer', 128),
    plan: checkStr('plan', 64),
    features,
    keyId: checkStr('keyId', 64),
    machineId: checkStr('machineId', 128),
  };
}

async function inflateRawBounded(compressedBytes, maxPayloadBytes) {
  if (typeof DecompressionStream === 'undefined') {
    throw new BrowserLicenseError(
      'DecompressionStream API is unavailable in this browser environment.',
      'LICENSE_CRYPTO_UNAVAILABLE'
    );
  }

  try {
    const stream = new DecompressionStream('deflate-raw');
    const writer = stream.writable.getWriter();
    const reader = stream.readable.getReader();

    const writePromise = writer.write(compressedBytes).then(() => writer.close());
    writePromise.catch(() => {});

    const chunks = [];
    let totalBytes = 0;

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > maxPayloadBytes) {
        await reader.cancel();
        throw new BrowserLicenseError(
          `Decompressed license payload exceeds maximum allowed limit (${maxPayloadBytes} bytes).`,
          'LICENSE_DECRYPTION_ERROR'
        );
      }
      chunks.push(value);
    }

    await writePromise;

    const result = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      result.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return result;
  } catch (err) {
    if (err instanceof BrowserLicenseError) {
      throw err;
    }
    throw new BrowserLicenseError(
      'Failed to decompress license payload: data is corrupted or exceeds allowed payload size.',
      'LICENSE_DECRYPTION_ERROR'
    );
  }
}

function unpackV2EnvelopeBrowser(envelope) {
  const minLength = 1 + 1 + 8 + 1 + 1 + 4 + 2 + ED25519_SIGNATURE_LENGTH;
  if (envelope.length < minLength) {
    throw new BrowserLicenseError('License v2 envelope is truncated or malformed.', 'LICENSE_DECRYPTION_ERROR');
  }

  const signedRegion = envelope.subarray(0, envelope.length - ED25519_SIGNATURE_LENGTH);
  const view = new DataView(signedRegion.buffer, signedRegion.byteOffset, signedRegion.byteLength);

  let offset = 1;
  const flags = view.getUint8(offset++);
  if ((flags & ~V2_ALL_FLAGS) !== 0) {
    throw new BrowserLicenseError('License v2 envelope contains unsupported flags.', 'LICENSE_DECRYPTION_ERROR');
  }

  const isCompressed = (flags & V2_FLAG_COMPRESSED) !== 0;
  const isEncrypted = (flags & V2_FLAG_ENCRYPTED) !== 0;
  const hasExpiry = (flags & V2_FLAG_HAS_EXPIRY) !== 0;
  const hasMeta = (flags & V2_FLAG_HAS_META) !== 0;

  if (offset + 8 > signedRegion.length) {
    throw new BrowserLicenseError('License v2 envelope is missing issuance timestamp.', 'LICENSE_DECRYPTION_ERROR');
  }
  const issuedAtMs = validateEnvelopeTimestamp(view.getBigInt64(offset, false), 'issuedAt');
  offset += 8;

  let expiryMs = null;
  if (hasExpiry) {
    if (offset + 8 > signedRegion.length) {
      throw new BrowserLicenseError('License v2 envelope is missing expiration timestamp.', 'LICENSE_DECRYPTION_ERROR');
    }
    expiryMs = validateEnvelopeTimestamp(view.getBigInt64(offset, false), 'expiry');
    offset += 8;
    if (expiryMs < issuedAtMs) {
      throw new BrowserLicenseError(
        'License v2 envelope expiration timestamp is earlier than issuance timestamp.',
        'LICENSE_DECRYPTION_ERROR'
      );
    }
  }

  if (offset + 1 > signedRegion.length) {
    throw new BrowserLicenseError('License v2 envelope is missing license ID header.', 'LICENSE_DECRYPTION_ERROR');
  }
  const licenseIdLen = view.getUint8(offset++);
  if (licenseIdLen === 0 || licenseIdLen > MAX_LICENSE_ID_BYTES || offset + licenseIdLen > signedRegion.length) {
    throw new BrowserLicenseError('License v2 envelope contains an invalid license ID length.', 'LICENSE_DECRYPTION_ERROR');
  }
  const licenseId = decodeStrictUtf8(signedRegion.subarray(offset, offset + licenseIdLen), 'licenseId');
  if (licenseId.trim().length === 0) {
    throw new BrowserLicenseError('License v2 envelope license ID must not be blank.', 'LICENSE_DECRYPTION_ERROR');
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
      throw new BrowserLicenseError('License v2 envelope is missing metadata length.', 'LICENSE_DECRYPTION_ERROR');
    }
    const metaLen = view.getUint16(offset, false);
    offset += 2;
    if (metaLen === 0 || metaLen > MAX_META_BYTES || offset + metaLen > signedRegion.length) {
      throw new BrowserLicenseError('License v2 envelope metadata length is out of bounds.', 'LICENSE_DECRYPTION_ERROR');
    }
    const metaStr = decodeStrictUtf8(signedRegion.subarray(offset, offset + metaLen), 'metadata');
    let parsedMeta;
    try {
      parsedMeta = JSON.parse(metaStr);
    } catch {
      throw new BrowserLicenseError('License v2 envelope contains invalid metadata JSON.', 'LICENSE_DECRYPTION_ERROR');
    }
    metadata = validateParsedMetadata(parsedMeta);
    offset += metaLen;
  }

  if (offset + 4 > signedRegion.length) {
    throw new BrowserLicenseError('License v2 envelope is missing body length.', 'LICENSE_DECRYPTION_ERROR');
  }
  const bodyLen = view.getUint32(offset, false);
  offset += 4;
  if (offset + bodyLen > signedRegion.length) {
    throw new BrowserLicenseError('License v2 envelope body length is out of bounds.', 'LICENSE_DECRYPTION_ERROR');
  }
  const bodyBytes = signedRegion.subarray(offset, offset + bodyLen);
  offset += bodyLen;

  if (offset + 2 > signedRegion.length) {
    throw new BrowserLicenseError('License v2 envelope is missing padding length header.', 'LICENSE_DECRYPTION_ERROR');
  }
  const padLen = view.getUint16(offset, false);
  offset += 2;
  if (offset + padLen !== signedRegion.length) {
    throw new BrowserLicenseError(
      'License v2 envelope trailing padding length does not match envelope boundary.',
      'LICENSE_DECRYPTION_ERROR'
    );
  }

  return {
    isCompressed,
    isEncrypted,
    issuedAtMs,
    expiryMs,
    licenseId,
    metadata,
    bodyBytes,
  };
}

function normalizeRevocationChecker(revoked) {
  if (revoked === undefined || revoked === null) return null;
  if (typeof revoked === 'function') {
    return (licenseId) => {
      const res = revoked(licenseId);
      if (typeof res !== 'boolean') {
        throw new BrowserLicenseError(
          'Option "revokedLicenseIds" predicate must synchronously return a boolean.',
          'LICENSE_VALIDATION_ERROR'
        );
      }
      return res;
    };
  }
  if (revoked instanceof Set) {
    for (const item of revoked) {
      if (typeof item !== 'string' || item.trim().length === 0) {
        throw new BrowserLicenseError(
          'Each entry in "revokedLicenseIds" Set must be a non-empty string.',
          'LICENSE_VALIDATION_ERROR'
        );
      }
    }
    return (id) => revoked.has(id);
  }
  if (Array.isArray(revoked)) {
    const set = new Set();
    for (const item of revoked) {
      if (typeof item !== 'string' || item.trim().length === 0) {
        throw new BrowserLicenseError(
          'Each entry in "revokedLicenseIds" must be a non-empty string.',
          'LICENSE_VALIDATION_ERROR'
        );
      }
      set.add(item);
    }
    return (id) => set.has(id);
  }
  throw new BrowserLicenseError(
    'Option "revokedLicenseIds" must be an array, Set, or synchronous boolean predicate.',
    'LICENSE_VALIDATION_ERROR'
  );
}

function validateVerificationConstraints(options) {
  const licenseId = validateOptionalString(options.licenseId, 'licenseId', 128);
  const isRevoked = normalizeRevocationChecker(options.revokedLicenseIds);
  return { licenseId, isRevoked };
}

function assertConstraintsMatch(unpacked, constraints) {
  if (constraints.isRevoked && constraints.isRevoked(unpacked.licenseId)) {
    throw new BrowserLicenseError(
      `License "${unpacked.licenseId}" has been revoked.`,
      'LICENSE_METADATA_ERROR'
    );
  }
  if (constraints.licenseId && unpacked.licenseId !== constraints.licenseId) {
    throw new BrowserLicenseError(
      `License ID mismatch: expected "${constraints.licenseId}", received "${unpacked.licenseId}".`,
      'LICENSE_METADATA_ERROR'
    );
  }
}

async function normalizeBrowserVerificationKeys(options) {
  const entries = [];
  let keyMap = null;
  let hasSingleKey = false;

  if (options.publicKey !== undefined && options.publicKey !== null) {
    const keyObj = await importEd25519PublicKey(options.publicKey);
    entries.push({ keyId: null, keyObj });
    hasSingleKey = true;
  }

  if (options.publicKeys !== undefined && options.publicKeys !== null) {
    if (Array.isArray(options.publicKeys)) {
      if (options.publicKeys.length === 0) {
        throw new BrowserLicenseError('Option "publicKeys" array must not be empty.', 'LICENSE_KEY_ERROR');
      }
      for (const k of options.publicKeys) {
        entries.push({ keyId: null, keyObj: await importEd25519PublicKey(k) });
      }
    } else if (isPlainObject(options.publicKeys)) {
      const rawEntries = Object.entries(options.publicKeys);
      if (rawEntries.length === 0) {
        throw new BrowserLicenseError('Option "publicKeys" map must not be empty.', 'LICENSE_KEY_ERROR');
      }
      keyMap = new Map();
      const trimmedSeen = new Set();
      for (const [id, k] of rawEntries) {
        if (typeof id !== 'string' || id.trim().length === 0 || id.length > 64) {
          throw new BrowserLicenseError(
            'Keys in "publicKeys" map must be non-empty strings up to 64 characters.',
            'LICENSE_KEY_ERROR'
          );
        }
        const trimmed = id.trim();
        if (trimmedSeen.has(trimmed)) {
          throw new BrowserLicenseError(
            `Duplicate or ambiguous key ID "${trimmed}" in "publicKeys" map.`,
            'LICENSE_KEY_ERROR'
          );
        }
        trimmedSeen.add(trimmed);
        const keyObj = await importEd25519PublicKey(k);
        keyMap.set(id, keyObj);
        entries.push({ keyId: id, keyObj });
      }
    } else {
      throw new BrowserLicenseError(
        'Option "publicKeys" must be an array of Ed25519 public keys or a plain keyId-to-publicKey map.',
        'LICENSE_KEY_ERROR'
      );
    }
  }

  if (entries.length > MAX_PUBLIC_KEYS) {
    throw new BrowserLicenseError(
      `Too many verification public keys (${entries.length}); maximum allowed is ${MAX_PUBLIC_KEYS}.`,
      'LICENSE_KEY_ERROR'
    );
  }

  return { entries, keyMap, hasSingleKey };
}

const LICENSE_DEFECT_CODES = new Set([
  'LICENSE_FORMAT_ERROR',
  'LICENSE_VERSION_ERROR',
  'LICENSE_SIGNATURE_ERROR',
  'LICENSE_DECRYPTION_ERROR',
  'LICENSE_METADATA_ERROR',
  'LICENSE_CLOCK_ERROR',
  'LICENSE_EXPIRED_ERROR',
]);

async function verifyViaServer(key, options, signal) {
  if (typeof options.verifier === 'function') {
    const result = await options.verifier(key, { signal });
    if (!result || typeof result !== 'object' || typeof result.valid !== 'boolean') {
      throw new BrowserLicenseError(
        'Custom "verifier" must return a structured LicenseResult object with a boolean "valid" property.',
        'LICENSE_VERIFICATION_UNAVAILABLE'
      );
    }
    return result;
  }

  if (typeof options.verifyUrl === 'string' && options.verifyUrl.trim().length > 0) {
    const fetchFn = options.fetch || globalThis.fetch;
    if (typeof fetchFn !== 'function') {
      throw new BrowserLicenseError(
        'Fetch API is unavailable for server-side verification.',
        'LICENSE_VERIFICATION_UNAVAILABLE'
      );
    }

    const fetchOpts = options.fetchOptions || {};
    const headers = {
      'Content-Type': 'application/json',
      ...(fetchOpts.headers || {}),
    };

    const response = await fetchFn(options.verifyUrl, {
      ...fetchOpts,
      method: fetchOpts.method || 'POST',
      headers,
      body: JSON.stringify({ license: key }),
      signal,
    });

    if (!response.ok) {
      throw new BrowserLicenseError(
        `License verification server returned HTTP ${response.status}.`,
        'LICENSE_VERIFICATION_UNAVAILABLE',
        { httpStatus: response.status }
      );
    }

    const body = await response.json();
    if (!body || typeof body !== 'object' || typeof body.valid !== 'boolean') {
      throw new BrowserLicenseError(
        'License verification server returned an invalid response format.',
        'LICENSE_VERIFICATION_UNAVAILABLE'
      );
    }
    return body;
  }

  return null;
}

/**
 * Verify a numeric v2 Ed25519 license key in browser environments using Web Crypto API
 * (or optional server-side verification via `verifier` / `verifyUrl`).
 * Supports defaults configured via `configure({ publicKey })`.
 *
 * @param {string} key Numeric license key.
 * @param {object} [explicitOptions]
 * @param {AbortSignal} [signal]
 */
async function verifyBrowser(key, explicitOptions, signal) {
  const options = mergeBrowserConfig(explicitOptions, BROWSER_VERIFY_ALLOWED_OPTIONS);
  assertAllowedBrowserOptions(options, BROWSER_VERIFY_ALLOWED_OPTIONS, 'verifyBrowser()');

  if (options.verifier !== undefined || options.verifyUrl !== undefined) {
    if (options.verifier !== undefined && typeof options.verifier !== 'function') {
      throw new BrowserLicenseError('Option "verifier" must be a function.', 'LICENSE_VALIDATION_ERROR');
    }
    if (
      options.verifyUrl !== undefined &&
      (typeof options.verifyUrl !== 'string' || options.verifyUrl.trim().length === 0)
    ) {
      throw new BrowserLicenseError(
        'Option "verifyUrl" must be a non-empty URL string.',
        'LICENSE_VALIDATION_ERROR'
      );
    }
    return verifyViaServer(key, options, signal);
  }

  const targetLength = validateLength(options.length);
  const strictLength = validateOptionalBoolean(options.strictLength, 'strictLength', false);
  const maxPayloadBytes = validateMaxPayloadBytes(options.maxPayloadBytes);
  const clockToleranceMs = validateClockTolerance(options.clockToleranceMs);
  const constraints = validateVerificationConstraints(options);
  const verificationKeys = await normalizeBrowserVerificationKeys(options);

  if (verificationKeys.entries.length === 0) {
    throw new BrowserLicenseError(
      'Option "publicKey", "publicKeys", "verifier", or "verifyUrl" must be provided or configured via configure().',
      'LICENSE_VALIDATION_ERROR'
    );
  }

  const nowMs = resolveNow(options.now);
  let detectedVersion = null;

  try {
    const { envelope, digitLength } = parseNumericLicenseBrowser(key, maxPayloadBytes, targetLength);

    if (strictLength && targetLength !== null && digitLength !== targetLength) {
      throw new BrowserLicenseError(
        `License key length mismatch: expected ${targetLength} digits, received ${digitLength}.`,
        'LICENSE_FORMAT_ERROR'
      );
    }

    const version = envelope[0];
    if (version === FORMAT_VERSION_V1 || version === FORMAT_VERSION_V2) {
      detectedVersion = version;
    }

    if (version === FORMAT_VERSION_V1) {
      throw new BrowserLicenseError(
        'Legacy v1 symmetric licenses cannot be verified in browser code. Re-issue as v2 Ed25519 or use server-side verification.',
        'LICENSE_VERSION_ERROR'
      );
    }

    if (version !== FORMAT_VERSION_V2) {
      throw new BrowserLicenseError(
        `Unsupported license format version: ${version}.`,
        'LICENSE_VERSION_ERROR'
      );
    }

    const minLength = 1 + 1 + 8 + 1 + 1 + 4 + 2 + ED25519_SIGNATURE_LENGTH;
    if (envelope.length < minLength) {
      throw new BrowserLicenseError(
        'License v2 envelope is truncated or malformed.',
        'LICENSE_SIGNATURE_ERROR'
      );
    }

    const signedRegion = envelope.subarray(0, envelope.length - ED25519_SIGNATURE_LENGTH);
    const signature = envelope.subarray(envelope.length - ED25519_SIGNATURE_LENGTH);
    const subtle = globalThis.crypto.subtle;

    const matchedEntries = [];
    for (const entry of verificationKeys.entries) {
      const ok = await subtle.verify('Ed25519', entry.keyObj, signature, signedRegion);
      if (ok) {
        matchedEntries.push(entry);
      }
    }

    if (matchedEntries.length === 0) {
      throw new BrowserLicenseError(
        'License digital signature verification failed: the key is invalid, modified, or signed by an untrusted key.',
        'LICENSE_SIGNATURE_ERROR'
      );
    }

    const unpacked = unpackV2EnvelopeBrowser(envelope);

    if (verificationKeys.keyMap && unpacked.metadata.keyId !== null) {
      const signedKeyId = unpacked.metadata.keyId;
      const expectedKeyObj = verificationKeys.keyMap.get(signedKeyId);
      if (!expectedKeyObj) {
        if (!verificationKeys.hasSingleKey) {
          throw new BrowserLicenseError(
            `License keyId "${signedKeyId}" is not present in the configured publicKeys map.`,
            'LICENSE_SIGNATURE_ERROR'
          );
        }
      } else if (!matchedEntries.some((e) => e.keyId === signedKeyId)) {
        throw new BrowserLicenseError(
          `License signed keyId "${signedKeyId}" does not match the public key that verified the signature.`,
          'LICENSE_SIGNATURE_ERROR'
        );
      }
    }

    assertConstraintsMatch(unpacked, constraints);

    if (nowMs < unpacked.issuedAtMs - clockToleranceMs) {
      throw new BrowserLicenseError(
        'System clock appears to be set before the license issuance timestamp.',
        'LICENSE_CLOCK_ERROR'
      );
    }

    let data = null;
    if (!unpacked.isEncrypted) {
      const plainBytes = unpacked.isCompressed
        ? await inflateRawBounded(unpacked.bodyBytes, maxPayloadBytes)
        : unpacked.bodyBytes;

      if (plainBytes.length > maxPayloadBytes) {
        throw new BrowserLicenseError(
          `License payload (${plainBytes.length} bytes) exceeds maximum allowed limit (${maxPayloadBytes} bytes).`,
          'LICENSE_DECRYPTION_ERROR'
        );
      }

      const jsonStr = decodeStrictUtf8(plainBytes, 'payload');
      let parsed;
      try {
        parsed = JSON.parse(jsonStr);
      } catch {
        throw new BrowserLicenseError('License payload is not valid JSON.', 'LICENSE_DECRYPTION_ERROR');
      }

      if (!isPlainObject(parsed)) {
        throw new BrowserLicenseError('License payload must be a JSON object.', 'LICENSE_DECRYPTION_ERROR');
      }
      if (parsed.v !== PAYLOAD_SCHEMA_VERSION) {
        throw new BrowserLicenseError(
          `Unsupported license payload schema version: ${String(parsed.v)}.`,
          'LICENSE_VERSION_ERROR'
        );
      }
      if (!isPlainObject(parsed.d)) {
        throw new BrowserLicenseError('License payload data field is corrupted.', 'LICENSE_DECRYPTION_ERROR');
      }
      data = parsed.d;
    }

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
  } catch (err) {
    if (err instanceof BrowserLicenseError && LICENSE_DEFECT_CODES.has(err.code)) {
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
    throw err;
  }
}

module.exports = {
  BROWSER_VERIFY_ALLOWED_OPTIONS,
  BROWSER_CONFIG_ALLOWED_KEYS,
  MAX_INTERVAL_MS,
  MAX_INTERVAL_SECONDS,
  DEFAULT_INTERVAL_SECONDS,
  BrowserLicenseError,
  configure,
  resetConfiguration,
  getBrowserDefaultConfig,
  mergeBrowserConfig,
  assertAllowedBrowserOptions,
  validateIntervalSecondsBrowser,
  verifyBrowser,
  importEd25519PublicKey,
  parseNumericLicenseBrowser,
};
