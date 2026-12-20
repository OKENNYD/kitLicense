'use strict';

const crypto = require('node:crypto');
const { LicenseValidationError, LicenseMetadataError } = require('../errors');

const MAX_INTERVAL_MS = 2147483647; // Max 32-bit signed int for Node.js timers
const DEFAULT_INTERVAL_MS = 1000;
const DEFAULT_MAX_PAYLOAD_BYTES = 64 * 1024; // 64 KiB
const MAX_ALLOWED_PAYLOAD_BYTES = 1024 * 1024; // 1 MiB hard safety cap
const DEFAULT_CLOCK_TOLERANCE_MS = 60_000; // 60 seconds default tolerance for issuedAt skew
const MAX_JSON_DEPTH = 32;

// Strict ISO-8601 timestamp with explicit timezone offset (Z or ±HH:MM), years 0001..9999
const STRICT_ISO_8601_REGEX =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

/**
 * Check whether an object is a plain object (`Object.prototype` or `null` prototype).
 *
 * @param {unknown} value
 * @returns {boolean}
 */
function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Strictly validate that an options argument is a plain object.
 * Rejects arrays, Dates, Maps, Sets, Buffers, and custom class instances.
 *
 * @param {unknown} options
 * @returns {object}
 */
function validateOptionsObject(options) {
  if (!isPlainObject(options)) {
    throw new LicenseValidationError('Options must be a non-null plain object.');
  }
  return options;
}

/**
 * Strictly validate an optional boolean configuration option.
 * Rejects truthy/falsy non-booleans such as "false", 0, or 1.
 *
 * @param {unknown} value
 * @param {string} name
 * @param {boolean} defaultValue
 * @returns {boolean}
 */
function validateOptionalBoolean(value, name, defaultValue) {
  if (value === undefined) {
    return defaultValue;
  }
  if (typeof value !== 'boolean') {
    throw new LicenseValidationError(`Option "${name}" must be a boolean.`);
  }
  return value;
}

/**
 * Recursively validate a JSON-compatible value:
 * - Allows plain objects, arrays, strings, finite numbers, booleans, and null.
 * - Rejects circular references, BigInt, functions, symbols, undefined, NaN/Infinity,
 *   nested class instances (including Date, Map, Set, RegExp, Buffer), getter accessors,
 *   custom toJSON properties, and nesting deeper than MAX_JSON_DEPTH.
 *
 * @param {unknown} value
 * @param {Set<object>} ancestors
 * @param {number} depth
 * @param {string} path
 */
function validateJsonValueRecursive(value, ancestors, depth, path) {
  if (depth > MAX_JSON_DEPTH) {
    throw new LicenseValidationError(
      `License data exceeds maximum nesting depth of ${MAX_JSON_DEPTH} at "${path}".`
    );
  }

  if (value === null) {
    return;
  }

  const type = typeof value;
  if (type === 'string' || type === 'boolean') {
    return;
  }

  if (type === 'number') {
    if (!Number.isFinite(value)) {
      throw new LicenseValidationError(
        `License data at "${path}" must be a finite number (NaN and Infinity are not allowed).`
      );
    }
    return;
  }

  if (type === 'undefined') {
    throw new LicenseValidationError(
      `License data at "${path}" must not be undefined. Omit unset properties or use null.`
    );
  }

  if (type === 'bigint' || type === 'function' || type === 'symbol') {
    throw new LicenseValidationError(
      `License data at "${path}" contains unsupported ${type} value.`
    );
  }

  // Object or Array
  if (ancestors.has(value)) {
    throw new LicenseValidationError(
      `License data contains a circular reference at "${path}".`
    );
  }

  if (Array.isArray(value)) {
    if (Object.prototype.hasOwnProperty.call(value, 'toJSON')) {
      throw new LicenseValidationError(
        `License data at "${path}" must not define a custom toJSON property.`
      );
    }
    ancestors.add(value);
    try {
      for (let i = 0; i < value.length; i += 1) {
        if (!Object.prototype.hasOwnProperty.call(value, i)) {
          throw new LicenseValidationError(
            `License data at "${path}[${i}]" contains a sparse array hole (undefined).`
          );
        }
        const desc = Object.getOwnPropertyDescriptor(value, i);
        if (desc && (desc.get || desc.set)) {
          throw new LicenseValidationError(
            `License data at "${path}[${i}]" must not use getter/setter accessors.`
          );
        }
        validateJsonValueRecursive(value[i], ancestors, depth + 1, `${path}[${i}]`);
      }
    } finally {
      ancestors.delete(value);
    }
    return;
  }

  if (!isPlainObject(value)) {
    const ctorName =
      value && value.constructor && value.constructor.name
        ? value.constructor.name
        : 'Object';
    throw new LicenseValidationError(
      `License data at "${path}" must be a plain JSON-compatible object; received ${ctorName} instance.`
    );
  }

  const ownKeys = Object.keys(value);
  const symbolKeys = Object.getOwnPropertySymbols(value);
  if (symbolKeys.length > 0) {
    throw new LicenseValidationError(
      `License data at "${path}" must not contain Symbol property keys.`
    );
  }

  ancestors.add(value);
  try {
    for (const key of ownKeys) {
      if (key === 'toJSON') {
        throw new LicenseValidationError(
          `License data at "${path}.toJSON" must not define a custom toJSON property.`
        );
      }
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (desc && (desc.get || desc.set)) {
        throw new LicenseValidationError(
          `License data at "${path}.${key}" must not use getter/setter accessors.`
        );
      }
      validateJsonValueRecursive(value[key], ancestors, depth + 1, `${path}.${key}`);
    }
  } finally {
    ancestors.delete(value);
  }
}

/**
 * Strictly enforce that license data is a plain JSON-compatible object (recursively).
 *
 * @param {unknown} data
 * @returns {object}
 */
function validateData(data) {
  if (!isPlainObject(data)) {
    throw new LicenseValidationError(
      'License data must be a non-null plain object (class instances, Dates, Buffers, Maps, Sets, and arrays are not allowed as the root payload).'
    );
  }

  validateJsonValueRecursive(data, new Set(), 0, '$');
  return data;
}

/**
 * Validate symmetric encryption/authentication secret material.
 *
 * @param {unknown} secret
 * @param {string} [optionName='secret']
 * @returns {string|Buffer}
 */
function validateSecret(secret, optionName = 'secret') {
  if (Buffer.isBuffer(secret)) {
    if (secret.length === 0) {
      throw new LicenseValidationError(`Option "${optionName}" must not be an empty Buffer.`);
    }
    return secret;
  }

  if (typeof secret !== 'string' || secret.length === 0) {
    throw new LicenseValidationError(
      `Option "${optionName}" must be a non-empty string or Buffer.`
    );
  }

  return secret;
}

/**
 * Validate optional symmetric encryption key from either `options.encryptionKey` or `options.secret`.
 * Rejects ambiguous simultaneous use of both `secret` and `encryptionKey`.
 *
 * @param {object} options
 * @returns {{ key: string|Buffer|null, source: 'encryptionKey'|'secret'|null }}
 */
function resolveOptionalEncryptionKeyWithSource(options) {
  const hasEncryptionKey =
    options.encryptionKey !== undefined && options.encryptionKey !== null;
  const hasSecret = options.secret !== undefined && options.secret !== null;

  if (hasEncryptionKey && hasSecret) {
    throw new LicenseValidationError(
      'Options "secret" and "encryptionKey" cannot both be provided simultaneously. Use "encryptionKey" for v2 confidential payloads or "secret" for legacy v1 licenses.'
    );
  }

  if (hasEncryptionKey) {
    return { key: validateSecret(options.encryptionKey, 'encryptionKey'), source: 'encryptionKey' };
  }
  if (hasSecret) {
    return { key: validateSecret(options.secret, 'secret'), source: 'secret' };
  }
  return { key: null, source: null };
}

/**
 * Backward-compatible helper returning only the resolved key (or null).
 *
 * @param {object} options
 * @returns {string|Buffer|null}
 */
function resolveOptionalEncryptionKey(options) {
  return resolveOptionalEncryptionKeyWithSource(options).key;
}

/**
 * Validate a numeric millisecond timestamp is a safe integer within JavaScript's valid Date range.
 *
 * @param {number} value
 * @param {string} optionName
 * @returns {number}
 */
function validateDateTimestampNumber(value, optionName) {
  if (!Number.isSafeInteger(value)) {
    throw new LicenseValidationError(
      `Option "${optionName}" timestamp must be a safe integer in milliseconds.`
    );
  }

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new LicenseValidationError(
      `Option "${optionName}" timestamp is outside the valid Date range.`
    );
  }

  return value;
}

/**
 * Parse and validate a strict ISO-8601 date string (years 0001..9999, explicit timezone,
 * up to 9 fractional digits, no leap seconds, no calendar rollover, safe for low years 0001..0099).
 *
 * @param {string} value
 * @param {string} optionName
 * @returns {number}
 */
function parseStrictIsoString(value, optionName) {
  const match = STRICT_ISO_8601_REGEX.exec(value);
  if (!match) {
    throw new LicenseValidationError(
      `Option "${optionName}" must be a strict ISO-8601 timestamp with timezone (e.g. "2027-12-31T23:59:59Z"); received "${value}".`
    );
  }

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const tz = match[8];

  if (year < 1 || year > 9999) {
    throw new LicenseValidationError(
      `Option "${optionName}" year must be between 0001 and 9999: "${value}".`
    );
  }

  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    throw new LicenseValidationError(
      `Option "${optionName}" contains out-of-range calendar components: "${value}".`
    );
  }

  if (tz !== 'Z') {
    const tzHours = Number(tz.slice(1, 3));
    const tzMinutes = Number(tz.slice(4, 6));
    if (tzHours > 23 || tzMinutes > 59) {
      throw new LicenseValidationError(
        `Option "${optionName}" contains an invalid timezone offset: "${value}".`
      );
    }
  }

  // Use setUTCFullYear to avoid Date.UTC's special 1900+year behavior for years 0001..0099
  const checkUtc = new Date(0);
  checkUtc.setUTCFullYear(year, month - 1, day);
  if (
    checkUtc.getUTCFullYear() !== year ||
    checkUtc.getUTCMonth() !== month - 1 ||
    checkUtc.getUTCDate() !== day
  ) {
    throw new LicenseValidationError(
      `Option "${optionName}" is not a valid calendar date: "${value}".`
    );
  }

  const ms = Date.parse(value);
  if (Number.isNaN(ms) || !Number.isSafeInteger(ms)) {
    throw new LicenseValidationError(
      `Option "${optionName}" is outside the valid Date range: "${value}".`
    );
  }

  return ms;
}

/**
 * Parse and validate an optional date/timestamp into epoch milliseconds.
 *
 * @param {Date|string|number|null|undefined} value
 * @param {string} [optionName='expiry']
 * @returns {number|null}
 */
function parseTimestamp(value, optionName = 'expiry') {
  if (value === undefined || value === null) {
    return null;
  }

  if (value instanceof Date) {
    const ms = value.getTime();
    if (Number.isNaN(ms)) {
      throw new LicenseValidationError(`Option "${optionName}" is an invalid Date.`);
    }
    return ms;
  }

  if (typeof value === 'number') {
    return validateDateTimestampNumber(value, optionName);
  }

  if (typeof value === 'string') {
    if (value.trim().length === 0) {
      throw new LicenseValidationError(`Option "${optionName}" must not be an empty string.`);
    }
    return parseStrictIsoString(value, optionName);
  }

  throw new LicenseValidationError(
    `Option "${optionName}" must be a Date, strict ISO-8601 string, or safe integer epoch millisecond timestamp.`
  );
}

/**
 * Parse and validate an optional expiry date/timestamp into epoch milliseconds.
 *
 * @param {Date|string|number|null|undefined} expiry
 * @returns {number|null}
 */
function parseExpiry(expiry) {
  return parseTimestamp(expiry, 'expiry');
}

/**
 * Validate optional numeric digit length target (must be a positive multiple of 4).
 *
 * @param {unknown} length
 * @returns {number|null}
 */
function validateLength(length) {
  if (length === undefined || length === null) {
    return null;
  }

  if (typeof length !== 'number' || !Number.isSafeInteger(length) || length <= 0) {
    throw new LicenseValidationError('Option "length" must be a positive safe integer.');
  }

  if (length % 4 !== 0) {
    throw new LicenseValidationError(
      `Option "length" must be a multiple of 4 (for 4-digit groups); received ${length}.`
    );
  }

  return length;
}

/**
 * Validate optional watcher polling interval in milliseconds (must be a positive safe integer).
 *
 * @param {unknown} interval
 * @returns {number}
 */
function validateInterval(interval) {
  if (interval === undefined || interval === null) {
    return DEFAULT_INTERVAL_MS;
  }

  if (
    typeof interval !== 'number' ||
    !Number.isSafeInteger(interval) ||
    interval <= 0 ||
    interval > MAX_INTERVAL_MS
  ) {
    throw new LicenseValidationError(
      `Option "interval" must be a positive integer up to ${MAX_INTERVAL_MS} ms.`
    );
  }

  return interval;
}

/**
 * Validate maximum allowed payload size in bytes.
 *
 * @param {unknown} maxPayloadBytes
 * @returns {number}
 */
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
    throw new LicenseValidationError(
      `Option "maxPayloadBytes" must be a positive integer up to ${MAX_ALLOWED_PAYLOAD_BYTES} bytes.`
    );
  }

  return maxPayloadBytes;
}

/**
 * Validate clock skew tolerance in milliseconds.
 *
 * @param {unknown} clockToleranceMs
 * @returns {number}
 */
function validateClockTolerance(clockToleranceMs) {
  if (clockToleranceMs === undefined || clockToleranceMs === null) {
    return DEFAULT_CLOCK_TOLERANCE_MS;
  }

  if (
    typeof clockToleranceMs !== 'number' ||
    !Number.isFinite(clockToleranceMs) ||
    clockToleranceMs < 0
  ) {
    throw new LicenseValidationError(
      'Option "clockToleranceMs" must be a non-negative finite number.'
    );
  }

  return clockToleranceMs;
}

/**
 * Validate or generate a unique license ID.
 *
 * @param {unknown} licenseId
 * @returns {string}
 */
function validateLicenseId(licenseId) {
  if (licenseId === undefined || licenseId === null) {
    return crypto.randomUUID();
  }

  if (typeof licenseId !== 'string' || licenseId.trim().length === 0) {
    throw new LicenseValidationError('Option "licenseId" must be a non-empty string.');
  }

  const byteLen = Buffer.byteLength(licenseId, 'utf8');
  if (byteLen > 128) {
    throw new LicenseValidationError('Option "licenseId" must not exceed 128 UTF-8 bytes.');
  }

  return licenseId;
}

/**
 * Validate a bounded non-empty metadata string.
 *
 * @param {unknown} value
 * @param {string} name
 * @param {number} maxLen
 * @returns {string|undefined}
 */
function validateOptionalString(value, name, maxLen) {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new LicenseValidationError(`Option "${name}" must be a non-empty string.`);
  }
  if (value.length > maxLen) {
    throw new LicenseValidationError(`Option "${name}" must not exceed ${maxLen} characters.`);
  }
  return value;
}

/**
 * Validate optional v2 license metadata fields for generate().
 *
 * @param {object} options
 * @returns {object|null}
 */
function validateMetadataOptions(options) {
  const meta = {};
  let hasAny = false;

  const product = validateOptionalString(options.product, 'product', 128);
  if (product !== undefined) {
    meta.product = product;
    hasAny = true;
  }

  const customer = validateOptionalString(options.customer, 'customer', 128);
  if (customer !== undefined) {
    meta.customer = customer;
    hasAny = true;
  }

  const plan = validateOptionalString(options.plan, 'plan', 64);
  if (plan !== undefined) {
    meta.plan = plan;
    hasAny = true;
  }

  const keyId = validateOptionalString(options.keyId, 'keyId', 64);
  if (keyId !== undefined) {
    meta.keyId = keyId;
    hasAny = true;
  }

  const machineId = validateOptionalString(options.machineId, 'machineId', 128);
  if (machineId !== undefined) {
    meta.machineId = machineId;
    hasAny = true;
  }

  if (options.features !== undefined && options.features !== null) {
    if (!Array.isArray(options.features)) {
      throw new LicenseValidationError('Option "features" must be an array of non-empty strings.');
    }
    if (options.features.length > 256) {
      throw new LicenseValidationError('Option "features" must not contain more than 256 entries.');
    }
    const normalizedFeatures = [];
    const seen = new Set();
    for (const feat of options.features) {
      if (typeof feat !== 'string' || feat.trim().length === 0 || feat.length > 64) {
        throw new LicenseValidationError(
          'Each entry in option "features" must be a non-empty string up to 64 characters.'
        );
      }
      if (!seen.has(feat)) {
        seen.add(feat);
        normalizedFeatures.push(feat);
      }
    }
    meta.features = normalizedFeatures;
    hasAny = true;
  }

  return hasAny ? meta : null;
}

/**
 * Validate optional revocation checker (`revokedLicenseIds`: string[] | Set<string> | sync boolean predicate).
 *
 * @param {unknown} revoked
 * @returns {((licenseId: string) => boolean)|null}
 */
function normalizeRevocationChecker(revoked) {
  if (revoked === undefined || revoked === null) {
    return null;
  }

  if (typeof revoked === 'function') {
    return (licenseId) => {
      const result = revoked(licenseId);
      if (typeof result !== 'boolean') {
        throw new LicenseValidationError(
          'Option "revokedLicenseIds" predicate must synchronously return a boolean (Promises and non-booleans are not supported).'
        );
      }
      return result;
    };
  }

  if (revoked instanceof Set) {
    for (const item of revoked) {
      if (typeof item !== 'string' || item.trim().length === 0) {
        throw new LicenseValidationError(
          'Each entry in option "revokedLicenseIds" Set must be a non-empty string.'
        );
      }
    }
    return (id) => revoked.has(id);
  }

  if (Array.isArray(revoked)) {
    const set = new Set();
    for (const item of revoked) {
      if (typeof item !== 'string' || item.trim().length === 0) {
        throw new LicenseValidationError(
          'Each entry in option "revokedLicenseIds" must be a non-empty string.'
        );
      }
      set.add(item);
    }
    return (id) => set.has(id);
  }

  throw new LicenseValidationError(
    'Option "revokedLicenseIds" must be an array of strings, a Set of strings, or a synchronous boolean predicate function.'
  );
}

/**
 * Validate optional metadata matching constraints passed to verify() / dcrypt() / watch().
 *
 * @param {object} options
 */
function validateMetadataConstraints(options) {
  const product = validateOptionalString(options.product, 'product', 128);
  const customer = validateOptionalString(options.customer, 'customer', 128);
  const licenseId = validateOptionalString(options.licenseId, 'licenseId', 128);
  const machineId = validateOptionalString(options.machineId, 'machineId', 128);
  const isRevoked = normalizeRevocationChecker(options.revokedLicenseIds);

  let plan;
  if (options.plan !== undefined && options.plan !== null) {
    if (typeof options.plan === 'string') {
      plan = [validateOptionalString(options.plan, 'plan', 64)];
    } else if (Array.isArray(options.plan) && options.plan.length > 0) {
      plan = options.plan.map((p) => validateOptionalString(p, 'plan', 64));
    } else {
      throw new LicenseValidationError(
        'Option "plan" must be a non-empty string or non-empty array of strings.'
      );
    }
  }

  let requiredFeatures;
  if (options.requiredFeatures !== undefined && options.requiredFeatures !== null) {
    if (!Array.isArray(options.requiredFeatures)) {
      throw new LicenseValidationError(
        'Option "requiredFeatures" must be an array of non-empty strings.'
      );
    }
    requiredFeatures = options.requiredFeatures.map((f) =>
      validateOptionalString(f, 'requiredFeatures', 64)
    );
  }

  const hasConstraints = Boolean(
    product ||
      customer ||
      plan ||
      licenseId ||
      machineId ||
      isRevoked ||
      (requiredFeatures && requiredFeatures.length > 0)
  );

  return {
    product,
    customer,
    plan,
    requiredFeatures,
    licenseId,
    machineId,
    isRevoked,
    hasConstraints,
  };
}

/**
 * Assert that a license's metadata matches all verification constraints and is not revoked.
 *
 * @param {{ licenseId: string|null, metadata: { product: string|null, customer: string|null, plan: string|null, features: string[], machineId?: string|null }|null }} info
 * @param {ReturnType<typeof validateMetadataConstraints>} constraints
 */
function assertMetadataMatches(info, constraints) {
  if (!constraints.hasConstraints) {
    return;
  }

  const meta = info.metadata || {
    product: null,
    customer: null,
    plan: null,
    features: [],
    machineId: null,
  };

  if (constraints.isRevoked && info.licenseId && constraints.isRevoked(info.licenseId)) {
    throw new LicenseMetadataError(`License "${info.licenseId}" has been revoked.`, {
      field: 'revoked',
      licenseId: info.licenseId,
    });
  }

  if (constraints.licenseId && info.licenseId !== constraints.licenseId) {
    throw new LicenseMetadataError(
      `License ID mismatch: expected "${constraints.licenseId}", received "${info.licenseId ?? 'none'}".`,
      { field: 'licenseId', expected: constraints.licenseId, actual: info.licenseId }
    );
  }

  if (constraints.product && meta.product !== constraints.product) {
    throw new LicenseMetadataError(
      `License product mismatch: expected "${constraints.product}", received "${meta.product ?? 'none'}".`,
      { field: 'product', expected: constraints.product, actual: meta.product }
    );
  }

  if (constraints.customer && meta.customer !== constraints.customer) {
    throw new LicenseMetadataError(
      `License customer mismatch: expected "${constraints.customer}", received "${meta.customer ?? 'none'}".`,
      { field: 'customer', expected: constraints.customer, actual: meta.customer }
    );
  }

  if (constraints.machineId && meta.machineId !== constraints.machineId) {
    throw new LicenseMetadataError(
      `License machine binding mismatch: expected "${constraints.machineId}", received "${meta.machineId ?? 'none'}".`,
      { field: 'machineId', expected: constraints.machineId, actual: meta.machineId }
    );
  }

  if (constraints.plan && !constraints.plan.includes(meta.plan)) {
    throw new LicenseMetadataError(
      `License plan mismatch: expected one of [${constraints.plan.join(', ')}], received "${meta.plan ?? 'none'}".`,
      { field: 'plan', expected: constraints.plan, actual: meta.plan }
    );
  }

  if (constraints.requiredFeatures && constraints.requiredFeatures.length > 0) {
    const featureSet = new Set(meta.features || []);
    const missing = constraints.requiredFeatures.filter((f) => !featureSet.has(f));
    if (missing.length > 0) {
      throw new LicenseMetadataError(
        `License is missing required feature(s): ${missing.join(', ')}.`,
        { field: 'features', missing, actual: meta.features || [] }
      );
    }
  }
}

/**
 * Resolve the current time in epoch milliseconds, supporting an optional
 * custom clock function, Date, or safe integer timestamp.
 *
 * @param {Date|number|(() => Date|number)|undefined} now
 * @returns {number}
 */
function resolveNow(now) {
  if (now === undefined || now === null) {
    return Date.now();
  }

  const value = typeof now === 'function' ? now() : now;

  if (value instanceof Date) {
    const ms = value.getTime();
    if (Number.isNaN(ms)) {
      throw new LicenseValidationError('Option "now" resolved to an invalid Date.');
    }
    return ms;
  }

  if (typeof value === 'number') {
    return validateDateTimestampNumber(value, 'now');
  }

  throw new LicenseValidationError(
    'Option "now" must be a Date, safe integer timestamp, or function returning one.'
  );
}

module.exports = {
  DEFAULT_INTERVAL_MS,
  MAX_INTERVAL_MS,
  DEFAULT_MAX_PAYLOAD_BYTES,
  MAX_ALLOWED_PAYLOAD_BYTES,
  DEFAULT_CLOCK_TOLERANCE_MS,
  MAX_JSON_DEPTH,
  STRICT_ISO_8601_REGEX,
  isPlainObject,
  validateOptionsObject,
  validateOptionalBoolean,
  validateData,
  validateSecret,
  resolveOptionalEncryptionKey,
  resolveOptionalEncryptionKeyWithSource,
  parseTimestamp,
  parseExpiry,
  validateLength,
  validateInterval,
  validateMaxPayloadBytes,
  validateClockTolerance,
  validateLicenseId,
  validateMetadataOptions,
  validateMetadataConstraints,
  assertMetadataMatches,
  resolveNow,
};
