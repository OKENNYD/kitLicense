'use strict';

const crypto = require('node:crypto');
const { LicenseValidationError, LicenseMetadataError } = require('../errors');

const MAX_INTERVAL_MS = 2147483647; // Max 32-bit signed int for Node.js timers
const MAX_INTERVAL_SECONDS = Math.floor(MAX_INTERVAL_MS / 1000); // 2,147,483 seconds
const DEFAULT_INTERVAL_SECONDS = 1; // 1 second
const DEFAULT_INTERVAL_MS = 1000;
const DEFAULT_MAX_PAYLOAD_BYTES = 64 * 1024; // 64 KiB
const MAX_ALLOWED_PAYLOAD_BYTES = 1024 * 1024; // 1 MiB hard safety cap
const DEFAULT_CLOCK_TOLERANCE_MS = 60_000; // 60 seconds default tolerance for issuedAt skew
const MAX_JSON_DEPTH = 32;

// Strict ISO-8601 timestamp with explicit timezone offset (Z or ±HH:MM), years 0001..9999
const STRICT_ISO_8601_REGEX =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

// Application-specific fields that belong in `data` (not in `options`)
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
 * Reject unknown or misplaced application-specific keys in an options object.
 *
 * @param {object} options
 * @param {Set<string>} allowedKeys
 * @param {string} contextName
 */
function assertAllowedOptionKeys(options, allowedKeys, contextName) {
  for (const key of Object.keys(options)) {
    if (allowedKeys.has(key)) {
      continue;
    }
    if (APPLICATION_DATA_FIELDS.has(key)) {
      throw new LicenseValidationError(
        `Option "${key}" is application-specific metadata and is not allowed in ${contextName} options. Pass application fields inside the "data" payload and inspect "result.data" after verification.`,
        { option: key, context: contextName }
      );
    }
    throw new LicenseValidationError(
      `Unsupported option "${key}" passed to ${contextName}.`,
      { option: key, context: contextName }
    );
  }
}

/**
 * Strictly validate an optional boolean configuration option.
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
 * Recursively validate a JSON-compatible value.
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
 * Return only the resolved symmetric key (or null).
 *
 * @param {object} options
 * @returns {string|Buffer|null}
 */
function resolveOptionalEncryptionKey(options) {
  return resolveOptionalEncryptionKeyWithSource(options).key;
}

/**
 * Validate a numeric millisecond timestamp is a safe integer within JavaScript's valid Date range.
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
 * up to 9 fractional digits, no leap seconds, no calendar rollover, safe for years 0001..0099).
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

function parseExpiry(expiry) {
  return parseTimestamp(expiry, 'expiry');
}

/**
 * Validate optional numeric digit length target (must be a positive multiple of 4).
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
 * Validate watcher polling interval in **seconds** and convert to whole milliseconds.
 * Accepts positive numbers in seconds up to `MAX_INTERVAL_SECONDS` (2,147,483s),
 * requiring exact millisecond resolution (e.g. `30`, `1`, `0.5`, `0.025`).
 *
 * @param {unknown} intervalSeconds
 * @returns {{ intervalSeconds: number, intervalMs: number }}
 */
function validateIntervalSeconds(intervalSeconds) {
  if (intervalSeconds === undefined || intervalSeconds === null) {
    return {
      intervalSeconds: DEFAULT_INTERVAL_SECONDS,
      intervalMs: DEFAULT_INTERVAL_MS,
    };
  }

  if (
    typeof intervalSeconds !== 'number' ||
    !Number.isFinite(intervalSeconds) ||
    intervalSeconds <= 0 ||
    intervalSeconds > MAX_INTERVAL_SECONDS
  ) {
    throw new LicenseValidationError(
      `Option "interval" must be a positive number of seconds up to ${MAX_INTERVAL_SECONDS}.`
    );
  }

  const rawMs = intervalSeconds * 1000;
  const intervalMs = Math.round(rawMs);
  if (
    intervalMs < 1 ||
    intervalMs > MAX_INTERVAL_MS ||
    Math.abs(rawMs - intervalMs) > 1e-9
  ) {
    throw new LicenseValidationError(
      'Option "interval" (in seconds) must resolve to a whole positive number of milliseconds (minimum 0.001 seconds).'
    );
  }

  return { intervalSeconds, intervalMs };
}

/**
 * Validate maximum allowed payload size in bytes.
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
 * Validate cryptographic envelope metadata for generate() (`keyId` only).
 * Application-specific metadata belongs in the `data` payload.
 *
 * @param {object} options
 * @returns {{ keyId: string }|null}
 */
function validateEnvelopeMetadataOptions(options) {
  const keyId = validateOptionalString(options.keyId, 'keyId', 64);
  return keyId !== undefined ? { keyId } : null;
}

/**
 * Validate optional revocation checker (`revokedLicenseIds`: string[] | Set<string> | sync boolean predicate).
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
 * Validate verification-level identity/revocation constraints (`licenseId` and `revokedLicenseIds`).
 * Application-specific constraints are checked by the application on `result.data`.
 */
function validateVerificationConstraints(options) {
  const licenseId = validateOptionalString(options.licenseId, 'licenseId', 128);
  const isRevoked = normalizeRevocationChecker(options.revokedLicenseIds);
  const hasConstraints = Boolean(licenseId || isRevoked);
  return { licenseId, isRevoked, hasConstraints };
}

/**
 * Assert licenseId and revocation constraints match.
 */
function assertVerificationConstraintsMatch(info, constraints) {
  if (!constraints.hasConstraints) {
    return;
  }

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
}

/**
 * Resolve the current time in epoch milliseconds.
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
  DEFAULT_INTERVAL_SECONDS,
  DEFAULT_INTERVAL_MS,
  MAX_INTERVAL_MS,
  MAX_INTERVAL_SECONDS,
  DEFAULT_MAX_PAYLOAD_BYTES,
  MAX_ALLOWED_PAYLOAD_BYTES,
  DEFAULT_CLOCK_TOLERANCE_MS,
  MAX_JSON_DEPTH,
  STRICT_ISO_8601_REGEX,
  APPLICATION_DATA_FIELDS,
  isPlainObject,
  validateOptionsObject,
  assertAllowedOptionKeys,
  validateOptionalBoolean,
  validateData,
  validateSecret,
  resolveOptionalEncryptionKey,
  resolveOptionalEncryptionKeyWithSource,
  parseTimestamp,
  parseExpiry,
  validateLength,
  validateIntervalSeconds,
  validateMaxPayloadBytes,
  validateClockTolerance,
  validateLicenseId,
  validateEnvelopeMetadataOptions,
  validateVerificationConstraints,
  assertVerificationConstraintsMatch,
  resolveNow,
};
