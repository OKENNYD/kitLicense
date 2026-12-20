'use strict';

const {
  normalizePrivateKey,
  normalizeVerificationKeys,
  validateSalt,
  validateV2EncryptionKey,
} = require('./crypto/keys');
const {
  validateOptionsObject,
  assertAllowedOptionKeys,
  validateOptionalBoolean,
  resolveOptionalEncryptionKeyWithSource,
  validateIntervalSeconds,
  validateMaxPayloadBytes,
  validateClockTolerance,
  validateVerificationConstraints,
} = require('./utils/validation');
const { LicenseValidationError, LicenseKeyError } = require('./errors');

const CONFIG_ALLOWED_KEYS = new Set([
  'privateKey',
  'publicKey',
  'publicKeys',
  'encryptionKey',
  'secret',
  'salt',
  'interval',
  'clockToleranceMs',
  'maxPayloadBytes',
  'allowLegacyV1',
  'revokedLicenseIds',
]);

/**
 * Validate a configuration object before accepting it.
 *
 * @param {object} config
 * @returns {object} Normalized configuration snapshot
 */
function validateConfigObject(config) {
  const opts = validateOptionsObject(config);
  assertAllowedOptionKeys(opts, CONFIG_ALLOWED_KEYS, 'configure()');

  if (Object.keys(opts).length === 0) {
    throw new LicenseValidationError(
      'configure() requires at least one configuration option (e.g. "publicKey", "privateKey", or "encryptionKey").'
    );
  }

  // Prevent exposing private signing keys in browser-like global contexts
  if (
    opts.privateKey !== undefined &&
    opts.privateKey !== null &&
    typeof globalThis.window !== 'undefined' &&
    typeof globalThis.document !== 'undefined'
  ) {
    throw new LicenseKeyError(
      'Private signing keys must not be configured in browser environments.'
    );
  }

  if (opts.privateKey !== undefined && opts.privateKey !== null) {
    normalizePrivateKey(opts.privateKey);
  }

  normalizeVerificationKeys(opts);

  const { key: encKey, source: encSource } = resolveOptionalEncryptionKeyWithSource(opts);
  if (encSource === 'encryptionKey') {
    validateV2EncryptionKey(encKey);
  }

  validateSalt(opts.salt);
  validateIntervalSeconds(opts.interval);
  validateMaxPayloadBytes(opts.maxPayloadBytes);
  validateClockTolerance(opts.clockToleranceMs);
  validateOptionalBoolean(opts.allowLegacyV1, 'allowLegacyV1', true);
  validateVerificationConstraints(opts);

  return { ...opts };
}

/**
 * Merge explicit function-level options over a base configuration with clean key precedence:
 * - Explicit `publicKey` or `publicKeys` replaces configured `publicKey`/`publicKeys`.
 * - Explicit `encryptionKey` or `secret` replaces configured `encryptionKey`/`secret`.
 * - Explicit `privateKey` replaces configured `privateKey`.
 *
 * @param {object} baseConfig
 * @param {object|undefined} explicitOptions
 * @param {Set<string>} allowedKeys
 * @returns {object}
 */
function mergeWithConfig(baseConfig, explicitOptions, allowedKeys) {
  const merged = {};

  // Copy only keys relevant to this operation from baseConfig
  for (const key of Object.keys(baseConfig)) {
    if (allowedKeys.has(key) && baseConfig[key] !== undefined) {
      merged[key] = baseConfig[key];
    }
  }

  if (explicitOptions === undefined) {
    return merged;
  }

  const explicit = validateOptionsObject(explicitOptions);

  // If explicit options provide publicKey or publicKeys, replace configured verification keys cleanly
  if (explicit.publicKey !== undefined || explicit.publicKeys !== undefined) {
    delete merged.publicKey;
    delete merged.publicKeys;
  }

  // If explicit options provide encryptionKey or secret, replace configured symmetric key cleanly
  if (explicit.encryptionKey !== undefined || explicit.secret !== undefined) {
    delete merged.encryptionKey;
    delete merged.secret;
  }

  // If explicit options provide privateKey, replace configured privateKey cleanly
  if (explicit.privateKey !== undefined) {
    delete merged.privateKey;
  }

  for (const [k, v] of Object.entries(explicit)) {
    merged[k] = v;
  }

  return merged;
}

// Module-level default configuration store
let defaultConfig = Object.freeze({});

/**
 * Configure default cryptographic keys and settings for `@okennyd/kisense`.
 * Explicit options passed to `generate()`, `verify()`, `dcrypt()`, or `watch()`
 * always override configured defaults.
 *
 * For multi-tenant or isolated instances, prefer `createLicenseClient(config)`.
 *
 * @param {object} config
 */
function configure(config) {
  const validated = validateConfigObject(config);
  defaultConfig = Object.freeze(validated);
}

/**
 * Clear all module-level configured defaults.
 */
function resetConfiguration() {
  defaultConfig = Object.freeze({});
}

/**
 * Internal accessor for module-level default configuration.
 * @returns {object}
 */
function getDefaultConfig() {
  return defaultConfig;
}

module.exports = {
  CONFIG_ALLOWED_KEYS,
  validateConfigObject,
  mergeWithConfig,
  configure,
  resetConfiguration,
  getDefaultConfig,
};
