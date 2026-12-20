'use strict';

const crypto = require('node:crypto');
const { LicenseValidationError, LicenseKeyError, LicenseDecryptionError } = require('../errors');

const DEFAULT_SALT = Buffer.from('kit-license:v1:salt', 'utf8');
const KEY_INFO = Buffer.from('kit-license:v1:aes-256-gcm', 'utf8');
const KEY_INFO_V2 = Buffer.from('kit-license:v2:aes-256-gcm', 'utf8');
const KEY_LENGTH = 32; // 256 bits
const MIN_PASSPHRASE_LENGTH = 12;
const SCRYPT_SALT_LENGTH = 16;
const MAX_PUBLIC_KEYS = 32;

// Versioned, bounded scrypt KDF parameter profiles
const SCRYPT_PROFILE_V1 = 0x01;
const SCRYPT_PROFILES = Object.freeze({
  [SCRYPT_PROFILE_V1]: Object.freeze({
    N: 16384,
    r: 8,
    p: 1,
    maxmem: 32 * 1024 * 1024,
  }),
});

/**
 * Generate a cryptographically secure random 32-byte (256-bit) symmetric encryption key
 * suitable for AES-256-GCM confidential payload encryption.
 *
 * @returns {Buffer}
 */
function generateEncryptionKey() {
  return crypto.randomBytes(KEY_LENGTH);
}

/**
 * Validate optional custom salt material.
 *
 * @param {unknown} salt
 * @returns {Buffer}
 */
function validateSalt(salt) {
  if (salt === undefined || salt === null) {
    return DEFAULT_SALT;
  }
  if (Buffer.isBuffer(salt)) {
    return salt;
  }
  if (typeof salt === 'string') {
    return Buffer.from(salt, 'utf8');
  }
  throw new LicenseValidationError('Option "salt" must be a string or Buffer.');
}

/**
 * Legacy v1 HKDF-SHA256 key derivation (retained for v1 backward compatibility).
 *
 * @param {string|Buffer} secret
 * @param {string|Buffer} [salt]
 * @param {Buffer} [info]
 * @returns {Buffer} 32-byte encryption key
 */
function deriveKey(secret, salt = DEFAULT_SALT, info = KEY_INFO) {
  let ikm;
  if (Buffer.isBuffer(secret)) {
    ikm = secret;
  } else if (typeof secret === 'string') {
    ikm = Buffer.from(secret, 'utf8');
  } else {
    throw new LicenseKeyError('Encryption secret must be a non-empty string or Buffer.');
  }

  if (ikm.length === 0) {
    throw new LicenseKeyError('Encryption secret must not be empty.');
  }

  const saltBuf = validateSalt(salt);
  const derived = crypto.hkdfSync('sha256', ikm, saltBuf, info, KEY_LENGTH);
  return Buffer.from(derived);
}

/**
 * Validate v2 encryption key material consistently for both generation and decryption:
 * - Buffers must be at least 32 bytes (256 bits) of high-entropy key material.
 * - Passphrase strings must be at least 12 characters (hardened via scrypt with random salt).
 *
 * @param {unknown} encryptionKey
 */
function validateV2EncryptionKey(encryptionKey) {
  if (Buffer.isBuffer(encryptionKey)) {
    if (encryptionKey.length < KEY_LENGTH) {
      throw new LicenseKeyError(
        `Binary encryption key must be at least ${KEY_LENGTH} bytes (256 bits); received ${encryptionKey.length} bytes. Use generateEncryptionKey().`
      );
    }
    return;
  }

  if (typeof encryptionKey === 'string') {
    if (encryptionKey.length < MIN_PASSPHRASE_LENGTH) {
      throw new LicenseKeyError(
        `Encryption passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters long (or provide a 32-byte Buffer from generateEncryptionKey()).`
      );
    }
    return;
  }

  throw new LicenseKeyError(
    'Encryption key must be a 32-byte Buffer or a passphrase string (minimum 12 characters).'
  );
}

/**
 * Look up and validate a versioned scrypt parameter profile.
 *
 * @param {number} profileId
 * @returns {{ N: number, r: number, p: number, maxmem: number }}
 */
function getScryptProfile(profileId) {
  const profile = SCRYPT_PROFILES[profileId];
  if (!profile) {
    throw new LicenseDecryptionError(
      `Unsupported scrypt KDF parameter profile: ${String(profileId)}.`
    );
  }
  return profile;
}

/**
 * Synchronously derive a 256-bit AES key from a passphrase using scrypt.
 * Does NOT use any global cache; callers such as LicenseWatcher may pass a
 * controlled instance-scoped `keyCache` Map that is zero-filled on destroy().
 *
 * @param {string} passphrase
 * @param {Buffer} kdfSalt 16-byte random salt
 * @param {number} [profileId=SCRYPT_PROFILE_V1]
 * @param {Map<string, Buffer>} [keyCache]
 * @returns {Buffer}
 */
function deriveKeyWithScryptSync(passphrase, kdfSalt, profileId = SCRYPT_PROFILE_V1, keyCache) {
  const params = getScryptProfile(profileId);
  const cacheKey = keyCache ? `${profileId}:${kdfSalt.toString('hex')}` : null;

  if (keyCache && cacheKey && keyCache.has(cacheKey)) {
    return keyCache.get(cacheKey);
  }

  const derived = crypto.scryptSync(passphrase, kdfSalt, KEY_LENGTH, params);

  if (keyCache && cacheKey) {
    if (keyCache.size >= 8) {
      const oldestKey = keyCache.keys().next().value;
      const oldestBuf = keyCache.get(oldestKey);
      if (Buffer.isBuffer(oldestBuf)) {
        oldestBuf.fill(0);
      }
      keyCache.delete(oldestKey);
    }
    keyCache.set(cacheKey, derived);
  }

  return derived;
}

/**
 * Asynchronously derive a 256-bit AES key from a passphrase using non-blocking crypto.scrypt.
 *
 * @param {string} passphrase
 * @param {Buffer} kdfSalt 16-byte random salt
 * @param {number} [profileId=SCRYPT_PROFILE_V1]
 * @returns {Promise<Buffer>}
 */
function deriveKeyWithScryptAsync(passphrase, kdfSalt, profileId = SCRYPT_PROFILE_V1) {
  const params = getScryptProfile(profileId);
  return new Promise((resolve, reject) => {
    crypto.scrypt(passphrase, kdfSalt, KEY_LENGTH, params, (err, derived) => {
      if (err) {
        reject(err);
      } else {
        resolve(derived);
      }
    });
  });
}

/**
 * Synchronously prepare a v2 AES-256-GCM key for encrypting.
 *
 * @param {string|Buffer} encryptionKey
 * @param {string|Buffer} [customSalt]
 * @returns {{ key: Buffer, keyMode: 0|1, kdfProfile: number|null, kdfSalt: Buffer|null }}
 */
function prepareV2EncryptionKey(encryptionKey, customSalt) {
  validateV2EncryptionKey(encryptionKey);

  if (Buffer.isBuffer(encryptionKey)) {
    const saltBuf = validateSalt(customSalt);
    const derived = Buffer.from(
      crypto.hkdfSync('sha256', encryptionKey, saltBuf, KEY_INFO_V2, KEY_LENGTH)
    );
    return { key: derived, keyMode: 0, kdfProfile: null, kdfSalt: null };
  }

  const kdfSalt = crypto.randomBytes(SCRYPT_SALT_LENGTH);
  const key = deriveKeyWithScryptSync(encryptionKey, kdfSalt, SCRYPT_PROFILE_V1);
  return { key, keyMode: 1, kdfProfile: SCRYPT_PROFILE_V1, kdfSalt };
}

/**
 * Asynchronously prepare a v2 AES-256-GCM key for encrypting (non-blocking scrypt).
 *
 * @param {string|Buffer} encryptionKey
 * @param {string|Buffer} [customSalt]
 * @returns {Promise<{ key: Buffer, keyMode: 0|1, kdfProfile: number|null, kdfSalt: Buffer|null }>}
 */
async function prepareV2EncryptionKeyAsync(encryptionKey, customSalt) {
  validateV2EncryptionKey(encryptionKey);

  if (Buffer.isBuffer(encryptionKey)) {
    const saltBuf = validateSalt(customSalt);
    const derived = Buffer.from(
      crypto.hkdfSync('sha256', encryptionKey, saltBuf, KEY_INFO_V2, KEY_LENGTH)
    );
    return { key: derived, keyMode: 0, kdfProfile: null, kdfSalt: null };
  }

  const kdfSalt = crypto.randomBytes(SCRYPT_SALT_LENGTH);
  const key = await deriveKeyWithScryptAsync(encryptionKey, kdfSalt, SCRYPT_PROFILE_V1);
  return { key, keyMode: 1, kdfProfile: SCRYPT_PROFILE_V1, kdfSalt };
}

/**
 * Synchronously re-derive a v2 AES-256-GCM decryption key with consistent key validation.
 *
 * @param {string|Buffer} encryptionKey
 * @param {number} keyMode 0 (raw >=32B key + HKDF) or 1 (passphrase + scrypt)
 * @param {number|null} kdfProfile
 * @param {Buffer|null} kdfSalt
 * @param {string|Buffer} [customSalt]
 * @param {Map<string, Buffer>} [keyCache] Optional instance-scoped watcher cache
 * @returns {Buffer}
 */
function resolveV2DecryptionKey(encryptionKey, keyMode, kdfProfile, kdfSalt, customSalt, keyCache) {
  validateV2EncryptionKey(encryptionKey);

  if (keyMode === 0) {
    if (!Buffer.isBuffer(encryptionKey)) {
      throw new LicenseDecryptionError(
        'This license was encrypted with a 32-byte binary key, not a passphrase string.'
      );
    }
    const saltBuf = validateSalt(customSalt);
    return Buffer.from(crypto.hkdfSync('sha256', encryptionKey, saltBuf, KEY_INFO_V2, KEY_LENGTH));
  }

  if (keyMode === 1) {
    if (typeof encryptionKey !== 'string') {
      throw new LicenseDecryptionError(
        'This license was encrypted with a passphrase string, not a binary Buffer key.'
      );
    }
    if (!Buffer.isBuffer(kdfSalt) || kdfSalt.length !== SCRYPT_SALT_LENGTH) {
      throw new LicenseDecryptionError('Encrypted license payload is missing a valid scrypt salt.');
    }
    return deriveKeyWithScryptSync(encryptionKey, kdfSalt, kdfProfile, keyCache);
  }

  throw new LicenseDecryptionError(`Unsupported encryption key derivation mode: ${keyMode}.`);
}

/**
 * Asynchronously re-derive a v2 AES-256-GCM decryption key (non-blocking scrypt).
 *
 * @param {string|Buffer} encryptionKey
 * @param {number} keyMode
 * @param {number|null} kdfProfile
 * @param {Buffer|null} kdfSalt
 * @param {string|Buffer} [customSalt]
 * @returns {Promise<Buffer>}
 */
async function resolveV2DecryptionKeyAsync(encryptionKey, keyMode, kdfProfile, kdfSalt, customSalt) {
  validateV2EncryptionKey(encryptionKey);

  if (keyMode === 0) {
    if (!Buffer.isBuffer(encryptionKey)) {
      throw new LicenseDecryptionError(
        'This license was encrypted with a 32-byte binary key, not a passphrase string.'
      );
    }
    const saltBuf = validateSalt(customSalt);
    return Buffer.from(crypto.hkdfSync('sha256', encryptionKey, saltBuf, KEY_INFO_V2, KEY_LENGTH));
  }

  if (keyMode === 1) {
    if (typeof encryptionKey !== 'string') {
      throw new LicenseDecryptionError(
        'This license was encrypted with a passphrase string, not a binary Buffer key.'
      );
    }
    if (!Buffer.isBuffer(kdfSalt) || kdfSalt.length !== SCRYPT_SALT_LENGTH) {
      throw new LicenseDecryptionError('Encrypted license payload is missing a valid scrypt salt.');
    }
    return deriveKeyWithScryptAsync(encryptionKey, kdfSalt, kdfProfile);
  }

  throw new LicenseDecryptionError(`Unsupported encryption key derivation mode: ${keyMode}.`);
}

/**
 * Generate a fresh Ed25519 key pair for v2 license signing (private) and verification (public).
 *
 * @param {object} [options]
 * @param {'pem'|'der'|'keyObject'} [options.format='pem'] Output key encoding format.
 * @returns {{ publicKey: string|Buffer|crypto.KeyObject, privateKey: string|Buffer|crypto.KeyObject, algorithm: 'ed25519' }}
 */
function generateKeyPair(options = {}) {
  if (typeof options !== 'object' || options === null || Array.isArray(options)) {
    throw new LicenseValidationError('Options for generateKeyPair() must be an object.');
  }
  const proto = Object.getPrototypeOf(options);
  if (proto !== Object.prototype && proto !== null) {
    throw new LicenseValidationError('Options for generateKeyPair() must be a plain object.');
  }

  const format = options.format ?? 'pem';
  if (format !== 'pem' && format !== 'der' && format !== 'keyObject') {
    throw new LicenseValidationError(
      'Option "format" must be one of "pem", "der", or "keyObject".'
    );
  }

  if (format === 'keyObject') {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    return { publicKey, privateKey, algorithm: 'ed25519' };
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format },
    privateKeyEncoding: { type: 'pkcs8', format },
  });

  return { publicKey, privateKey, algorithm: 'ed25519' };
}

/**
 * Derive an Ed25519 public key from an Ed25519 private key.
 *
 * @param {string|Buffer|crypto.KeyObject} privateKey
 * @param {'pem'|'der'|'keyObject'} [format='pem']
 * @returns {string|Buffer|crypto.KeyObject}
 */
function derivePublicKey(privateKey, format = 'pem') {
  const privKeyObj = normalizePrivateKey(privateKey);
  const pubKeyObj = crypto.createPublicKey(privKeyObj);

  if (format === 'keyObject') {
    return pubKeyObj;
  }
  if (format === 'pem' || format === 'der') {
    return pubKeyObj.export({ type: 'spki', format });
  }
  throw new LicenseValidationError('Format must be one of "pem", "der", or "keyObject".');
}

/**
 * Validate and normalize an Ed25519 private signing key.
 *
 * @param {string|Buffer|crypto.KeyObject} key
 * @returns {crypto.KeyObject}
 */
function normalizePrivateKey(key) {
  if (key === undefined || key === null) {
    throw new LicenseKeyError('Option "privateKey" is required for signing.');
  }

  if (key instanceof crypto.KeyObject && key.type === 'public') {
    throw new LicenseKeyError(
      'Public keys cannot be used to sign licenses. Provide an Ed25519 private key.'
    );
  }

  if (
    (typeof key === 'string' && key.includes('PUBLIC KEY')) ||
    (Buffer.isBuffer(key) && key.toString('utf8').includes('PUBLIC KEY'))
  ) {
    throw new LicenseKeyError(
      'Public keys cannot be used to sign licenses. Provide an Ed25519 private key.'
    );
  }

  let keyObj;
  try {
    if (key instanceof crypto.KeyObject) {
      keyObj = key;
    } else if (typeof key === 'string') {
      if (key.trim().length === 0) {
        throw new Error('empty string');
      }
      keyObj = crypto.createPrivateKey({ key, format: 'pem' });
    } else if (Buffer.isBuffer(key)) {
      if (key.length === 0) {
        throw new Error('empty buffer');
      }
      const text = key.toString('utf8');
      if (text.includes('-----BEGIN')) {
        keyObj = crypto.createPrivateKey({ key, format: 'pem' });
      } else {
        keyObj = crypto.createPrivateKey({ key, format: 'der', type: 'pkcs8' });
      }
    } else {
      throw new Error('unsupported type');
    }
  } catch (err) {
    throw new LicenseKeyError(`Invalid Ed25519 private key: ${err.message}`);
  }

  if (keyObj.type !== 'private') {
    throw new LicenseKeyError('Expected a private key for signing, but received a non-private key.');
  }

  if (keyObj.asymmetricKeyType !== 'ed25519') {
    throw new LicenseKeyError(
      `Unsupported signing key algorithm "${keyObj.asymmetricKeyType}". Only Ed25519 keys are supported.`
    );
  }

  return keyObj;
}

/**
 * Validate and normalize an Ed25519 public verification key.
 * Explicitly rejects private keys to enforce separation of signing and verification keys.
 *
 * @param {string|Buffer|crypto.KeyObject} key
 * @returns {crypto.KeyObject}
 */
function normalizePublicKey(key) {
  if (key === undefined || key === null) {
    throw new LicenseKeyError('Option "publicKey" is required for verification.');
  }

  if (key instanceof crypto.KeyObject && key.type === 'private') {
    throw new LicenseKeyError(
      'Private keys must not be passed as "publicKey". Distribute only the Ed25519 public key to verifiers.'
    );
  }

  if (
    (typeof key === 'string' && key.includes('PRIVATE KEY')) ||
    (Buffer.isBuffer(key) && key.toString('utf8').includes('PRIVATE KEY'))
  ) {
    throw new LicenseKeyError(
      'Private keys must not be passed as "publicKey". Distribute only the Ed25519 public key to verifiers.'
    );
  }

  let keyObj;
  try {
    if (key instanceof crypto.KeyObject) {
      keyObj = key;
    } else if (typeof key === 'string') {
      if (key.trim().length === 0) {
        throw new Error('empty string');
      }
      keyObj = crypto.createPublicKey({ key, format: 'pem' });
    } else if (Buffer.isBuffer(key)) {
      if (key.length === 0) {
        throw new Error('empty buffer');
      }
      const text = key.toString('utf8');
      if (text.includes('-----BEGIN')) {
        keyObj = crypto.createPublicKey({ key, format: 'pem' });
      } else {
        keyObj = crypto.createPublicKey({ key, format: 'der', type: 'spki' });
      }
    } else {
      throw new Error('unsupported type');
    }
  } catch (err) {
    throw new LicenseKeyError(`Invalid Ed25519 public key: ${err.message}`);
  }

  if (keyObj.type !== 'public') {
    throw new LicenseKeyError('Expected an Ed25519 public key for verification.');
  }

  if (keyObj.asymmetricKeyType !== 'ed25519') {
    throw new LicenseKeyError(
      `Unsupported verification key algorithm "${keyObj.asymmetricKeyType}". Only Ed25519 keys are supported.`
    );
  }

  return keyObj;
}

/**
 * Validate and normalize verification key options (`publicKey` and/or `publicKeys`).
 * Enforces a bounded maximum of `MAX_PUBLIC_KEYS` (32) keys to support strict
 * verify-before-parse key rotation without DoS risk.
 *
 * @param {object} options
 * @returns {{
 *   entries: Array<{ keyId: string|null, keyObj: crypto.KeyObject }>,
 *   keyMap: Map<string, crypto.KeyObject>|null,
 *   hasSingleKey: boolean
 * }}
 */
function normalizeVerificationKeys(options) {
  const entries = [];
  let keyMap = null;
  let hasSingleKey = false;

  if (options.publicKey !== undefined && options.publicKey !== null) {
    const keyObj = normalizePublicKey(options.publicKey);
    entries.push({ keyId: null, keyObj });
    hasSingleKey = true;
  }

  if (options.publicKeys !== undefined && options.publicKeys !== null) {
    if (Array.isArray(options.publicKeys)) {
      if (options.publicKeys.length === 0) {
        throw new LicenseKeyError('Option "publicKeys" array must not be empty.');
      }
      for (const k of options.publicKeys) {
        entries.push({ keyId: null, keyObj: normalizePublicKey(k) });
      }
    } else if (
      typeof options.publicKeys === 'object' &&
      !Buffer.isBuffer(options.publicKeys) &&
      (Object.getPrototypeOf(options.publicKeys) === Object.prototype ||
        Object.getPrototypeOf(options.publicKeys) === null)
    ) {
      const rawEntries = Object.entries(options.publicKeys);
      if (rawEntries.length === 0) {
        throw new LicenseKeyError('Option "publicKeys" map must not be empty.');
      }
      keyMap = new Map();
      const normalizedSeen = new Set();
      for (const [id, k] of rawEntries) {
        if (typeof id !== 'string' || id.trim().length === 0 || id.length > 64) {
          throw new LicenseKeyError(
            'Keys in "publicKeys" map must be non-empty strings up to 64 characters.'
          );
        }
        const trimmed = id.trim();
        if (normalizedSeen.has(trimmed)) {
          throw new LicenseKeyError(
            `Duplicate or ambiguous key ID "${trimmed}" in "publicKeys" map.`
          );
        }
        normalizedSeen.add(trimmed);
        const keyObj = normalizePublicKey(k);
        keyMap.set(id, keyObj);
        entries.push({ keyId: id, keyObj });
      }
    } else {
      throw new LicenseKeyError(
        'Option "publicKeys" must be an array of Ed25519 public keys or a plain keyId-to-publicKey map.'
      );
    }
  }

  if (entries.length > MAX_PUBLIC_KEYS) {
    throw new LicenseKeyError(
      `Too many verification public keys (${entries.length}); maximum allowed is ${MAX_PUBLIC_KEYS}.`
    );
  }

  return { entries, keyMap, hasSingleKey };
}

module.exports = {
  generateEncryptionKey,
  validateSalt,
  deriveKey,
  validateV2EncryptionKey,
  getScryptProfile,
  deriveKeyWithScryptSync,
  deriveKeyWithScryptAsync,
  prepareV2EncryptionKey,
  prepareV2EncryptionKeyAsync,
  resolveV2DecryptionKey,
  resolveV2DecryptionKeyAsync,
  generateKeyPair,
  derivePublicKey,
  normalizePrivateKey,
  normalizePublicKey,
  normalizeVerificationKeys,
  DEFAULT_SALT,
  KEY_INFO,
  KEY_INFO_V2,
  KEY_LENGTH,
  MIN_PASSPHRASE_LENGTH,
  SCRYPT_SALT_LENGTH,
  SCRYPT_PROFILE_V1,
  MAX_PUBLIC_KEYS,
};
