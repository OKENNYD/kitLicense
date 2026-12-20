'use strict';

const crypto = require('node:crypto');
const { LicenseSignatureError } = require('../errors');

const ED25519_SIGNATURE_LENGTH = 64;

/**
 * Sign arbitrary binary data using an Ed25519 private KeyObject.
 *
 * @param {Buffer} message
 * @param {crypto.KeyObject} privateKeyObj
 * @returns {Buffer} 64-byte Ed25519 signature
 */
function signEd25519(message, privateKeyObj) {
  return crypto.sign(null, message, privateKeyObj);
}

/**
 * Verify an Ed25519 signature against one or more candidate public KeyObjects.
 *
 * @param {Buffer} message
 * @param {Buffer} signature
 * @param {crypto.KeyObject[]} publicKeyObjs
 * @returns {boolean}
 */
function verifyEd25519(message, signature, publicKeyObjs) {
  if (!Buffer.isBuffer(signature) || signature.length !== ED25519_SIGNATURE_LENGTH) {
    throw new LicenseSignatureError('License digital signature is malformed.');
  }

  for (const pubKeyObj of publicKeyObjs) {
    if (crypto.verify(null, message, pubKeyObj, signature)) {
      return true;
    }
  }

  return false;
}

module.exports = {
  ED25519_SIGNATURE_LENGTH,
  signEd25519,
  verifyEd25519,
};
