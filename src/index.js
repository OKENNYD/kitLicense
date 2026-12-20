'use strict';

const { generate, generateAsync } = require('./generate');
const { verify, verifyAsync } = require('./verify');
const { dcrypt, dcryptAsync } = require('./dcrypt');
const { watch, LicenseWatcher } = require('./watch');
const {
  generateKeyPair,
  derivePublicKey,
  generateEncryptionKey,
} = require('./crypto/keys');
const {
  LicenseError,
  LicenseValidationError,
  LicenseKeyError,
  LicenseFormatError,
  LicenseLengthError,
  LicenseVersionError,
  LicenseSignatureError,
  LicenseDecryptionError,
  LicenseMetadataError,
  LicenseClockError,
  LicenseExpiredError,
} = require('./errors');

module.exports = {
  generate,
  generateAsync,
  verify,
  verifyAsync,
  dcrypt,
  dcryptAsync,
  watch,
  LicenseWatcher,
  generateKeyPair,
  derivePublicKey,
  generateEncryptionKey,
  LicenseError,
  LicenseValidationError,
  LicenseKeyError,
  LicenseFormatError,
  LicenseLengthError,
  LicenseVersionError,
  LicenseSignatureError,
  LicenseDecryptionError,
  LicenseMetadataError,
  LicenseClockError,
  LicenseExpiredError,
};
