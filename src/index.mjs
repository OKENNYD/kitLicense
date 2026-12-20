import pkg from './index.js';

export const {
  configure,
  resetConfiguration,
  createLicenseClient,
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
} = pkg;

export default pkg;
