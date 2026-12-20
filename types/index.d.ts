export type { LicenseErrorCode } from './errors.js';
export {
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
} from './errors.js';

export type {
  LicenseVersion,
  ClockFunction,
  ClockSource,
  Ed25519KeyInput,
  PublicKeyCollection,
  KeyFormat,
  RevocationChecker,
  GenerateKeyPairOptions,
  LicenseConfig,
  BaseLicenseOptions,
  GenerateV2Options,
  GenerateLegacyV1Options,
  GenerateOptions,
  VerifyOptions,
  DcryptOptions,
  WatchOptions,
  LicenseOptions,
} from './options.js';

export type {
  LicenseEvent,
  LicenseEventMap,
  LicenseEventListener,
} from './events.js';

export type {
  LicenseData,
  LicenseStatusType,
  LicenseStatus,
  LicenseMetadata,
  ValidLicenseResult,
  ExpiredLicenseResult,
  InvalidLicenseResult,
  LicenseResult,
  LicenseVerificationResult,
  Ed25519KeyPair,
  LicenseClient,
} from './license.js';
export {
  configure,
  resetConfiguration,
  createLicenseClient,
  generateKeyPair,
  derivePublicKey,
  generateEncryptionKey,
  generate,
  generateAsync,
  verify,
  verifyAsync,
  dcrypt,
  dcryptAsync,
} from './license.js';

export type {
  LicenseCallback,
  WatchCallback,
  Watcher,
} from './watcher.js';
export {
  LicenseWatcher,
  watch,
} from './watcher.js';

import {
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
} from './errors.js';
import {
  configure,
  resetConfiguration,
  createLicenseClient,
  generateKeyPair,
  derivePublicKey,
  generateEncryptionKey,
  generate,
  generateAsync,
  verify,
  verifyAsync,
  dcrypt,
  dcryptAsync,
} from './license.js';
import { LicenseWatcher, watch } from './watcher.js';

/**
 * Default namespace export matching both `const license = require('@okennyd/kisense')`
 * and `import license from '@okennyd/kisense'`.
 */
declare const kisense: {
  readonly configure: typeof configure;
  readonly resetConfiguration: typeof resetConfiguration;
  readonly createLicenseClient: typeof createLicenseClient;
  readonly generate: typeof generate;
  readonly generateAsync: typeof generateAsync;
  readonly verify: typeof verify;
  readonly verifyAsync: typeof verifyAsync;
  readonly dcrypt: typeof dcrypt;
  readonly dcryptAsync: typeof dcryptAsync;
  readonly watch: typeof watch;
  readonly LicenseWatcher: typeof LicenseWatcher;
  readonly generateKeyPair: typeof generateKeyPair;
  readonly derivePublicKey: typeof derivePublicKey;
  readonly generateEncryptionKey: typeof generateEncryptionKey;
  readonly LicenseError: typeof LicenseError;
  readonly LicenseValidationError: typeof LicenseValidationError;
  readonly LicenseKeyError: typeof LicenseKeyError;
  readonly LicenseFormatError: typeof LicenseFormatError;
  readonly LicenseLengthError: typeof LicenseLengthError;
  readonly LicenseVersionError: typeof LicenseVersionError;
  readonly LicenseSignatureError: typeof LicenseSignatureError;
  readonly LicenseDecryptionError: typeof LicenseDecryptionError;
  readonly LicenseMetadataError: typeof LicenseMetadataError;
  readonly LicenseClockError: typeof LicenseClockError;
  readonly LicenseExpiredError: typeof LicenseExpiredError;
};

export default kisense;
