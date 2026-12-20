'use strict';

const { validateConfigObject } = require('./config');
const { generateWithConfig, generateAsyncWithConfig } = require('./generate');
const { verifyInternal, verifyAsyncWithConfig } = require('./verify');
const { dcryptWithConfig, dcryptAsyncWithConfig } = require('./dcrypt');
const { watchWithConfig } = require('./watch');

/**
 * Create an isolated, instance-scoped license client bound strictly to its own
 * configuration. Prevents configuration from leaking between independent
 * application instances or multi-tenant services.
 *
 * @param {object} config Validated configuration (`privateKey`, `publicKey`, `publicKeys`, `encryptionKey`, etc.)
 */
function createLicenseClient(config) {
  let instanceConfig = Object.freeze(validateConfigObject(config));

  return Object.freeze({
    configure(nextConfig) {
      instanceConfig = Object.freeze(validateConfigObject(nextConfig));
    },
    resetConfiguration() {
      instanceConfig = Object.freeze({});
    },
    generate(data, options) {
      return generateWithConfig(data, options, instanceConfig);
    },
    generateAsync(data, options) {
      return generateAsyncWithConfig(data, options, instanceConfig);
    },
    verify(key, options) {
      return verifyInternal(key, options, undefined, instanceConfig);
    },
    verifyAsync(key, options) {
      return verifyAsyncWithConfig(key, options, instanceConfig);
    },
    dcrypt(key, options) {
      return dcryptWithConfig(key, options, instanceConfig);
    },
    dcryptAsync(key, options) {
      return dcryptAsyncWithConfig(key, options, instanceConfig);
    },
    watch(key, options, callback) {
      return watchWithConfig(key, options, callback, instanceConfig);
    },
  });
}

module.exports = {
  createLicenseClient,
};
