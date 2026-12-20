'use client';
'use strict';

const React = require('react');
const { createReactIntegration } = require('./create-react-integration');
const {
  BrowserLicenseError,
  verifyBrowser,
  importEd25519PublicKey,
  parseNumericLicenseBrowser,
} = require('./browser-verify');
const { BrowserLicenseWatcher, watchBrowser } = require('./browser-watch');

const { LicenseGuard, useLicense } = createReactIntegration(React);

module.exports = {
  LicenseGuard,
  useLicense,
  verifyBrowser,
  watchBrowser,
  BrowserLicenseWatcher,
  BrowserLicenseError,
  importEd25519PublicKey,
  parseNumericLicenseBrowser,
};
