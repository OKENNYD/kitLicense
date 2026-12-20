'use client';

import * as React from 'react';
import integrationPkg from './create-react-integration.js';
import verifyPkg from './browser-verify.js';
import watchPkg from './browser-watch.js';

const { createReactIntegration } = integrationPkg;
export const {
  BrowserLicenseError,
  configure,
  resetConfiguration,
  verifyBrowser,
  importEd25519PublicKey,
  parseNumericLicenseBrowser,
} = verifyPkg;
export const { BrowserLicenseWatcher, watchBrowser } = watchPkg;

const { LicenseGuard, useLicense } = createReactIntegration(React);

export { LicenseGuard, useLicense };

const kisenseReact = {
  LicenseGuard,
  useLicense,
  configure,
  resetConfiguration,
  verifyBrowser,
  watchBrowser,
  BrowserLicenseWatcher,
  BrowserLicenseError,
  importEd25519PublicKey,
  parseNumericLicenseBrowser,
};

export default kisenseReact;
