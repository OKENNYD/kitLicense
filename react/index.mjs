'use client';

import * as React from 'react';
import integrationPkg from './create-react-integration.js';
import verifyPkg from './browser-verify.js';
import watchPkg from './browser-watch.js';

const { createReactIntegration } = integrationPkg;
export const {
  BrowserLicenseError,
  verifyBrowser,
  importEd25519PublicKey,
  parseNumericLicenseBrowser,
} = verifyPkg;
export const { BrowserLicenseWatcher, watchBrowser } = watchPkg;

const { LicenseGuard, useLicense } = createReactIntegration(React);

export { LicenseGuard, useLicense };

const kitLicenseReact = {
  LicenseGuard,
  useLicense,
  verifyBrowser,
  watchBrowser,
  BrowserLicenseWatcher,
  BrowserLicenseError,
  importEd25519PublicKey,
  parseNumericLicenseBrowser,
};

export default kitLicenseReact;
