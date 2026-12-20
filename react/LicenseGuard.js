'use client';
'use strict';

const React = require('react');
const { createReactIntegration } = require('./create-react-integration');

const { LicenseGuard } = createReactIntegration(React);

module.exports = {
  LicenseGuard,
};
