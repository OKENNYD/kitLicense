'use client';
'use strict';

const React = require('react');
const { createReactIntegration } = require('./create-react-integration');

const { useLicense } = createReactIntegration(React);

module.exports = {
  useLicense,
};
