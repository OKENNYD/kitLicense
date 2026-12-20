# Changelog

All notable changes to `@okennyd/kisense` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-20

### Added

- **Simplified, Clean Public API & Default Configuration**:
  - Added `configure(config)` and `resetConfiguration()` for setting validated default cryptographic keys (`publicKey`, `publicKeys`, `privateKey`, `encryptionKey`, `interval`, etc.), with explicit function-level keys always overriding configured defaults.
  - Added `createLicenseClient(config)` for isolated, leak-free multi-tenant/multi-instance configuration.
  - Clear separation of responsibilities in `generate(data, options)` and `generateAsync(data, options)`: all application-specific metadata (`product`, `customer`, `plan`, `features`, `machineId`, `seats`, `region`, `limits`, etc.) belongs in `data`, while `options` holds strictly cryptographic and generation settings (`privateKey`, `encryptionKey`, `expiry`, `licenseId`, `issuedAt`, `keyId`, `length`, `strictLength`, `allowPastExpiry`). Misplaced application fields in `options` are explicitly rejected with `LicenseValidationError`.
  - Simplified `verify(key, options?)` and `verifyAsync(key, options?)` with `publicKey` (or configured defaults) as the primary requirement and no application-specific metadata options.
  - Simplified `dcrypt(key, options?)` and `dcryptAsync(key, options?)` supporting `dcrypt(key, { encryptionKey })` directly on encrypted v2 licenses (while enforcing Ed25519 signature verification whenever `publicKey` is passed or configured).
  - Simplified `watch(key, options?, callback?)` interpreting `interval` in **seconds** (default `1`s = `1000`ms; exposing both `watcher.interval` and `watcher.intervalMs`), supporting 1-arg `watch(key)` and 2-arg `watch(key, callback)` with configured defaults, and preserving all 6 events (`valid`, `renewed`, `expired`, `invalid`, `change`, `error`).
- **Ed25519 Digital Signatures & Optional AES-256-GCM Confidentiality (v2 Envelope)**:
  - Asymmetric Ed25519 signing (`privateKey`) and verification (`publicKey` / `publicKeys`, bounded to max 32 keys), keeping signing keys strictly separate from optional AES-256-GCM payload encryption (`encryptionKey`).
  - Strict verify-before-parse envelope authentication: Ed25519 signatures are verified over raw envelope bytes before parsing any header fields, metadata JSON, or compressed bodies, with post-verification `keyId` binding checks.
  - Non-blocking `generateAsync()`, `verifyAsync()`, and `dcryptAsync()` using async `crypto.scrypt`.
  - Instance-scoped watcher derived key cache zero-filled on `updateKey()` / `destroy()`; no global scrypt passphrase cache.
  - Key management helpers: `generateKeyPair({ format })`, `derivePublicKey()`, and `generateEncryptionKey()`.
- **Hardened Validation, Clock Protection, and Watcher Lifecycle**:
  - Recursive nested JSON payload validation (single-pass serialization measured against `{ v: 1, d: data }`), strict ISO-8601 parsing (`setUTCFullYear`), strict boolean option validation, plain configuration object checks, and synchronous boolean revocation predicates.
  - Direct expiration timeout alongside periodic polling, runtime clock-rollback detection, `'renewed'` event on valid-to-valid renewal, `lastCheckSucceeded` / `statusStale` / `lastCheckFailed` properties, TDZ-safe initial callback deferral, and async callback / `onError` rejection containment.
  - Full backward compatibility for legacy v1 symmetric keys (`allowLegacyV1`) and pre-existing v2 envelopes containing signed header metadata.
- **Browser-Native React Integration (`@okennyd/kisense/react`)**:
  - Dedicated subpath export with optional `react >= 18.0.0` peer dependency and zero Node.js built-ins or `Buffer` usage.
  - Exports `LicenseGuard`, `useLicense`, `configure`, `resetConfiguration`, `verifyBrowser`, `watchBrowser`, `BrowserLicenseWatcher`, `BrowserLicenseError`, `importEd25519PublicKey`, and `parseNumericLicenseBrowser`.
  - Pure Web Crypto `Ed25519` + bounded `DecompressionStream('deflate-raw')` verification, optional backend `verifyUrl`/`verifier`, `checkInterval`/`interval` in seconds, React Strict Mode & SSR/Next.js App Router support, redirect-loop prevention, `fallback` / `invalidFallback` / `errorFallback`, and strict rejection of `privateKey`, `secret`, and `encryptionKey` in browser code.
- **First-Class IntelliSense & Modular TypeScript Declarations**:
  - Modular declarations in `types/` (`index.d.ts`, `index.d.mts`, `options.d.ts`, `license.d.ts`, `watcher.d.ts`, `errors.d.ts`, `events.d.ts`) and `react/` (`types.d.ts`, `types.d.mts`), verified across TypeScript ESM, TypeScript CJS, JavaScript CJS, JavaScript ESM, and TSX consumers.
