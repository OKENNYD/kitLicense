# Changelog

All notable changes to `kit-license` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-19

### Added

- **Ed25519 Digital Signatures (License Format v2)**:
  - Asymmetric Ed25519 signing (`options.privateKey`) and public-key verification (`options.publicKey` / `options.publicKeys`, bounded to max 32 keys) so private signing keys stay strictly server-side while client apps distribute only public keys.
  - Strict separation between authenticity (Ed25519) and optional payload confidentiality (AES-256-GCM with signed-header AAD); simultaneous `secret` and `encryptionKey` options are rejected as ambiguous.
  - True verify-before-parse envelope authentication: Ed25519 signatures are verified over raw envelope bytes before parsing any header fields, metadata JSON, or compressed bodies, with post-verification `keyId` binding checks.
  - Explicit payload schema versioning (`{ v: 1, d: data }`), versioned scrypt KDF parameter profiles (`0x01`), strict UTF-8 decoding, safe envelope timestamp validation (`expiry >= issuedAt`, non-negative `issuedAt`), strict metadata schema validation (no silent coercion), and exact `padLen` trailing-byte boundary verification.
- **Non-Blocking Asynchronous APIs & Controlled Key Lifecycle**:
  - Added `generateAsync()`, `verifyAsync()`, and `dcryptAsync()` using non-blocking `crypto.scrypt` for server workloads.
  - Removed global scrypt key caching in favor of zero-filled ephemeral buffers and an instance-scoped watcher key cache cleared on `updateKey()` / `destroy()`.
  - Consistent v2 encryption key strength validation (`>= 32`-byte Buffer or `>= 12`-char passphrase) enforced across both generation and decryption.
- **Hardened Validation & Watcher Renewals**:
  - Recursive nested JSON payload validation rejecting nested `Date`, class instances, `undefined`, `NaN`/`Infinity`, `BigInt`, functions, symbols, getters, `toJSON`, circular refs, and depth `> 32`; single-pass serialization measured against the final schema payload.
  - Fixed low-year ISO-8601 validation (`setUTCFullYear`), strict boolean option validation, plain configuration object validation, safe-integer watcher intervals, and synchronous boolean return checks for revocation predicates.
  - Added `'renewed'` watcher event for valid-to-valid renewals, async `onError` rejection containment, `lastCheckSucceeded` / `statusStale` getters, and preserved detected `version` on invalid `verify()` results.
- **Hardened Key Management & Symmetric Key Derivation**:
  - `generateKeyPair({ format })` (`'pem' | 'der' | 'keyObject'`), `derivePublicKey()`, and `generateEncryptionKey()` (32-byte random key).
  - v2 confidential encryption requires either a >=32-byte `Buffer` (HKDF-SHA256) or a >=12-character passphrase hardened with `scrypt` and a unique 16-byte random salt per license.
  - Key rotation support via `options.keyId` and `options.publicKeys` (array or `{ [keyId]: publicKey }` map).
  - Strict key validation rejecting non-Ed25519 keys, weak v2 encryption keys, and private keys passed to `publicKey`.
- **Signed Metadata, Machine Binding & Revocation**:
  - Automatic unique `licenseId` (UUID v4 or custom) and `issuedAt` timestamp embedded in v2 licenses.
  - Signed `product`, `customer`, `plan`, `features`, `machineId`, and `keyId` metadata fields.
  - Verification constraints (`product`, `customer`, `plan`, `requiredFeatures`, `machineId`, `licenseId`, `revokedLicenseIds`).
- **Strict Validation & Clock Protection**:
  - Strict ISO-8601 date string validation (with calendar rollover checks), safe-integer valid Date-range timestamp checks, and optional `allowPastExpiry: false`.
  - Strict plain-object validation for root payloads and configurable `maxPayloadBytes` enforced on generation, pre-BigInt decoding, and decompression.
  - Clear separation in `verify()` between configuration errors (thrown synchronously) and license defects (returned as `{ valid: false, status: 'invalid' }`).
  - Clock-rollback detection in `verify()` (`issuedAt` skew check) and `LicenseWatcher` (runtime monotonic monitoring).
  - New error classes: `LicenseKeyError`, `LicenseVersionError`, `LicenseSignatureError`, `LicenseMetadataError`, and `LicenseClockError`.
- **Hardened License Watcher**:
  - Direct expiration timeout scheduled for `expiresAt` alongside periodic checks.
  - Dynamic clock enforcement (`now` must be a function in `watch()`, rejecting static Dates/timestamps).
  - Safe sync & async callback and event-listener dispatch preventing unhandled errors and listener cascades.
  - Duplicate timer prevention, `updateKey()` input validation, `lastValidStatus` / `lastCheckedAt` / `lastCheckFailed` inspection, and permanent cleanup via `destroy()`.

- **React Integration (`kit-license/react`)**:
  - Added dedicated subpath export `kit-license/react` with optional peer dependency `react >= 18.0.0` (zero impact on Node-only users).
  - Pure browser-native Web Crypto (`Ed25519`) + `DecompressionStream('deflate-raw')` verifier (`verifyBrowser`) and async watcher (`watchBrowser`) with zero Node.js built-ins or `Buffer` usage.
  - Added `<LicenseGuard>` component and `useLicense` hook supporting React Strict Mode, SSR/Next.js App Router (`'use client'`), redirect-loop prevention, live renewal (`onRenewed` / `updateKey`), `fallback` / `invalidFallback` / `errorFallback`, and optional server-side verification (`verifyUrl` / `verifier`).
  - Added full TypeScript declarations (`react/types.d.ts`, `react/types.d.mts`) and a 10-scenario Node vs. Browser verification compatibility matrix.
- **First-Class IntelliSense & Modular TypeScript Declarations**:
  - Expanded declarations into modular `types/` files (`index.d.ts`, `index.d.mts`, `options.d.ts`, `license.d.ts`, `watcher.d.ts`, `errors.d.ts`, `events.d.ts`) wired to both `"import"` and `"require"` in `package.json`.
  - Rich JSDoc hover docs, defaults, `@example`, `@throws`, and `@deprecated` hints across all functions, options, error classes, and discriminated `LicenseResult` unions.
  - Typed `LicenseWatcher` events (`LicenseEvent` / `LicenseEventMap`) and automated declaration compatibility tests (`npm run test:types`) verifying TypeScript ESM, TypeScript CJS, JavaScript CJS, and JavaScript ESM consumers.

### Changed

- `verify()` result object now includes `version`, `encrypted`, `licenseId`, `issuedAt`, `issuedAtMs`, and `metadata` alongside all v1 fields.
- Root payload validation strictly enforces plain objects (rejecting class instances, `Date`, `Map`, `Set`, `RegExp`, `Buffer`, and arrays).
- `watch()` rejects static `Date` or numeric values for `options.now`; pass a clock function such as `() => Date.now()`.

### Backward Compatibility & Migration Policy (v1 → v2)

- Existing v1 symmetric AES-256-GCM licenses remain supported by default (`allowLegacyV1: true`) when `options.secret` is supplied.
- Set `allowLegacyV1: false` in `verify()`, `dcrypt()`, or `watch()` to enforce Ed25519-signed v2 licenses exclusively.
- Passing v2-only metadata options requires `options.privateKey`.

## [1.0.0] - 2026-12-19

### Added

- Initial release with symmetric AES-256-GCM numeric license generation (`generate`), verification (`verify`), decryption (`dcrypt`), and periodic expiration monitoring (`watch`).
- Four-digit hyphen-separated numeric formatting with non-truncating length targets.
- Dual CommonJS / ESM exports and TypeScript declarations.
