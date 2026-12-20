# @okennyd/kisense

A zero-dependency Node.js and React licensing SDK combining **Ed25519 digital signatures**, optional **AES-256-GCM confidential encryption** (32-byte keys or `scrypt`-hardened passphrases), strict recursive payload validation, clock-rollback detection, and periodic + deadline-driven expiration monitoring—represented in a canonical four-digit numeric group format (`XXXX-XXXX-...`).

## 1. Installation and Compatibility

```bash
npm install @okennyd/kisense
```

- **Node.js**: `>= 18.0.0` (uses built-in `node:crypto`, `node:zlib`, `node:events`).
- **React (optional)**: `>= 18.0.0` (optional peer dependency; only needed if importing `@okennyd/kisense/react`).
- **TypeScript**: `>= 5.0` (modular `.d.ts` / `.d.mts` declarations supporting `NodeNext` and `Bundler` module resolution).
- **Dependencies**: Zero runtime dependencies.

## 2. Key Generation, Configuration, and Isolation

`@okennyd/kisense` preserves strict **asymmetric Ed25519 security**:
- **`privateKey`**: Kept strictly on your issuing server to sign licenses. Never distribute it in desktop apps or frontend bundles.
- **`publicKey`**: Embedded in client applications to verify authenticity without being able to forge licenses.
- **`encryptionKey`** (optional): Separate AES-256-GCM key used only when embedded payload `data` must also remain confidential.

```js
const {
  generateKeyPair,
  derivePublicKey,
  generateEncryptionKey,
} = require('@okennyd/kisense');

// Ed25519 signing/verification key pair ('pem' | 'der' | 'keyObject')
const { publicKey, privateKey } = generateKeyPair();

// Optional 32-byte AES-256-GCM key ONLY when embedded `data` must also remain confidential
const encryptionKey = generateEncryptionKey();
```

### Default Configuration (`configure()`)

Configure default cryptographic keys once so you do not have to repeat them on every call. Configuration is validated upfront, and explicit function-level keys always override configured defaults:

```js
const license = require('@okennyd/kisense');

license.configure({
  publicKey,
  encryptionKey, // optional
});

const status = license.verify(key);
const payload = license.dcrypt(key);
const watcher = license.watch(key, { interval: 30 }, async (nextStatus) => {
  await persistLicenseState(nextStatus);
});

// Clear module-level defaults when needed (e.g. between tests)
license.resetConfiguration();
```

### Multi-Tenant / Isolated Instances (`createLicenseClient()`)

To avoid sharing module-level defaults across independent application instances or tenants, create an isolated client:

```js
const { createLicenseClient } = require('@okennyd/kisense');

const tenantA = createLicenseClient({ publicKey: publicKeyA });
const tenantB = createLicenseClient({ publicKey: publicKeyB });

tenantA.verify(keyA); // Uses publicKeyA only; never leaks to global config or tenantB
tenantB.verify(keyB);
```

### Private-Key Storage & Operational Recommendations

- **Never bundle `privateKey` in desktop applications, CLIs, or frontend bundles.** `@okennyd/kisense` never automatically writes keys to disk and rejects `configure({ privateKey })` in browser contexts.
- Store production signing keys in environment-protected secret managers, OS key stores, KMS/HSM vaults, or files with restricted OS permissions (`0600`).
- Maintain separate signing keys for development, staging, and production, and keep encrypted offline backups of production keys.
- `@okennyd/kisense` rejects passing a private key into `publicKey`, passing a public key or AES key into `privateKey`, non-Ed25519 asymmetric keys, and simultaneous `secret` + `encryptionKey`.
- **Memory zeroization caveat**: Derived AES `Buffer` keys are zero-filled (`Buffer.fill(0)`) immediately after one-shot operations and upon `watcher.updateKey()` / `watcher.destroy()`, but JavaScript/V8 string passphrases cannot be deterministically zeroized in memory. Prefer 32-byte `Buffer` keys (`generateEncryptionKey()`) where high memory hygiene matters.

### Signing-Key & Encryption-Key Rotation

- **Signing-key rotation**: Tag issued licenses with `keyId` (e.g., `'key-2027-01'`) and distribute a bounded `publicKeys` map (`<= 32` keys) in clients:
  ```js
  const result = verify(key, {
    publicKeys: { 'key-2026-01': oldPublicKey, 'key-2027-01': newPublicKey },
  });
  ```
- **Retiring a compromised signing key**: Remove the compromised key from `publicKeys`, ship the updated client, and re-issue affected licenses signed with the replacement key.
- **Encryption-key rotation**: Re-encrypt renewed licenses with a fresh `encryptionKey` (or passphrase); each passphrase-encrypted v2 license uses a fresh 16-byte random `scrypt` salt and versioned KDF profile (`0x01`).

## 3. License Generation (`generate`)

`generate(data, options)` keeps **all application-specific information** (`product`, `customer`, `plan`, `features`, `machineId`, `seats`, `region`, `limits`, etc.) inside `data`, and keeps **only cryptographic and generation settings** inside `options`. Passing application-specific fields in `options` is rejected with `LicenseValidationError`.

```js
const { generate } = require('@okennyd/kisense');

const key = generate(
  {
    product: 'vensale',
    customer: 'acme-corp',
    plan: 'enterprise',
    features: ['pos', 'sso', 'audit'],
    machineId: 'device-fp-hash',
    seats: 25,
    region: 'eu-west',
    limits: { projects: 100 },
  },
  {
    privateKey,
    expiry: '2027-12-31T23:59:59Z', // Strict ISO-8601 with timezone, Date, or safe integer ms
    licenseId: 'lic-acme-001',      // Optional (defaults to random UUID v4)
    issuedAt: '2026-12-19T00:00:00Z', // Optional (defaults to current time; must be >= 0 and <= expiry)
    keyId: 'key-2026-01',           // Optional signing key ID for key rotation
    // encryptionKey,               // Optional AES-256-GCM key: 32-byte Buffer OR >=12-char passphrase
    // length: 400,                 // Optional formatting target (positive multiple of 4; never truncates)
    // strictLength: false,
    // allowPastExpiry: false,
  }
);
```

### Nested JSON Payload Rules

`validateData()` recursively validates the entire `data` tree up to depth 32 before serializing **once**:
- **Allowed**: plain objects (`Object.prototype` or `null` prototype), arrays, strings, finite numbers, booleans, and `null`.
- **Rejected with `LicenseValidationError`**: circular references, nested `Date` instances, class instances (`Map`, `Set`, `RegExp`, `Buffer`, custom classes), `undefined` properties or sparse array holes, `NaN`/`Infinity`, `BigInt`, functions, symbols (values or keys), getter/setter accessors, and custom `toJSON` properties.
- **Size limit**: `maxPayloadBytes` (default `65536` bytes; hard cap `1048576` bytes) is enforced against the **final versioned schema payload** (`{ v: 1, d: data }`) consistently on both generation and decompression.

## 4. License Verification (`verify`)

`verify(key, options?)` validates configuration before inspecting the key. Configuration errors throw synchronously; license defects return `{ valid: false, status: 'invalid', version, errorCode, reason }` (preserving detected `version: 1 | 2` whenever safely known).

```js
const { verify } = require('@okennyd/kisense');

// Simple verification (or omit options after calling configure({ publicKey }))
const result = verify(key, { publicKey });

if (result.valid) {
  console.log('Active license:', result.licenseId, result.data);
  // Inspect application fields directly on result.data:
  // result.data.product, result.data.plan, result.data.features, result.data.seats, ...
}
```

Optional verification settings include `publicKeys`, `encryptionKey`, `licenseId`, `revokedLicenseIds`, `now`, `clockToleranceMs`, `allowLegacyV1`, `length`, `strictLength`, and `maxPayloadBytes`.

### Revocation-List Contract

- `revokedLicenseIds` accepts `string[]`, `Set<string>`, or a **synchronous** predicate `(licenseId: string) => boolean`. Async predicates (returning a Promise) or non-boolean returns throw `LicenseValidationError`.
- Local revocation lists only catch newly revoked licenses when periodically refreshed from a trusted backend.

## 5. Data Recovery (`dcrypt`)

`dcrypt(key, options?)` recovers the original application payload object:

```js
const { dcrypt } = require('@okennyd/kisense');

// Decrypt an encrypted v2 license directly with encryptionKey
const confidential = dcrypt(encryptedKey, { encryptionKey });

// Or authenticate Ed25519 signature + decrypt + enforce expiry
const checked = dcrypt(encryptedKey, {
  publicKey,
  encryptionKey,
  checkExpiry: true,
});

// Recover payload from a signed-only (unencrypted) v2 license
const signedData = dcrypt(signedKey, { publicKey });
```

If `configure({ publicKey, encryptionKey })` has been called, `dcrypt(key)` uses the configured keys automatically. Note that when a default `publicKey` is configured, Ed25519 signature verification remains enforced unless explicitly overridden.

## 6. Synchronous vs. Asynchronous APIs

All core operations have consistent asynchronous counterparts (`generateAsync`, `verifyAsync`, `dcryptAsync`) that use non-blocking `crypto.scrypt` when passphrase encryption is enabled—ideal for Node.js servers handling concurrent requests:

```js
const { generateAsync, verifyAsync, dcryptAsync } = require('@okennyd/kisense');

const key = await generateAsync(
  { product: 'cloud-api', seats: 50 },
  { privateKey, encryptionKey: 'server-passphrase-2026', expiry: '2028-01-01T00:00:00Z' }
);
const result = await verifyAsync(key, { publicKey, encryptionKey: 'server-passphrase-2026' });
const recovered = await dcryptAsync(key, { encryptionKey: 'server-passphrase-2026' });
```

## 7. License Watcher (`watch`)

`watch(key, options?, callback?)` validates immediately, runs periodic checks at `options.interval` **seconds** (default `1` second = `1000` ms, converted to milliseconds internally), and schedules a **direct expiration timeout** for `expiresAt` so expiry triggers promptly even with long intervals.

```js
const { configure, watch } = require('@okennyd/kisense');

configure({ publicKey });

const watcher = watch(
  key,
  {
    interval: 30, // 30 seconds (watcher.interval === 30, watcher.intervalMs === 30000)
  },
  async (status, w) => {
    await persistLicenseState(status);
  }
);

watcher.on('valid', (status) => console.log('Active:', status.licenseId));
watcher.on('renewed', (next, prev) => console.log('Renewed:', prev.licenseId, '->', next.licenseId));
watcher.on('expired', (status) => console.log('Expired at:', status.expiry));
watcher.on('invalid', (status) => console.log('Invalid:', status.errorCode, status.reason));
watcher.on('change', (next, prev) => console.log('Changed:', prev?.status, '->', next.status));
watcher.on('error', (err) => console.error('Internal/callback/listener error:', err));

// Stop or permanently destroy monitoring when shutting down
watcher.destroy();
```

- **Renewal behavior**: Calling `watcher.updateKey(newKey)` while running or stopped validates `newKey`, re-checks immediately, and—when transitioning from one valid license to another valid license with a new `licenseId`, `expiresAt`, or payload/metadata—emits `'renewed'` and `'change'` (and invokes `callback`) **without** emitting a duplicate `'valid'` event.
- **Error isolation & stale status**: Throwing or rejecting callbacks, event listeners, and `onError` handlers never terminate monitoring or crash Node.js when no `'error'` listener is attached. Inspect `watcher.lastCheckFailed`, `watcher.lastCheckSucceeded`, `watcher.statusStale`, `watcher.lastError`, `watcher.lastCheckedAt`, and `watcher.getLastValidStatus()` to distinguish internal check failures from license invalidity.
- **Cleanup**: `watcher.stop()` pauses timers (idempotent); `watcher.destroy()` permanently stops timers, zero-fills instance-scoped cached derived keys, releases callbacks, and removes all listeners.

## 8. Expiry and Clock Manipulation Limitations

- `expiry` and `issuedAt` accept `Date`, **strict ISO-8601 strings with explicit timezone** (`0001`–`9999`, up to 9 fractional digits, no leap seconds, validated with `setUTCFullYear`), or safe integer epoch ms within JavaScript's valid `Date` range.
- `verify()` rejects clocks rolled back before `issuedAt - clockToleranceMs` (default `60000` ms) with `LICENSE_CLOCK_ERROR`.
- `LicenseWatcher` detects backward clock jumps during a running session (`detectClockRollback: true`).
- **Limitation**: Local clock checks cannot guarantee protection if a user modifies the system clock *before* starting the application offline. For stronger anti-rollback guarantees, supply a trusted server clock via `options.now`.

## 9. Numeric License Format

Licenses use canonical four-digit hyphen-separated ASCII groups (`XXXX-XXXX-XXXX-...`):
- Rejects whitespace, non-ASCII or alphabetic characters, malformed groups, duplicated separators, non-canonical leading zeros (e.g. prepending `0000-`), and keys exceeding the maximum allowed digit limit (checked before `BigInt` conversion to prevent CPU/memory DoS).
- `length` is a minimum formatting target (padding with explicit authenticated `padLen` random bytes) unless `strictLength: true`. Payloads are **never** truncated; larger payloads automatically expand to the next 4-digit multiple when `strictLength` is `false`.

## 10. Security Architecture & Honest Guarantees

- **Strict Verify-Before-Parse**: `verifyAndUnpackV2Envelope()` verifies the 64-byte Ed25519 signature over raw envelope bytes against a bounded set of trusted public keys (`<= 32`) **before** parsing any header fields, metadata JSON, or compressed body bytes. After signature verification, it validates strict UTF-8, timestamp ranges (`expiry >= issuedAt`), strict header schema, exact `padLen` trailing-byte boundaries, and confirms that any signed `keyId` matches the verified key map entry.
- **Envelope & Payload Versioning**: Envelope version `0x02` (v2) wraps versioned JSON schema `{ v: 1, d: data }`, with optional AES-256-GCM encryption (`keyMode 0x00` raw 32-byte key + HKDF; `keyMode 0x01` + `kdfProfile 0x01` scrypt `N=16384, r=8, p=1, maxmem=32 MiB`) and signed-header AAD.
- **Machine-Binding Limitations**: If you store a `machineId` inside `data`, compare it against your application's own device-identity provider after verification. `@okennyd/kisense` does **not** automatically fingerprint hardware.
- **Offline vs. Online Licensing**: Offline Ed25519 verification guarantees cryptographic authenticity and integrity against key forgery. Commercial deployments requiring real-time revocation, activation seat caps, or strong clock-rollback resistance should combine `@okennyd/kisense` with online server checks (`now`, `revokedLicenseIds`, or `verifyUrl`).

## 11. Error Codes

All custom errors extend `LicenseError` and expose `.code` and optional `.details`:
`LicenseValidationError`, `LicenseKeyError`, `LicenseFormatError`, `LicenseLengthError`, `LicenseVersionError`, `LicenseSignatureError`, `LicenseDecryptionError`, `LicenseMetadataError`, `LicenseClockError`, `LicenseExpiredError`.

## 12. Backward Compatibility (Legacy v1 & Earlier v2 Envelopes)

- **Legacy v1 symmetric licenses** (`secret`) remain supported by default (`allowLegacyV1: true`) in Node.js for smooth migration. Set `allowLegacyV1: false` to enforce Ed25519-signed v2 licenses exclusively.
- **Pre-existing v2 envelopes** containing signed header metadata fields remain fully verifiable in both Node.js `verify()` and browser `verifyBrowser()`.

## 13. React Integration (`@okennyd/kisense/react`)

`@okennyd/kisense` ships an optional, browser-native React integration layer at `@okennyd/kisense/react`. It uses Web Crypto API (`Ed25519`) and `DecompressionStream('deflate-raw')` with **zero Node.js built-ins** and **zero React requirement** for Node-only users.

### Installing React (Optional Peer Dependency)

```bash
npm install @okennyd/kisense react
```

Core Node.js users who only import `@okennyd/kisense` do **not** need to install `react`.

### Basic `<LicenseGuard>` Usage

```jsx
import { LicenseGuard } from '@okennyd/kisense/react';

const PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
...
-----END PUBLIC KEY-----`;

export function App({ licenseKey }) {
  return (
    <LicenseGuard
      license={licenseKey}
      options={{ publicKey: PUBLIC_KEY }}
      redirectTo="/license-status"
      checkInterval={30} // 30 seconds
      fallback={<p>Verifying license...</p>}
      errorFallback={(err) => <p>License verification unavailable: {err.message}</p>}
      onStatusChange={(status, prev) => console.log('Status:', prev?.status, '->', status.status)}
      onRenewed={(next, prev) => console.log('Renewed:', prev.licenseId, '->', next.licenseId)}
      onError={(err) => console.error('Verification error:', err)}
    >
      <Dashboard />
    </LicenseGuard>
  );
}
```

You can also call `configure({ publicKey: PUBLIC_KEY })` from `@okennyd/kisense/react` once at startup and omit `options` on `<LicenseGuard>`, `useLicense`, `verifyBrowser`, and `watchBrowser`.

### How `<LicenseGuard>` Props Work Together

| Prop | Behavior |
| --- | --- |
| `license` | Numeric v2 license key. Changing this prop cancels in-flight checks and immediately verifies the replacement key without restarting the app. |
| `options` | Optional verification configuration (`publicKey` / `publicKeys`, `licenseId`, `revokedLicenseIds`, or `verifyUrl` / `verifier`). Uses browser `configure()` defaults when omitted. |
| `checkInterval` | Periodic recheck interval in **seconds** (default `1`). A direct expiration timeout is also scheduled for `expiresAt`. |
| `fallback` | Shown while initial verification is pending (and during SSR). Protected `children` are never flashed before verification succeeds. |
| `redirectTo` | Redirects when the license is `expired` or `invalid` (automatically skipped if already on `redirectTo` to prevent redirect loops). |
| `invalidFallback` | Optional `ReactNode` or `(status) => ReactNode` rendered when the license is `expired` or `invalid`. Omit `redirectTo` to display an inline status UI without redirecting. |
| `errorFallback` | Optional `ReactNode` or `(error) => ReactNode` rendered when verification infrastructure fails (network/503/crypto unavailable). Blocks `children` **without** misrepresenting an outage as an expired license. |
| `onStatusChange` | Called when status transitions (`valid`, `expired`, `invalid`) or renews. |
| `onRenewed` | Called specifically on valid-to-valid renewals (`(nextStatus, previousStatus)`). |
| `onError` | Called on verification infrastructure, configuration, or callback errors. |
| `navigate` / `getCurrentPath` | Custom router navigation and pathname hooks (defaults to `window.location.replace` / `window.location.pathname`). |

### Inline Status UI Without Redirects (`invalidFallback`)

```jsx
import { LicenseGuard } from '@okennyd/kisense/react';

export function ProtectedWorkspace({ licenseKey, publicKey }) {
  return (
    <LicenseGuard
      license={licenseKey}
      options={{ publicKey }}
      invalidFallback={(status) => (
        <div role="alert">
          <h2>{status.expired ? 'License Expired' : 'Invalid License'}</h2>
          <p>{status.reason}</p>
          {status.expiry && <p>Expired on: {status.expiry}</p>}
        </div>
      )}
      errorFallback={(err) => (
        <div role="alert">
          <h2>Verification Temporarily Unavailable</h2>
          <p>{err.message}</p>
        </div>
      )}
    >
      <Workspace />
    </LicenseGuard>
  );
}
```

### React Router Integration

```jsx
import { useNavigate, useLocation } from 'react-router-dom';
import { LicenseGuard } from '@okennyd/kisense/react';

export function RoutedLicenseGuard({ licenseKey, publicKey, children }) {
  const navigate = useNavigate();
  const location = useLocation();

  return (
    <LicenseGuard
      license={licenseKey}
      options={{ publicKey }}
      redirectTo="/license-status"
      navigate={(to, status) => navigate(to, { replace: true, state: { status } })}
      getCurrentPath={() => location.pathname}
    >
      {children}
    </LicenseGuard>
  );
}
```

### Next.js App Router Integration

`@okennyd/kisense/react` includes `'use client'` and guards browser globals for SSR hydration safety:

```tsx
'use client';

import { useRouter, usePathname } from 'next/navigation';
import { LicenseGuard } from '@okennyd/kisense/react';

export function NextLicenseGuard({
  licenseKey,
  publicKey,
  children,
}: {
  licenseKey: string;
  publicKey: string;
  children: React.ReactNode;
}) {
  const router = useRouter();
  const pathname = usePathname();

  return (
    <LicenseGuard
      license={licenseKey}
      options={{ publicKey }}
      redirectTo="/license-status"
      navigate={(to) => router.replace(to)}
      getCurrentPath={() => pathname}
      fallback={<div>Checking license...</div>}
    >
      {children}
    </LicenseGuard>
  );
}
```

### Using `useLicense` and Live License Renewal

```jsx
import { useState } from 'react';
import { useLicense } from '@okennyd/kisense/react';

export function LicensePanel({ initialKey, publicKey }) {
  const [licenseKey, setLicenseKey] = useState(initialKey);
  const { valid, expired, invalid, loading, status, error, recheck } = useLicense(licenseKey, {
    publicKey,
    checkInterval: 30, // seconds
    onRenewed: (next) => console.log('Applied renewed license:', next.licenseId),
  });

  return (
    <div>
      {loading && <p>Checking license...</p>}
      {error && <p>Verification error: {error.message}</p>}
      {valid && <p>Active until {status.expiry ?? 'perpetual'}</p>}
      {expired && <p>License expired on {status.expiry}</p>}
      {invalid && <p>Invalid license ({status.errorCode})</p>}
      <button onClick={() => setLicenseKey(prompt('Paste renewed license key') || licenseKey)}>
        Apply Renewed Key
      </button>
      <button onClick={() => recheck()}>Recheck Now</button>
    </div>
  );
}
```

### Backend Verification (`verifyUrl` / Custom `verifier`)

Use backend verification when you need centralized revocation, activation counts, or server-held encryption keys:

```jsx
<LicenseGuard
  license={licenseKey}
  options={{
    verifyUrl: '/api/license/verify', // POSTs { license: licenseKey }
    fetchOptions: { credentials: 'include' },
  }}
  redirectTo="/license-status"
  errorFallback={(err) => <p>Cannot reach license server: {err.message}</p>}
>
  <Dashboard />
</LicenseGuard>
```

### Direct Browser Utilities (`verifyBrowser` and `watchBrowser`)

```js
import { configure, verifyBrowser, watchBrowser } from '@okennyd/kisense/react';

configure({ publicKey });

const result = await verifyBrowser(licenseKey);
const watcher = watchBrowser(licenseKey, { interval: 15 }); // 15 seconds
watcher.on('expired', (status) => console.log('Expired:', status.expiry));
watcher.on('renewed', (next, prev) => console.log('Renewed:', prev.licenseId, '->', next.licenseId));
watcher.destroy();
```

### Browser Compatibility & Security Boundary

- **Minimum browser versions** (requires Web Crypto `Ed25519` and `DecompressionStream('deflate-raw')` in a secure context `https://` or `localhost`):
  - **Chrome / Edge**: `>= 113`
  - **Safari**: `>= 17`
  - **Firefox**: `>= 129`
  - **Node.js**: `>= 18`
- In unsupported environments where `crypto.subtle` or `DecompressionStream` is unavailable, `verifyBrowser()` rejects with `BrowserLicenseError` (`code: 'LICENSE_CRYPTO_UNAVAILABLE'`), which `LicenseGuard` routes to `onError` / `errorFallback` rather than misreporting the license as expired.
- **Security boundary**: Browser verification accepts **Ed25519 public keys only**—passing `privateKey`, legacy symmetric `secret`, or `encryptionKey` throws `LICENSE_KEY_ERROR`. Signed+encrypted v2 licenses verify authenticity and expiration in the browser (`valid: true, encrypted: true, data: null`) without exposing decryption keys to frontend bundles.

## 14. CommonJS, ESM, and TypeScript IntelliSense

### CommonJS
```js
const { configure, generate, verify, dcrypt, watch, generateKeyPair } = require('@okennyd/kisense');
```

### ES Modules
```js
import license, { configure, generate, verify, dcrypt, watch, generateKeyPair } from '@okennyd/kisense';
```

### TypeScript (`>= 5.0`)
```ts
import {
  configure,
  generate,
  verify,
  dcrypt,
  watch,
  generateKeyPair,
  type LicenseData,
  type LicenseResult,
} from '@okennyd/kisense';

interface MyLicenseData extends LicenseData {
  product: string;
  customer: string;
  seats: number;
  plan: string;
}

const { publicKey, privateKey } = generateKeyPair();
configure({ publicKey });

const key = generate<MyLicenseData>(
  { product: 'acme-cli', customer: 'Acme', seats: 10, plan: 'pro' },
  { privateKey, expiry: '2028-01-01T00:00:00Z' }
);

const result: LicenseResult<MyLicenseData> = verify<MyLicenseData>(key);
if (result.valid) {
  console.log('Seats:', result.data?.seats);
}

const watcher = watch<MyLicenseData>(key, { interval: 30 });
watcher.on('renewed', (next, prev) => console.log(prev.licenseId, '->', next.licenseId));
watcher.destroy();
```

## Testing

```bash
npm test
npm run test:types
npm run test:coverage
npm run check
```

## License

MIT
