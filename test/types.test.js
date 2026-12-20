'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const pkgRoot = path.resolve(__dirname, '..');
const cjsExports = require('../src/index.js');

function runTsc(args, cwd) {
  if (process.platform === 'win32') {
    return execFileSync('cmd.exe', ['/d', '/s', '/c', 'tsc', ...args], {
      cwd,
      stdio: 'pipe',
    });
  }
  return execFileSync('tsc', args, { cwd, stdio: 'pipe' });
}

/**
 * Check whether tsc is available on PATH.
 * @returns {boolean}
 */
function hasTsc() {
  try {
    runTsc(['--version'], pkgRoot);
    return true;
  } catch {
    return false;
  }
}

describe('TypeScript declarations and IntelliSense compatibility', () => {
  it('includes modular declaration files in types/ and declares every runtime export', () => {
    const requiredFiles = [
      'index.d.ts',
      'index.d.mts',
      'options.d.ts',
      'license.d.ts',
      'watcher.d.ts',
      'errors.d.ts',
      'events.d.ts',
    ];

    for (const file of requiredFiles) {
      const fullPath = path.join(pkgRoot, 'types', file);
      assert.ok(fs.existsSync(fullPath), `Expected declaration file types/${file} to exist`);
    }

    const indexDts = fs.readFileSync(path.join(pkgRoot, 'types', 'index.d.ts'), 'utf8');
    const runtimeExportNames = Object.keys(cjsExports);

    for (const exportName of runtimeExportNames) {
      assert.ok(
        indexDts.includes(exportName),
        `Runtime export "${exportName}" must be declared in types/index.d.ts`
      );
    }

    // Verify package.json exports wire both import and require to types
    const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgRoot, 'package.json'), 'utf8'));
    assert.equal(pkgJson.types, './types/index.d.ts');
    assert.equal(pkgJson.exports['.'].import.types, './types/index.d.mts');
    assert.equal(pkgJson.exports['.'].require.types, './types/index.d.ts');
    assert.ok(pkgJson.files.includes('types/'));
  });

  it('type-checks cleanly in TypeScript ESM, TypeScript CJS, JavaScript CJS, and JavaScript ESM consumer projects', () => {
    if (!hasTsc()) {
      return;
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kit-license-types-'));
    try {
      // Simulate an actual installed consumer package under node_modules/@okennyd/kisense
      const installedPkgDir = path.join(tmpDir, 'node_modules', '@okennyd', 'kisense');
      fs.mkdirSync(installedPkgDir, { recursive: true });
      fs.copyFileSync(
        path.join(pkgRoot, 'package.json'),
        path.join(installedPkgDir, 'package.json')
      );
      fs.cpSync(path.join(pkgRoot, 'types'), path.join(installedPkgDir, 'types'), {
        recursive: true,
      });
      fs.cpSync(path.join(pkgRoot, 'src'), path.join(installedPkgDir, 'src'), {
        recursive: true,
      });

      // Provide minimal ambient node type stubs if @types/node is absent in tmpDir
      const ambientNodeDts = path.join(tmpDir, 'node-stubs.d.ts');
      fs.writeFileSync(
        ambientNodeDts,
        `
declare module 'node:crypto' {
  export interface KeyObject { type: 'secret' | 'public' | 'private'; asymmetricKeyType?: string; }
}
declare module 'node:events' {
  export class EventEmitter {
    emit(event: string | symbol, ...args: unknown[]): boolean;
    listenerCount(event: string | symbol): number;
    removeAllListeners(event?: string | symbol): this;
  }
}
declare class Buffer extends Uint8Array {}
declare function require(id: string): any;
`
      );

      // 1. TypeScript ESM consumer (.mts)
      fs.writeFileSync(
        path.join(tmpDir, 'consumer-esm.mts'),
        `
import license, {
  configure,
  resetConfiguration,
  createLicenseClient,
  generate,
  generateAsync,
  verify,
  verifyAsync,
  dcrypt,
  dcryptAsync,
  watch,
  generateKeyPair,
  derivePublicKey,
  generateEncryptionKey,
  LicenseWatcher,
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
  type LicenseConfig,
  type LicenseClient,
  type LicenseData,
  type LicenseResult,
  type LicenseEvent,
  type Watcher,
} from '@okennyd/kisense';

interface MyPayload extends LicenseData {
  product: string;
  plan: string;
  features: string[];
  machineId: string;
  seats: number;
  org: string;
}

const pair = generateKeyPair();
const pubPem: string = pair.publicKey;
const privPem: string = pair.privateKey;
const derivedPub: string = derivePublicKey(privPem);
const encKey: Buffer = generateEncryptionKey();

const cfg: LicenseConfig = { publicKey: pubPem, encryptionKey: encKey };
configure(cfg);
const client: LicenseClient = createLicenseClient({ publicKey: pubPem });
void client.verify('1234-5678');

const key: string = generate<MyPayload>(
  {
    product: 'acme-pro',
    plan: 'enterprise',
    features: ['sso'],
    machineId: 'dev-1',
    seats: 10,
    org: 'Acme',
  },
  {
    privateKey: privPem,
    encryptionKey: encKey,
    expiry: '2028-01-01T00:00:00Z',
  }
);

const result: LicenseResult<MyPayload> = verify<MyPayload>(key, {
  publicKey: pubPem,
  encryptionKey: encKey,
  revokedLicenseIds: ['rev-1'],
});
const resultConfigured: LicenseResult<MyPayload> = verify<MyPayload>(key);
void resultConfigured;

if (result.valid) {
  const status: 'valid' = result.status;
  const expired: false = result.expired;
  const seats: number | undefined = result.data?.seats;
  void status;
  void expired;
  void seats;
} else if (result.status === 'expired') {
  const rem: 0 = result.remainingMs;
  void rem;
} else {
  const code: string = result.errorCode;
  void code;
}

const recovered: MyPayload = dcrypt<MyPayload>(key, {
  encryptionKey: encKey,
  checkExpiry: true,
});
const recoveredWithPub: MyPayload = dcrypt<MyPayload>(key, {
  publicKey: derivedPub,
  encryptionKey: encKey,
});
void recovered.seats;
void recoveredWithPub.org;

const watcher: Watcher<MyPayload> = watch<MyPayload>(
  key,
  { interval: 30, now: () => Date.now() },
  async (s) => {
    void s.status;
  }
);
const intervalSec: number = watcher.interval;
const intervalMs: number = watcher.intervalMs;
void intervalSec;
void intervalMs;

const eventName: LicenseEvent = 'expired';
watcher.on(eventName, (status) => {
  void status.expired;
});
watcher.on('renewed', (next, prev) => {
  void next.licenseId;
  void prev.licenseId;
});
watcher.on('change', (next, prev) => {
  void next.status;
  void prev?.status;
});
watcher.on('error', (err) => {
  void err.message;
});
const okCheck: boolean = watcher.lastCheckSucceeded;
const stale: boolean = watcher.statusStale;
void okCheck;
void stale;
watcher.updateKey(key);
watcher.destroy();
resetConfiguration();

// Verify async APIs & error class .code / .details typing
const asyncCheck = async () => {
  const ak: string = await generateAsync<MyPayload>(
    { product: 'a', plan: 'pro', features: [], machineId: 'm', seats: 5, org: 'Async' },
    { privateKey: privPem, encryptionKey: 'async-passphrase-123' }
  );
  const ar: LicenseResult<MyPayload> = await verifyAsync<MyPayload>(ak, {
    publicKey: pubPem,
    encryptionKey: 'async-passphrase-123',
  });
  const ad: MyPayload = await dcryptAsync<MyPayload>(ak, {
    encryptionKey: 'async-passphrase-123',
  });
  void ar.valid;
  void ad.org;
};
void asyncCheck;

const errClasses = [
  new LicenseError('a'),
  new LicenseValidationError('b'),
  new LicenseKeyError('c'),
  new LicenseFormatError('d'),
  new LicenseLengthError('e'),
  new LicenseVersionError('f'),
  new LicenseSignatureError('g'),
  new LicenseDecryptionError('h'),
  new LicenseMetadataError('i'),
  new LicenseClockError('j'),
  new LicenseExpiredError('k'),
];
for (const e of errClasses) {
  const code: string = e.code;
  const details: Record<string, unknown> | undefined = e.details;
  void code;
  void details;
}

// Verify default export matches named exports
const key2: string = license.generate({ seats: 1, org: 'A' }, { privateKey: privPem });
void key2;
void LicenseWatcher;

// Negative IntelliSense / type safety checks:
// @ts-expect-error invalid event name must be rejected
watcher.on('nonexistent', () => {});
// @ts-expect-error static Date for watcher now must be rejected
watch(key, { publicKey: pubPem, now: new Date() });
// @ts-expect-error application metadata must not be passed in generate() options
generate({ seats: 1 }, { privateKey: privPem, product: 'wrong-place' });
// @ts-expect-error application metadata must not be passed in verify() options
verify(key, { publicKey: pubPem, product: 'wrong-place' });
`
      );

      // 2. TypeScript CommonJS consumer (.cts)
      fs.writeFileSync(
        path.join(tmpDir, 'consumer-cjs.cts'),
        `
import license = require('@okennyd/kisense');

const { publicKey, privateKey } = license.generateKeyPair();
const key: string = license.generate({ plan: 'pro' }, { privateKey, expiry: '2028-01-01T00:00:00Z' });
const res = license.verify(key, { publicKey });
const data = license.dcrypt(key, { publicKey });
const w = license.watch(key, { publicKey, interval: 30 });
w.on('invalid', (s) => {
  void s.reason;
});
w.destroy();
void res.valid;
void data;
`
      );

      // 3. JavaScript CommonJS consumer (.cjs) — simulates VS Code JS IntelliSense
      fs.writeFileSync(
        path.join(tmpDir, 'consumer-js.cjs'),
        `
const license = require('@okennyd/kisense');

const { publicKey, privateKey } = license.generateKeyPair();
license.configure({ publicKey });
const key = license.generate({ user: 'alice', product: 'app-js' }, { privateKey });
const status = license.verify(key);
const recovered = license.dcrypt(key);
const watcher = license.watch(key, { interval: 30 }, (s) => {
  if (s.valid) {
    void s.licenseId;
  }
});
watcher.on('expired', (s) => {
  void s.expiry;
});
watcher.destroy();
license.resetConfiguration();
void status.valid;
void recovered;
`
      );

      // 4. JavaScript ESM consumer (.mjs) — simulates VS Code ESM JS IntelliSense
      fs.writeFileSync(
        path.join(tmpDir, 'consumer-js.mjs'),
        `
import license, { configure, resetConfiguration, generate, verify, dcrypt, watch, generateKeyPair } from '@okennyd/kisense';

const { publicKey, privateKey } = generateKeyPair();
configure({ publicKey });
const key = generate({ user: 'bob', product: 'app-mjs' }, { privateKey });
const status = verify(key);
const recovered = dcrypt(key);
const watcher = watch(key, { interval: 10 });
watcher.on('valid', (s) => {
  void s.data;
});
watcher.destroy();
resetConfiguration();
void license;
void status.valid;
void recovered;
`
      );

      fs.writeFileSync(
        path.join(tmpDir, 'tsconfig.json'),
        JSON.stringify(
          {
            compilerOptions: {
              target: 'ES2022',
              module: 'NodeNext',
              moduleResolution: 'NodeNext',
              strict: true,
              allowJs: true,
              checkJs: true,
              noEmit: true,
              skipLibCheck: false,
            },
            include: [
              'node-stubs.d.ts',
              'consumer-esm.mts',
              'consumer-cjs.cts',
              'consumer-js.cjs',
              'consumer-js.mjs',
            ],
          },
          null,
          2
        )
      );

      runTsc(['-p', path.join(tmpDir, 'tsconfig.json')], tmpDir);

      // 5. Classic Bundler TypeScript consumer
      fs.writeFileSync(
        path.join(tmpDir, 'consumer-classic.ts'),
        `
import { generate, verify, dcrypt, watch, generateKeyPair, type LicenseResult } from '@okennyd/kisense';

interface ClassicPayload {
  [key: string]: unknown;
  tier: string;
}

const { publicKey, privateKey } = generateKeyPair();
const k = generate<ClassicPayload>({ tier: 'pro' }, { privateKey });
const r: LicenseResult<ClassicPayload> = verify<ClassicPayload>(k, { publicKey });
const d = dcrypt<ClassicPayload>(k, { publicKey });
const w = watch<ClassicPayload>(k, { publicKey, interval: 15 });
w.on('renewed', (next, prev) => {
  void next.data?.tier;
  void prev.status;
});
w.destroy();
void r.valid;
void d.tier;
`
      );

      fs.writeFileSync(
        path.join(tmpDir, 'tsconfig.bundler.json'),
        JSON.stringify(
          {
            compilerOptions: {
              target: 'ES2022',
              module: 'ESNext',
              moduleResolution: 'Bundler',
              esModuleInterop: true,
              strict: true,
              noEmit: true,
              skipLibCheck: false,
            },
            include: ['node-stubs.d.ts', 'consumer-classic.ts'],
          },
          null,
          2
        )
      );

      runTsc(['-p', path.join(tmpDir, 'tsconfig.bundler.json')], tmpDir);
    } catch (err) {
      const stdout = err.stdout ? err.stdout.toString('utf8') : '';
      const stderr = err.stderr ? err.stderr.toString('utf8') : '';
      assert.fail(`TypeScript declaration check failed:\n${stdout}\n${stderr}`);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
