'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const pkgRoot = path.resolve(__dirname, '../..');

function runTsc(args, cwd) {
  if (process.platform === 'win32') {
    return execFileSync('cmd.exe', ['/d', '/s', '/c', 'tsc', ...args], { cwd, stdio: 'pipe' });
  }
  return execFileSync('tsc', args, { cwd, stdio: 'pipe' });
}

function hasTsc() {
  try {
    runTsc(['--version'], pkgRoot);
    return true;
  } catch {
    return false;
  }
}

describe('@okennyd/kisense/react TypeScript declarations & IntelliSense', () => {
  it('exposes ./react subpath export and optional react peerDependency in package.json', () => {
    const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgRoot, 'package.json'), 'utf8'));
    assert.equal(pkgJson.exports['./react'].import.default, './react/index.mjs');
    assert.equal(pkgJson.exports['./react'].import.types, './react/types.d.mts');
    assert.equal(pkgJson.exports['./react'].require.default, './react/index.js');
    assert.equal(pkgJson.exports['./react'].require.types, './react/types.d.ts');
    assert.equal(pkgJson.peerDependencies.react, '>=18.0.0');
    assert.equal(pkgJson.peerDependenciesMeta.react.optional, true);
    assert.ok(pkgJson.files.includes('react/'));
  });

  it('type-checks @okennyd/kisense/react in TSX ESM and JS checkJs consumer projects', () => {
    if (!hasTsc()) return;

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kisense-react-types-'));
    try {
      const installedPkgDir = path.join(tmpDir, 'node_modules', '@okennyd', 'kisense');
      fs.mkdirSync(installedPkgDir, { recursive: true });
      fs.copyFileSync(path.join(pkgRoot, 'package.json'), path.join(installedPkgDir, 'package.json'));
      fs.cpSync(path.join(pkgRoot, 'types'), path.join(installedPkgDir, 'types'), { recursive: true });
      fs.cpSync(path.join(pkgRoot, 'react'), path.join(installedPkgDir, 'react'), { recursive: true });
      fs.cpSync(path.join(pkgRoot, 'src'), path.join(installedPkgDir, 'src'), { recursive: true });

      // Minimal React & Node ambient stubs for isolated consumer type-check
      fs.writeFileSync(
        path.join(tmpDir, 'stubs.d.ts'),
        `
declare module 'react' {
  export type ReactNode = string | number | boolean | null | undefined | { type: any; props: any };
  export function createElement(type: any, props?: any, ...children: any[]): ReactNode;
  export const Fragment: unique symbol;
}
declare module 'react/jsx-runtime' {
  export const Fragment: unique symbol;
  export function jsx(type: any, props: any, key?: any): import('react').ReactNode;
  export function jsxs(type: any, props: any, key?: any): import('react').ReactNode;
  export namespace JSX {
    type Element = import('react').ReactNode;
    interface IntrinsicElements {
      div: { children?: import('react').ReactNode };
    }
  }
}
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

      // 1. TypeScript ESM TSX consumer
      fs.writeFileSync(
        path.join(tmpDir, 'app.tsx'),
        `
import {
  configure,
  resetConfiguration,
  LicenseGuard,
  useLicense,
  verifyBrowser,
  watchBrowser,
  type LicenseGuardProps,
  type UseLicenseResult,
} from '@okennyd/kisense/react';

interface VensalePayload {
  [key: string]: unknown;
  product: string;
  seats: number;
}

export function App(props: { licenseKey: string; publicKey: string }) {
  configure({ publicKey: props.publicKey });

  const hook: UseLicenseResult<VensalePayload> = useLicense<VensalePayload>(props.licenseKey, {
    publicKey: props.publicKey,
    checkInterval: 30,
    onStatusChange: (status, prev) => {
      void status.valid;
      void prev?.status;
    },
    onError: (err) => {
      void err.message;
    },
  });

  if (hook.status?.valid) {
    const seats: number | undefined = hook.status.data?.seats;
    void seats;
  }

  const guardProps: LicenseGuardProps<VensalePayload> = {
    license: props.licenseKey,
    options: { publicKey: props.publicKey },
    redirectTo: '/license-status',
    checkInterval: 10,
    fallback: 'Loading...',
    invalidFallback: (st) => st.status,
    errorFallback: (err) => err.message,
    onRenewed: (next, prev) => {
      void next.licenseId;
      void prev.licenseId;
    },
  };
  void guardProps;

  resetConfiguration();

  return (
    <LicenseGuard<VensalePayload>
      license={props.licenseKey}
      options={{ publicKey: props.publicKey }}
      redirectTo="/license-status"
      checkInterval={10}
      invalidFallback={(st) => st.reason}
      onRenewed={(next, prev) => {
        void next.licenseId;
        void prev.licenseId;
      }}
      onStatusChange={(s) => void s.status}
      onError={(e) => void e.message}
    >
      <div>Dashboard</div>
    </LicenseGuard>
  );
}

export async function checkOnce(key: string, publicKey: string) {
  const r = await verifyBrowser<VensalePayload>(key, { publicKey });
  const w = watchBrowser<VensalePayload>(key, { publicKey, interval: 5 });
  const ms: number = w.intervalMs;
  void ms;
  w.on('renewed', (next, prev) => {
    void next.licenseId;
    void prev.licenseId;
  });
  w.destroy();
  return r;
}

// Negative type safety checks:
// @ts-expect-error invalid event name on browser watcher
watchBrowser('1234-5678', { publicKey: 'pem' }).on('bogus', () => {});
// @ts-expect-error application-specific product option must not be accepted in browser verify options
void verifyBrowser('1234-5678', { publicKey: 'pem', product: 'vensale' });
`
      );

      // 2. JavaScript ESM consumer with checkJs
      fs.writeFileSync(
        path.join(tmpDir, 'consumer.mjs'),
        `
import { configure, resetConfiguration, LicenseGuard, useLicense, verifyBrowser } from '@okennyd/kisense/react';
void configure;
void resetConfiguration;
void LicenseGuard;
void useLicense;
void verifyBrowser;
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
              jsx: 'react-jsx',
              strict: true,
              allowJs: true,
              checkJs: true,
              noEmit: true,
              skipLibCheck: false,
            },
            include: ['stubs.d.ts', 'app.tsx', 'consumer.mjs'],
          },
          null,
          2
        )
      );

      runTsc(['-p', path.join(tmpDir, 'tsconfig.json')], tmpDir);
    } catch (err) {
      const stdout = err.stdout ? err.stdout.toString('utf8') : '';
      const stderr = err.stderr ? err.stderr.toString('utf8') : '';
      assert.fail(`React TypeScript declaration check failed:\n${stdout}\n${stderr}`);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
