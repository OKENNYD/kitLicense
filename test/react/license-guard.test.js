'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { generate, generateKeyPair } = require('../../src');
const { configure, resetConfiguration } = require('../../react/browser-verify');
const {
  createReactIntegration,
  normalizePathname,
  buildOptionsFingerprint,
} = require('../../react/create-react-integration');

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Minimal faithful React hooks + StrictMode renderer harness so LicenseGuard
 * and useLicense can be tested end-to-end with zero external dependencies.
 */
function createTestHarness({ strictMode = false } = {}) {
  const states = [];
  const refs = [];
  const effects = [];
  const callbacks = [];
  let hookIdx = 0;
  let mounted = false;
  let currentComponent = null;
  let currentProps = null;
  let lastOutput = null;

  const Fragment = Symbol('Fragment');

  function depsChanged(prevDeps, nextDeps) {
    if (!prevDeps || !nextDeps) return true;
    if (prevDeps.length !== nextDeps.length) return true;
    for (let i = 0; i < prevDeps.length; i += 1) {
      if (!Object.is(prevDeps[i], nextDeps[i])) return true;
    }
    return false;
  }

  const pendingEffects = [];

  let isRenderingOrFlushing = false;
  let needsRerender = false;

  const mockReact = {
    Fragment,
    createElement(type, props, ...children) {
      return { type, props: props || null, children };
    },
    useState(initial) {
      const idx = hookIdx++;
      if (!(idx in states)) {
        states[idx] = typeof initial === 'function' ? initial() : initial;
      }
      const setState = (updater) => {
        if (!mounted) return;
        const prev = states[idx];
        const next = typeof updater === 'function' ? updater(prev) : updater;
        if (!Object.is(prev, next)) {
          states[idx] = next;
          if (isRenderingOrFlushing) {
            needsRerender = true;
          } else {
            rerender();
          }
        }
      };
      return [states[idx], setState];
    },
    useRef(initial) {
      const idx = hookIdx++;
      if (!(idx in refs)) {
        refs[idx] = { current: initial };
      }
      return refs[idx];
    },
    useCallback(fn, deps) {
      const idx = hookIdx++;
      const prev = callbacks[idx];
      if (!prev || depsChanged(prev.deps, deps)) {
        callbacks[idx] = { fn, deps };
      }
      return callbacks[idx].fn;
    },
    useEffect(effectFn, deps) {
      const idx = hookIdx++;
      const prev = effects[idx];
      if (!prev || depsChanged(prev.deps, deps)) {
        pendingEffects.push({ idx, effectFn, deps, isInitialMount: !prev });
      }
    },
  };

  function flushEffects() {
    while (pendingEffects.length > 0) {
      const item = pendingEffects.shift();
      const prev = effects[item.idx];
      if (prev && typeof prev.cleanup === 'function') {
        prev.cleanup();
      }
      // Record deps BEFORE executing effectFn so state updates inside effects never re-run the same effect
      effects[item.idx] = { deps: item.deps, cleanup: undefined };
      const cleanup = item.effectFn();
      effects[item.idx].cleanup = cleanup;

      // Simulate React 18/19 StrictMode double-effect invocation on initial mount
      if (strictMode && item.isInitialMount) {
        if (typeof cleanup === 'function') {
          cleanup();
        }
        const secondCleanup = item.effectFn();
        effects[item.idx].cleanup = secondCleanup;
      }
    }
  }

  function rerender() {
    if (isRenderingOrFlushing) {
      needsRerender = true;
      return lastOutput;
    }
    isRenderingOrFlushing = true;
    try {
      let guardCount = 0;
      do {
        needsRerender = false;
        hookIdx = 0;
        lastOutput = currentComponent(currentProps);
        flushEffects();
        guardCount += 1;
        if (guardCount > 50) {
          throw new Error('Too many re-renders in test harness');
        }
      } while (needsRerender && mounted);
    } finally {
      isRenderingOrFlushing = false;
    }
    return lastOutput;
  }

  return {
    mockReact,
    Fragment,
    mount(Component, props) {
      currentComponent = Component;
      currentProps = props;
      mounted = true;
      return rerender();
    },
    update(nextProps) {
      currentProps = nextProps;
      return rerender();
    },
    renderToString(Component, props) {
      // SSR simulation: effects never run
      hookIdx = 0;
      const out = Component(props);
      pendingEffects.length = 0;
      return out;
    },
    unmount() {
      mounted = false;
      for (const eff of effects) {
        if (eff && typeof eff.cleanup === 'function') {
          eff.cleanup();
        }
      }
      effects.length = 0;
    },
    get output() {
      return lastOutput;
    },
  };
}

describe('@okennyd/kisense/react LicenseGuard & useLicense', () => {
  const { publicKey, privateKey } = generateKeyPair();

  it('normalizes pathnames and option fingerprints accurately', () => {
    assert.equal(normalizePathname('/license-status/'), '/license-status');
    assert.equal(normalizePathname('/license-status?reason=expired#top'), '/license-status');
    assert.equal(normalizePathname('https://app.example.com/license-status/'), '/license-status');
    assert.equal(normalizePathname('/'), '/');

    // Inline object literals with same values produce identical fingerprints
    const fp1 = buildOptionsFingerprint({ publicKey, licenseId: 'lic-1', revokedLicenseIds: ['a'] }, 5);
    const fp2 = buildOptionsFingerprint({ licenseId: 'lic-1', revokedLicenseIds: ['a'], publicKey }, 5);
    const fp3 = buildOptionsFingerprint({ publicKey, licenseId: 'lic-2', revokedLicenseIds: ['a'] }, 5);
    assert.equal(fp1, fp2);
    assert.notEqual(fp1, fp3);
  });

  it('renders fallback while verifying, then renders children when valid, and cleans up on unmount', async () => {
    const harness = createTestHarness();
    const { LicenseGuard } = createReactIntegration(harness.mockReact);
    const key = generate({ product: 'vensale', seats: 10 }, { privateKey, expiry: '2029-01-01T00:00:00Z' });

    const redirects = [];
    const statuses = [];

    // Initial synchronous render shows fallback (never flashes protected children!)
    const initial = harness.mount(LicenseGuard, {
      license: key,
      options: { publicKey },
      redirectTo: '/license-status',
      checkInterval: 1,
      fallback: 'LOADING',
      navigate: (to) => redirects.push(to),
      getCurrentPath: () => '/dashboard',
      onStatusChange: (s) => statuses.push(s.status),
      children: 'PROTECTED_DASHBOARD',
    });
    assert.equal(initial, 'LOADING');

    await delay(40);
    assert.equal(harness.output.type, harness.Fragment);
    assert.deepEqual(harness.output.children, ['PROTECTED_DASHBOARD']);
    assert.deepEqual(redirects, []);
    assert.deepEqual(statuses, ['valid']);

    harness.unmount();
  });

  it('supports omitted options in LicenseGuard when browser configure({ publicKey }) is set', async () => {
    const harness = createTestHarness();
    const { LicenseGuard } = createReactIntegration(harness.mockReact);
    const key = generate({ product: 'vensale' }, { privateKey, expiry: '2029-01-01T00:00:00Z' });

    configure({ publicKey });
    try {
      harness.mount(LicenseGuard, {
        license: key,
        redirectTo: '/license-status',
        checkInterval: 30,
        fallback: 'LOADING',
        children: 'CONFIGURED_PROTECTED',
      });
      await delay(40);
      assert.deepEqual(harness.output.children, ['CONFIGURED_PROTECTED']);
    } finally {
      harness.unmount();
      resetConfiguration();
    }
  });

  it('automatically redirects when license expires at runtime and restores access when renewed', async () => {
    const harness = createTestHarness();
    const { LicenseGuard } = createReactIntegration(harness.mockReact);

    const expiringKey = generate(
      { product: 'vensale', plan: 'trial' },
      { privateKey, licenseId: 'exp-live-1', expiry: Date.now() + 70 }
    );
    const renewedKey = generate(
      { product: 'vensale', plan: 'pro' },
      { privateKey, licenseId: 'pro-live-2', expiry: Date.now() + 60_000 }
    );

    const redirects = [];
    const statuses = [];
    let currentPath = '/dashboard';

    const baseProps = {
      license: expiringKey,
      options: { publicKey },
      redirectTo: '/license-status',
      checkInterval: 60, // 60 seconds; direct expiry timer triggers without waiting 60s
      navigate: (to, st) => {
        redirects.push({ to, status: st.status });
        currentPath = to;
      },
      getCurrentPath: () => currentPath,
      onStatusChange: (s) => statuses.push(`${s.status}:${s.licenseId}`),
      children: 'PROTECTED_DASHBOARD',
    };

    harness.mount(LicenseGuard, baseProps);
    await delay(30);
    assert.deepEqual(harness.output.children, ['PROTECTED_DASHBOARD']);
    assert.equal(redirects.length, 0);

    // Wait for runtime expiration
    await delay(120);
    assert.equal(harness.output, null); // Protected children blocked
    assert.deepEqual(redirects, [{ to: '/license-status', status: 'expired' }]);
    assert.deepEqual(statuses, ['valid:exp-live-1', 'expired:exp-live-1']);

    // Renew license without restarting app -> access restored immediately!
    currentPath = '/dashboard';
    harness.update({ ...baseProps, license: renewedKey });
    await delay(40);
    assert.deepEqual(harness.output.children, ['PROTECTED_DASHBOARD']);
    assert.deepEqual(statuses, ['valid:exp-live-1', 'expired:exp-live-1', 'valid:pro-live-2']);

    harness.unmount();
  });

  it('prevents redirect loops when already on the license-status page', async () => {
    const harness = createTestHarness();
    const { LicenseGuard } = createReactIntegration(harness.mockReact);
    const redirects = [];

    harness.mount(LicenseGuard, {
      license: '1234-5678-9012-3456',
      options: { publicKey },
      redirectTo: '/license-status',
      navigate: (to) => redirects.push(to),
      getCurrentPath: () => '/license-status/?reason=invalid',
      children: 'PROTECTED',
    });

    await delay(40);
    assert.equal(harness.output, null);
    assert.equal(redirects.length, 0, 'Must not redirect when already on redirectTo path');
    harness.unmount();
  });

  it('handles React Strict Mode double-mounting without duplicate watchers or duplicate redirects', async () => {
    const harness = createTestHarness({ strictMode: true });
    const { LicenseGuard } = createReactIntegration(harness.mockReact);
    let verifyCalls = 0;
    const redirects = [];

    const key = generate({ ok: true, product: 'vensale' }, { privateKey });
    harness.mount(LicenseGuard, {
      license: key,
      options: {
        verifier: async () => {
          verifyCalls += 1;
          return {
            valid: false,
            status: 'expired',
            version: 2,
            expired: true,
            encrypted: false,
            licenseId: 'sm-1',
            issuedAt: null,
            issuedAtMs: null,
            expiry: '2020-01-01T00:00:00.000Z',
            expiresAt: Date.parse('2020-01-01T00:00:00.000Z'),
            remainingMs: 0,
            metadata: null,
            data: null,
            reason: 'License has expired.',
          };
        },
      },
      redirectTo: '/license-status',
      checkInterval: 5,
      navigate: (to) => redirects.push(to),
      getCurrentPath: () => '/app',
      children: 'PROTECTED',
    });

    await delay(50);
    harness.unmount();

    // Even under StrictMode double-mount, redirect fires only ONCE and first watcher is aborted/destroyed
    assert.deepEqual(redirects, ['/license-status']);
    assert.ok(verifyCalls <= 2);
  });

  it('distinguishes verification infrastructure errors from invalid/expired licenses', async () => {
    const harness = createTestHarness();
    const { LicenseGuard } = createReactIntegration(harness.mockReact);
    const redirects = [];
    const errors = [];

    harness.mount(LicenseGuard, {
      license: '1234-5678-9012-3456',
      options: {
        verifier: async () => {
          throw new Error('Verification service 503');
        },
      },
      redirectTo: '/license-status',
      checkInterval: 5,
      navigate: (to) => redirects.push(to),
      getCurrentPath: () => '/dashboard',
      onError: (err) => errors.push(err.message),
      errorFallback: (err) => `UNAVAILABLE:${err.message}`,
      children: 'PROTECTED',
    });

    await delay(40);
    harness.unmount();

    // Blocks protected content with errorFallback, reports onError, does NOT redirect as expired!
    assert.equal(harness.output, 'UNAVAILABLE:Verification service 503');
    assert.deepEqual(errors, ['Verification service 503']);
    assert.deepEqual(redirects, []);
  });

  it('re-verifies when options change and renders fallback safely during SSR (no window)', async () => {
    const harness = createTestHarness();
    const { LicenseGuard } = createReactIntegration(harness.mockReact);
    const key = generate({ ok: true, product: 'vensale' }, { privateKey, licenseId: 'ssr-lic-1' });

    // SSR render without window: safely returns fallback and never throws
    const ssrOut = harness.renderToString(LicenseGuard, {
      license: key,
      options: { publicKey, licenseId: 'ssr-lic-1' },
      redirectTo: '/license-status',
      fallback: 'SSR_FALLBACK',
      children: 'PROTECTED',
    });
    assert.equal(ssrOut, 'SSR_FALLBACK');

    // Client mount with matching licenseId -> valid
    const redirects = [];
    harness.mount(LicenseGuard, {
      license: key,
      options: { publicKey, licenseId: 'ssr-lic-1' },
      redirectTo: '/license-status',
      navigate: (to) => redirects.push(to),
      getCurrentPath: () => '/dashboard',
      children: 'PROTECTED',
    });
    await delay(40);
    assert.deepEqual(harness.output.children, ['PROTECTED']);

    // Update options.licenseId to mismatched value -> immediately re-verifies and redirects!
    harness.update({
      license: key,
      options: { publicKey, licenseId: 'different-license-id' },
      redirectTo: '/license-status',
      navigate: (to) => redirects.push(to),
      getCurrentPath: () => '/dashboard',
      children: 'PROTECTED',
    });
    await delay(40);
    assert.equal(harness.output, null);
    assert.deepEqual(redirects, ['/license-status']);

    harness.unmount();
  });

  it('supports invalidFallback without forcing redirects and fires onRenewed on valid-to-valid renewal', async () => {
    const harness = createTestHarness();
    const { LicenseGuard } = createReactIntegration(harness.mockReact);

    try {
      // 1. Custom inline status UI via invalidFallback without redirectTo (malformed key -> LICENSE_FORMAT_ERROR)
      harness.mount(LicenseGuard, {
        license: '1234-5678-9012-3456',
        options: { publicKey },
        invalidFallback: (st) => `INLINE_BLOCKED:${st.status}:${st.errorCode}`,
        children: 'PROTECTED',
      });
      await delay(40);
      assert.equal(harness.output, 'INLINE_BLOCKED:invalid:LICENSE_FORMAT_ERROR');

      // 2. Replace with valid license v1, then renew valid -> valid v2 to trigger onRenewed
      const key1 = generate({ product: 'vensale', plan: 'pro' }, { privateKey, licenseId: 'ren-1' });
      const key2 = generate({ product: 'vensale', plan: 'enterprise' }, { privateKey, licenseId: 'ren-2' });
      const renewedPairs = [];

      const props1 = {
        license: key1,
        options: { publicKey },
        onRenewed: (next, prev) => renewedPairs.push({ next: next.licenseId, prev: prev.licenseId }),
        invalidFallback: (st) => `INLINE_BLOCKED:${st.status}`,
        children: 'PROTECTED',
      };

      harness.update(props1);
      await delay(40);
      assert.deepEqual(harness.output.children, ['PROTECTED']);
      assert.equal(renewedPairs.length, 0);

      harness.update({ ...props1, license: key2 });
      await delay(40);
      assert.deepEqual(harness.output.children, ['PROTECTED']);
      assert.deepEqual(renewedPairs, [{ next: 'ren-2', prev: 'ren-1' }]);
    } finally {
      harness.unmount();
    }
  });
});
