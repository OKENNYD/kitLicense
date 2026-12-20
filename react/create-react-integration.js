'use strict';

const { watchBrowser } = require('./browser-watch');
const { getBrowserDefaultConfig } = require('./browser-verify');

// Assign stable numeric IDs to non-serializable objects/functions (CryptoKey, Uint8Array, callbacks)
const objectIdMap = new WeakMap();
let nextObjectId = 1;

function getObjectToken(obj) {
  if (!objectIdMap.has(obj)) {
    objectIdMap.set(obj, nextObjectId++);
  }
  return `#ref:${objectIdMap.get(obj)}`;
}

function stableValueToken(value) {
  if (value === null || value === undefined) return String(value);
  const t = typeof value;
  if (t === 'string' || t === 'number' || t === 'boolean') return JSON.stringify(value);
  if (t === 'function') return getObjectToken(value);
  if (value instanceof Uint8Array) return getObjectToken(value);
  if (value instanceof Set) {
    return `Set(${JSON.stringify(Array.from(value).sort())})`;
  }
  if (Array.isArray(value)) {
    return `[${value.map(stableValueToken).join(',')}]`;
  }
  if (t === 'object') {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      return getObjectToken(value);
    }
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${stableValueToken(value[k])}`).join(',')}}`;
  }
  return String(value);
}

/**
 * Compute a stable fingerprint of verification options (excluding callback props)
 * so inline object literals in JSX do not unnecessarily tear down and recreate watchers,
 * while genuine option changes always trigger immediate re-verification.
 *
 * @param {object|undefined} options
 * @param {number|undefined} checkInterval
 * @returns {string}
 */
function buildOptionsFingerprint(options, checkInterval) {
  const defaultCfg = getBrowserDefaultConfig();
  const base = options === undefined ? {} : options;
  if (!base || typeof base !== 'object') {
    return `invalid:${String(base)}:${String(checkInterval)}`;
  }

  const effectiveInterval =
    checkInterval !== undefined && checkInterval !== null ? checkInterval : base.interval;

  const relevant = {};
  for (const key of Object.keys(base)) {
    if (key === 'onError' || key === 'onStatusChange' || key === 'onRenewed' || key === 'interval') {
      continue;
    }
    relevant[key] = base[key];
  }

  return `${stableValueToken(defaultCfg)}|${stableValueToken(relevant)}|interval:${String(effectiveInterval)}`;
}

/**
 * Normalize a path/URL string to its canonical pathname for redirect-loop comparison.
 *
 * @param {string} target
 * @returns {string}
 */
function normalizePathname(target) {
  if (typeof target !== 'string') return '';
  const trimmed = target.trim();
  if (trimmed.length === 0) return '';

  let pathname = trimmed;
  try {
    if (/^https?:\/\//i.test(trimmed)) {
      pathname = new URL(trimmed).pathname;
    } else {
      const qIdx = pathname.indexOf('?');
      if (qIdx !== -1) pathname = pathname.slice(0, qIdx);
      const hIdx = pathname.indexOf('#');
      if (hIdx !== -1) pathname = pathname.slice(0, hIdx);
    }
  } catch {
    // Fall back to raw trimmed string
  }

  if (pathname.length > 1 && pathname.endsWith('/')) {
    pathname = pathname.slice(0, -1);
  }
  return pathname;
}

/**
 * Factory creating `useLicense` and `LicenseGuard` bound to a caller-supplied React instance.
 * Enables zero-duplication CJS + ESM entrypoints and direct unit testing without bundling JSX.
 *
 * @param {typeof import('react')} React
 */
function createReactIntegration(React) {
  const { useState, useEffect, useRef, useCallback, createElement, Fragment } = React;

  /**
   * React hook that verifies and continuously monitors a numeric license key using
   * Web Crypto Ed25519 verification (or optional server-side verification).
   *
   * Strict Mode safe, SSR safe, and responsive to runtime expiration, renewal,
   * and option updates without duplicate timers.
   *
   * @param {string} license Numeric license key.
   * @param {object} options Verification & watcher options.
   */
  function useLicense(license, options) {
    const checkInterval = options && options.checkInterval !== undefined
      ? options.checkInterval
      : options && options.interval;

    const optionsFingerprint = buildOptionsFingerprint(options, checkInterval);

    const [state, setState] = useState(() => ({
      status: null,
      loading: true,
      error: null,
      statusStale: false,
      lastValidStatus: null,
    }));

    const watcherRef = useRef(null);
    const activeLicenseRef = useRef(license);
    const activeFingerprintRef = useRef(optionsFingerprint);
    const onStatusChangeRef = useRef(options && options.onStatusChange);
    const onRenewedRef = useRef(options && options.onRenewed);
    const onErrorRef = useRef(options && options.onError);

    onStatusChangeRef.current = options && options.onStatusChange;
    onRenewedRef.current = options && options.onRenewed;
    onErrorRef.current = options && options.onError;

    // Effect 1: Manage watcher lifecycle whenever verification options change
    useEffect(() => {
      let active = true;
      activeFingerprintRef.current = optionsFingerprint;
      activeLicenseRef.current = license;

      setState((prev) => ({
        ...prev,
        loading: true,
        error: null,
      }));

      let watcher;
      try {
        const watchOpts = {
          ...(options && typeof options === 'object' ? options : {}),
          autoStart: false,
        };
        if (checkInterval !== undefined && checkInterval !== null) {
          watchOpts.interval = checkInterval;
        }
        delete watchOpts.checkInterval;
        delete watchOpts.onStatusChange;
        delete watchOpts.onRenewed;
        delete watchOpts.onError;

        watcher = watchBrowser(license, watchOpts);
      } catch (err) {
        const errorObj = err instanceof Error ? err : new Error(String(err));
        if (active) {
          setState({
            status: null,
            loading: false,
            error: errorObj,
            statusStale: false,
            lastValidStatus: null,
          });
          if (typeof onErrorRef.current === 'function') {
            try {
              const res = onErrorRef.current(errorObj);
              if (res && typeof res.then === 'function') res.catch(() => {});
            } catch {
              // Isolate callback error
            }
          }
        }
        return undefined;
      }

      watcherRef.current = watcher;

      const handleChange = (nextStatus, prevStatus) => {
        if (!active) return;
        setState({
          status: nextStatus,
          loading: false,
          error: null,
          statusStale: false,
          lastValidStatus: watcher.getLastValidStatus(),
        });
        if (typeof onStatusChangeRef.current === 'function') {
          try {
            const res = onStatusChangeRef.current(nextStatus, prevStatus);
            if (res && typeof res.then === 'function') {
              res.catch((cbErr) => {
                if (typeof onErrorRef.current === 'function') {
                  try {
                    const errRes = onErrorRef.current(cbErr);
                    if (errRes && typeof errRes.then === 'function') errRes.catch(() => {});
                  } catch {
                    // Isolate
                  }
                }
              });
            }
          } catch (cbErr) {
            if (typeof onErrorRef.current === 'function') {
              try {
                const errRes = onErrorRef.current(cbErr);
                if (errRes && typeof errRes.then === 'function') errRes.catch(() => {});
              } catch {
                // Isolate
              }
            }
          }
        }
      };

      const handleError = (err) => {
        if (!active) return;
        setState((prev) => ({
          status: prev.status,
          loading: false,
          error: err,
          statusStale: prev.status !== null,
          lastValidStatus: watcher.getLastValidStatus(),
        }));
        if (typeof onErrorRef.current === 'function') {
          try {
            const res = onErrorRef.current(err);
            if (res && typeof res.then === 'function') res.catch(() => {});
          } catch {
            // Isolate
          }
        }
      };

      const handleRenewed = (nextStatus, prevStatus) => {
        if (!active) return;
        if (typeof onRenewedRef.current === 'function') {
          try {
            const res = onRenewedRef.current(nextStatus, prevStatus);
            if (res && typeof res.then === 'function') {
              res.catch((cbErr) => handleError(cbErr));
            }
          } catch (cbErr) {
            handleError(cbErr);
          }
        }
      };

      watcher.on('renewed', handleRenewed);
      watcher.on('change', handleChange);
      watcher.on('error', handleError);
      watcher.start();

      return () => {
        active = false;
        watcher.destroy();
        if (watcherRef.current === watcher) {
          watcherRef.current = null;
        }
      };
      // Recreate watcher only when options fingerprint changes; license updates are handled below
      // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [optionsFingerprint]);

    // Effect 2: Respond to license key changes (renewal/replacement) without recreating timers
    useEffect(() => {
      if (activeLicenseRef.current === license) {
        return;
      }
      activeLicenseRef.current = license;

      const watcher = watcherRef.current;
      if (!watcher || watcher.isDestroyed) {
        return;
      }

      if (typeof license !== 'string' || license.trim().length === 0) {
        // Handle cleared/empty license gracefully as invalid status
        const invalidStatus = {
          valid: false,
          status: 'invalid',
          version: null,
          expired: false,
          encrypted: false,
          licenseId: null,
          issuedAt: null,
          issuedAtMs: null,
          expiry: null,
          expiresAt: null,
          remainingMs: null,
          metadata: null,
          data: null,
          reason: 'License key must be a non-empty string.',
          errorCode: 'LICENSE_FORMAT_ERROR',
        };
        const prev = watcher.getStatus();
        setState({
          status: invalidStatus,
          loading: false,
          error: null,
          statusStale: false,
          lastValidStatus: watcher.getLastValidStatus(),
        });
        if (typeof onStatusChangeRef.current === 'function') {
          try {
            const res = onStatusChangeRef.current(invalidStatus, prev);
            if (res && typeof res.then === 'function') res.catch(() => {});
          } catch {
            // Isolate
          }
        }
        return;
      }

      setState((prev) => ({ ...prev, error: null }));
      void watcher.updateKey(license);
    }, [license]);

    const recheck = useCallback(async () => {
      const watcher = watcherRef.current;
      if (!watcher || watcher.isDestroyed) {
        return null;
      }
      const next = await watcher.check();
      if (next) {
        setState({
          status: next,
          loading: false,
          error: null,
          statusStale: false,
          lastValidStatus: watcher.getLastValidStatus(),
        });
      }
      return next;
    }, []);

    const valid = Boolean(state.status && state.status.valid === true && !state.error);
    const expired = Boolean(state.status && state.status.status === 'expired');
    const invalid = Boolean(state.status && state.status.status === 'invalid');

    return {
      status: state.status,
      loading: state.loading,
      valid,
      expired,
      invalid,
      error: state.error,
      statusStale: state.statusStale,
      lastValidStatus: state.lastValidStatus,
      recheck,
    };
  }

  /**
   * React license guard component.
   *
   * Verifies the supplied license, renders `children` only while valid,
   * automatically redirects to `redirectTo` if the license expires or becomes invalid
   * (avoiding redirect loops when already on `redirectTo`), and cleanly distinguishes
   * verification infrastructure errors from invalid/expired licenses.
   *
   * @param {object} props
   */
  function LicenseGuard(props) {
    const {
      license,
      options,
      redirectTo,
      children,
      checkInterval,
      onStatusChange,
      onRenewed,
      onError,
      navigate,
      getCurrentPath,
      fallback = null,
      invalidFallback = null,
      errorFallback = null,
    } = props;

    const mergedOptions =
      options === undefined || (options && typeof options === 'object')
        ? {
            ...(options || {}),
            ...(checkInterval !== undefined ? { checkInterval } : {}),
            ...(onStatusChange !== undefined ? { onStatusChange } : {}),
            ...(onRenewed !== undefined ? { onRenewed } : {}),
            ...(onError !== undefined ? { onError } : {}),
          }
        : options;

    const { status, loading, valid, error } = useLicense(license, mergedOptions);

    const navigateRef = useRef(navigate);
    const getCurrentPathRef = useRef(getCurrentPath);
    const lastRedirectKeyRef = useRef(null);

    navigateRef.current = navigate;
    getCurrentPathRef.current = getCurrentPath;

    // Reset redirect tracker whenever license changes or becomes valid again (renewal)
    useEffect(() => {
      if (valid) {
        lastRedirectKeyRef.current = null;
      }
    }, [valid, license]);

    // Trigger redirect when license is confirmed invalid or expired (NOT on infra errors)
    useEffect(() => {
      if (!redirectTo || loading || error || !status || status.valid) {
        return;
      }

      const redirectToken = `${String(license)}|${status.status}|${redirectTo}`;
      if (lastRedirectKeyRef.current === redirectToken) {
        return;
      }

      const targetNormalized = normalizePathname(redirectTo);
      let currentPath = null;

      if (typeof getCurrentPathRef.current === 'function') {
        currentPath = getCurrentPathRef.current();
      } else if (typeof window !== 'undefined' && window.location) {
        currentPath = window.location.pathname;
      }

      // Prevent redirect loops when already on the license-status page
      if (currentPath !== null && normalizePathname(currentPath) === targetNormalized) {
        lastRedirectKeyRef.current = redirectToken;
        return;
      }

      lastRedirectKeyRef.current = redirectToken;

      if (typeof navigateRef.current === 'function') {
        navigateRef.current(redirectTo, status);
      } else if (typeof window !== 'undefined' && window.location) {
        if (typeof window.location.replace === 'function') {
          window.location.replace(redirectTo);
        } else {
          window.location.assign(redirectTo);
        }
      }
    }, [redirectTo, loading, error, status, license]);

    // 1. Verification infrastructure/config error: block children, do NOT misrepresent as expired
    if (error) {
      if (typeof errorFallback === 'function') {
        return errorFallback(error);
      }
      return errorFallback;
    }

    // 2. Initial verification pending (including SSR): render fallback, never flash protected children
    if (loading || !status) {
      return fallback;
    }

    // 3. Valid license: render protected application content
    if (valid) {
      return createElement(Fragment, null, children);
    }

    // 4. Expired or invalid license: block protected content; render invalidFallback (or null while redirecting)
    if (typeof invalidFallback === 'function') {
      return invalidFallback(status);
    }
    return invalidFallback;
  }

  LicenseGuard.displayName = 'LicenseGuard';

  return {
    useLicense,
    LicenseGuard,
  };
}

module.exports = {
  createReactIntegration,
  buildOptionsFingerprint,
  normalizePathname,
};
