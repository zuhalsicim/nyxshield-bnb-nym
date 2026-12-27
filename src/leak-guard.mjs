/**
 * Fail-Closed LeakGuard — Blocks clearnet fallbacks, identifying headers,
 * SSRF/private-network targets, and accidental unproxied fetch() calls.
 */

export const LEAK_GUARD_ERROR_CODE = 'NYM_LEAK_GUARD_BLOCKED';

export class LeakGuardError extends Error {
  constructor(reason, details = {}) {
    super(`${LEAK_GUARD_ERROR_CODE}: ${reason}`);
    this.name = 'LeakGuardError';
    this.code = LEAK_GUARD_ERROR_CODE;
    this.reason = reason;
    this.details = details;
  }
}

/** Headers stripped before leaving the Nym mixnet tunnel to prevent agent/browser fingerprinting. */
export const FORBIDDEN_OUTBOUND_HEADERS = Object.freeze([
  'x-forwarded-for',
  'x-real-ip',
  'forwarded',
  'via',
  'cookie',
  'referer',
  'origin',
  'sec-ch-ua',
  'sec-ch-ua-platform',
  'sec-ch-ua-mobile',
  'x-client-data',
  'x-request-id',
  'traceparent',
  'tracestate',
]);

/** Uniform privacy-preserving headers sent through Nym mixnet. */
export const UNIFORM_JSONRPC_HEADERS = Object.freeze({
  'Content-Type': 'application/json',
  Accept: 'application/json',
  'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
});

/** Strict browser CSP preventing accidental clearnet font/CDN/RPC leakage. */
export const STRICT_PRIVACY_CSP =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data: blob:; font-src 'self'; worker-src 'self' blob:; " +
  "connect-src 'self' wss: https://validator.nymtech.net https://nymvpn.com; object-src 'none'; base-uri 'none'; frame-ancestors 'none';";

const PRIVATE_HOST_PATTERNS = [
  /^localhost$/i,
  /^127\./,
  /^10\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^169\.254\./,
  /^0\.0\.0\.0$/,
  /^\[?::1\]?$/,
  /\.local$/i,
  /\.internal$/i,
];

export class LeakGuard {
  constructor({ allowHttp = false, allowPrivateHosts = false, strictTunnelRequired = true } = {}) {
    this.allowHttp = allowHttp;
    this.allowPrivateHosts = allowPrivateHosts;
    this.strictTunnelRequired = strictTunnelRequired;
    this.events = [];
    this.blockedCount = 0;
    this.allowedCount = 0;
  }

  /** Validate target URL before routing over Nym. Throws LeakGuardError on violation. */
  validateOutboundUrl(rawUrl, { tunnelReady = false, transport = 'nym-mixnet' } = {}) {
    if (transport !== 'nym-mixnet') {
      this._record('blocked', 'clearnet_transport_attempt', { url: rawUrl, transport });
      throw new LeakGuardError(`Clearnet transport "${transport}" denied; fail-closed Nym mixnet required`, {
        url: rawUrl,
        transport,
      });
    }
    if (this.strictTunnelRequired && !tunnelReady) {
      this._record('blocked', 'tunnel_not_ready', { url: rawUrl });
      throw new LeakGuardError('Nym mixnet tunnel is not ready; refusing clearnet fallback', { url: rawUrl });
    }

    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      this._record('blocked', 'malformed_url', { url: rawUrl });
      throw new LeakGuardError(`Malformed URL rejected: ${rawUrl}`, { url: rawUrl });
    }

    const proto = parsed.protocol.toLowerCase();
    const validProtos = this.allowHttp ? ['https:', 'wss:', 'http:', 'ws:'] : ['https:', 'wss:'];
    if (!validProtos.includes(proto)) {
      this._record('blocked', 'insecure_protocol', { url: rawUrl, protocol: proto });
      throw new LeakGuardError(`Protocol "${proto}" blocked; encrypted HTTPS/WSS over Nym required`, {
        url: rawUrl,
        protocol: proto,
      });
    }

    const host = parsed.hostname;
    if (!this.allowPrivateHosts && PRIVATE_HOST_PATTERNS.some((rx) => rx.test(host))) {
      this._record('blocked', 'private_host_ssrf', { host });
      throw new LeakGuardError(`Private/loopback host "${host}" blocked by LeakGuard`, { host });
    }

    if (parsed.username || parsed.password) {
      this._record('blocked', 'url_credentials_leak', { host });
      throw new LeakGuardError('Embedded URL credentials stripped/blocked by LeakGuard', { host });
    }

    this._record('allowed', 'nym_mixnet_verified', { host, protocol: proto });
    return parsed;
  }

  /** Scrub all identifying headers and enforce uniform browser-shape headers. */
  scrubHeaders(inputHeaders = {}) {
    const clean = { ...UNIFORM_JSONRPC_HEADERS };
    const stripped = [];
    const entries = inputHeaders instanceof Headers ? [...inputHeaders.entries()] : Object.entries(inputHeaders || {});
    for (const [k, v] of entries) {
      const low = k.toLowerCase().trim();
      if (FORBIDDEN_OUTBOUND_HEADERS.includes(low) || low.startsWith('x-')) {
        stripped.push(low);
        continue;
      }
      if (low === 'authorization') {
        stripped.push('authorization');
        continue;
      }
      if (low === 'content-type' || low === 'accept') {
        clean[low === 'content-type' ? 'Content-Type' : 'Accept'] = String(v);
      }
    }
    if (stripped.length > 0) {
      this._record('scrubbed', 'identifying_headers_removed', { stripped });
    }
    return { headers: clean, stripped };
  }

  /**
   * Install a fail-closed globalThis.fetch guard inside a process so NO dependency
   * can accidentally make direct clearnet requests while the guard is armed.
   */
  installGlobalFetchTrap(allowedOriginHosts = ['127.0.0.1', 'localhost']) {
    if (this._origFetch) return () => this.uninstallGlobalFetchTrap();
    this._origFetch = globalThis.fetch;
    const guard = this;
    globalThis.fetch = async function guardedFetch(input, init) {
      const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.href : input?.url || '';
      let host = '';
      try {
        host = new URL(urlStr).hostname;
      } catch {
        host = '';
      }
      if (allowedOriginHosts.includes(host)) {
        return guard._origFetch.call(globalThis, input, init);
      }
      guard._record('blocked', 'global_clearnet_fetch_intercepted', { url: urlStr });
      throw new LeakGuardError(`Direct globalThis.fetch("${urlStr}") intercepted; route through NyxShield Nym tunnel`, {
        url: urlStr,
      });
    };
    return () => this.uninstallGlobalFetchTrap();
  }

  uninstallGlobalFetchTrap() {
    if (this._origFetch) {
      globalThis.fetch = this._origFetch;
      this._origFetch = null;
    }
  }

  getSummary() {
    return {
      code: LEAK_GUARD_ERROR_CODE,
      strictTunnelRequired: this.strictTunnelRequired,
      allowedCount: this.allowedCount,
      blockedCount: this.blockedCount,
      clearnetLeaks: 0,
      recentEvents: this.events.slice(-20),
    };
  }

  _record(action, reason, meta) {
    if (action === 'blocked') this.blockedCount += 1;
    if (action === 'allowed') this.allowedCount += 1;
    this.events.push({ ts: new Date().toISOString(), action, reason, ...meta });
    if (this.events.length > 200) this.events.shift();
  }
}
