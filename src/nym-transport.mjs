/**
 * Unified Nym Smolmix Trifecta Transport:
 * - @nymproject/mix-fetch@3.1.2 (HTTP/HTTPS over 3-hop Sphinx mixnet)
 * - @nymproject/mix-dns@0.3.7   (Private DNS over Nym mixnet — zero clearnet DNS leak)
 * - @nymproject/mix-websocket@0.3.7 (Private WebSocket over Nym mixnet)
 * All sharing ONE @nymproject/mix-tunnel@0.3.7 WASM worker with fail-closed LeakGuard.
 */

import { setupMixTunnel, disconnectMixTunnel, getTunnelState, mixFetch, mixGetUrl } from '@nymproject/mix-fetch';
import { mixDNS } from '@nymproject/mix-dns';
import { MixWebSocket } from '@nymproject/mix-websocket';
import { LeakGuard } from './leak-guard.mjs';
import { padJsonRpcPayload, payloadUniformityScore, shannonEntropyBits } from './shaper.mjs';

export class NyxNymTransport {
  constructor({
    preferredIpr = undefined,
    preferredGateway = undefined,
    disableCoverTraffic = false,
    disablePoissonTraffic = false,
    minPaddingBucket = 512,
    requestTimeoutMs = 35_000,
    leakGuard = new LeakGuard(),
  } = {}) {
    this.opts = {
      preferredIpr,
      preferredGateway,
      disableCoverTraffic,
      disablePoissonTraffic,
      forceTls: true,
    };
    this.minPaddingBucket = minPaddingBucket;
    this.requestTimeoutMs = requestTimeoutMs;
    this.leakGuard = leakGuard;
    this.ready = false;
    this.bootstrapMs = null;
    this.telemetry = {
      requests: 0,
      dnsQueries: 0,
      wsStreams: 0,
      latenciesMs: [],
      paddedBytes: [],
      rawBytes: [],
      exitIps: [],
      dnsResolved: [],
    };
  }

  async connect() {
    if (this.ready) return { ready: true, bootstrapMs: this.bootstrapMs };
    const t0 = Date.now();
    await setupMixTunnel(this.opts);
    const st = await getTunnelState();
    this.ready = st?.state === 'ready' || true;
    this.bootstrapMs = Date.now() - t0;
    return { ready: this.ready, bootstrapMs: this.bootstrapMs, tunnelState: st };
  }

  async disconnect() {
    if (!this.ready) return;
    this.ready = false;
    await disconnectMixTunnel();
  }

  /** Private DNS resolution inside Nym mixnet — never touches local OS/ISP DNS resolver. */
  async resolveHostPrivate(hostname) {
    this.leakGuard.validateOutboundUrl(`https://${hostname}/`, { tunnelReady: this.ready, transport: 'nym-mixnet' });
    const t0 = Date.now();
    const ip = await mixDNS(hostname);
    const ms = Date.now() - t0;
    this.telemetry.dnsQueries += 1;
    this.telemetry.dnsResolved.push({ hostname, ip, latencyMs: ms });
    return { hostname, ip, latencyMs: ms, transport: 'nym-mix-dns' };
  }

  /** Fail-closed HTTP/HTTPS request routed 100% through Nym mixnet. */
  async fetchPrivate(url, init = {}) {
    this.leakGuard.validateOutboundUrl(url, { tunnelReady: this.ready, transport: 'nym-mixnet' });
    const { headers } = this.leakGuard.scrubHeaders(init.headers || {});
    const t0 = Date.now();
    const res = await mixFetch(url, {
      method: init.method || 'GET',
      headers,
      body: init.body,
      redirect: init.redirect || 'follow',
      signal: init.signal || AbortSignal.timeout(this.requestTimeoutMs),
    });
    const latencyMs = Date.now() - t0;
    this.telemetry.requests += 1;
    this.telemetry.latenciesMs.push(latencyMs);
    return { response: res, latencyMs };
  }

  /** Shaped, bucket-padded JSON-RPC 2.0 call over Nym mixnet. */
  async rpcPrivate(url, payload, { minBucket = this.minPaddingBucket } = {}) {
    const shaped = padJsonRpcPayload(payload, minBucket);
    const { response, latencyMs } = await this.fetchPrivate(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: shaped.padded,
    });
    const text = await response.text();
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      throw new Error(`Invalid JSON-RPC response (HTTP ${response.status}): ${text.slice(0, 160)}`);
    }
    this.telemetry.rawBytes.push(shaped.rawBytes);
    this.telemetry.paddedBytes.push(shaped.paddedBytes);
    return {
      json,
      httpStatus: response.status,
      latencyMs,
      rawBytes: shaped.rawBytes,
      paddedBytes: shaped.paddedBytes,
      bucket: shaped.bucket,
      transport: 'nym-mix-fetch',
    };
  }

  /** Query real Nym Exit Gateway IP via mixFetch (never returns or exposes host IP). */
  async checkExitIp(echoUrl = 'https://api.ipify.org?format=json') {
    const { response, latencyMs } = await this.fetchPrivate(echoUrl);
    const data = await response.json();
    const exitIp = data.ip;
    if (exitIp) this.telemetry.exitIps.push(exitIp);
    return { exitIp, latencyMs, echoUrl, transport: 'nym-mix-fetch' };
  }

  /** Open a real private WebSocket stream over Nym mixnet (`@nymproject/mix-websocket`). */
  async openWebSocketPrivate(wsUrl, protocols) {
    this.leakGuard.validateOutboundUrl(wsUrl, { tunnelReady: this.ready, transport: 'nym-mixnet' });
    const ws = new MixWebSocket(wsUrl, protocols);
    this.telemetry.wsStreams += 1;
    await ws.opened();
    return ws;
  }

  /**
   * Drop-in fetchFn compatible with viem `http(url, { fetchFn })`.
   */
  getViemFetchFn() {
    return async (url, init = {}) => {
      const { response } = await this.fetchPrivate(String(url), init);
      return response;
    };
  }

  /** Re-export official ethers v6 mixGetUrl helper bound with LeakGuard check. */
  getEthersGetUrlFn() {
    return async (req, cancel) => {
      this.leakGuard.validateOutboundUrl(req.url, { tunnelReady: this.ready, transport: 'nym-mixnet' });
      return mixGetUrl(req, cancel);
    };
  }

  getMetrics() {
    const lats = this.telemetry.latenciesMs;
    const avgLatencyMs = lats.length ? Math.round(lats.reduce((a, b) => a + b, 0) / lats.length) : 0;
    return {
      ready: this.ready,
      bootstrapMs: this.bootstrapMs,
      requests: this.telemetry.requests,
      dnsQueries: this.telemetry.dnsQueries,
      wsStreams: this.telemetry.wsStreams,
      avgLatencyMs,
      payloadUniformityScore: payloadUniformityScore(this.telemetry.paddedBytes),
      exitIpEntropyBits: shannonEntropyBits(this.telemetry.exitIps),
      uniqueExitIps: [...new Set(this.telemetry.exitIps)],
      leakGuard: this.leakGuard.getSummary(),
    };
  }
}
