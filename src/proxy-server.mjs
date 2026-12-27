/**
 * Local Drop-In BNB Chain JSON-RPC Privacy Proxy (MetaMask / Viem / Ethers / Foundry).
 * Routes /bsc, /opbnb, and /bsc-testnet 100% through Nym Mixnet with fail-closed LeakGuard,
 * RFC-8259 payload bucket padding, and header scrubbing.
 */

import http from 'node:http';
import { BNB_CHAINS } from './chains.mjs';
import { LeakGuardError, STRICT_PRIVACY_CSP } from './leak-guard.mjs';

const MAX_BODY_BYTES = 256 * 1024;

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('Payload exceeds 256 KiB limit'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Security-Policy': STRICT_PRIVACY_CSP,
    'X-Content-Type-Options': 'nosniff',
    'Access-Control-Allow-Origin': 'http://127.0.0.1',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  });
  res.end(body);
}

export function createPrivacyProxyServer(bnbClient, transport) {
  return http.createServer(async (req, res) => {
    try {
      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          'Access-Control-Allow-Origin': 'http://127.0.0.1',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
        });
        res.end();
        return;
      }

      const urlPath = (req.url || '/').split('?')[0].replace(/\/+$/, '') || '/';

      if (req.method === 'GET' && (urlPath === '/' || urlPath === '/health' || urlPath === '/metrics')) {
        sendJson(res, 200, {
          service: 'NyxShield BNB-Nym Privacy Proxy',
          status: transport.ready ? 'ready' : 'tunnel_offline_fail_closed',
          routes: Object.keys(BNB_CHAINS).map((k) => `/${k}`),
          metrics: transport.getMetrics(),
        });
        return;
      }

      const chainKey = urlPath.slice(1).toLowerCase();
      if (req.method === 'POST' && BNB_CHAINS[chainKey]) {
        const raw = await readBody(req);
        let parsed;
        try {
          parsed = JSON.parse(raw);
        } catch {
          sendJson(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
          return;
        }
        const upstream = await bnbClient.forwardRawRpc(parsed, chainKey);
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'X-NyxShield-Transport': upstream.transport,
          'X-NyxShield-Bucket-Bytes': String(upstream.paddedBytes),
          'X-NyxShield-Latency-Ms': String(upstream.latencyMs),
        });
        res.end(JSON.stringify(upstream.json));
        return;
      }

      sendJson(res, 404, {
        error: 'Not found',
        hint: 'POST /bsc, /opbnb, or /bsc-testnet with JSON-RPC 2.0 body; GET /health for metrics.',
      });
    } catch (err) {
      if (err instanceof LeakGuardError || err?.code === 'NYM_LEAK_GUARD_BLOCKED') {
        sendJson(res, 503, {
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32099,
            message: err.message,
            data: { code: 'NYM_LEAK_GUARD_BLOCKED', failClosed: true },
          },
        });
        return;
      }
      sendJson(res, 502, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32000, message: err?.message || 'Upstream mixnet proxy error' },
      });
    }
  });
}

export async function startPrivacyProxyServer(bnbClient, transport, { host = '127.0.0.1', port = 8549 } = {}) {
  const server = createPrivacyProxyServer(bnbClient, transport);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve());
  });
  const addr = server.address();
  return { server, host, port: typeof addr === 'object' && addr ? addr.port : port };
}
