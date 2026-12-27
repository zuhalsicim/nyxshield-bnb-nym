import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  getChain,
  isValidEvmAddress,
  encodeAllowanceCall,
  encodeApproveRevokeCall,
  buildUnsignedRevokeTx,
  formatWeiToBnb,
  BSC_AUDIT_TARGETS,
} from '../src/chains.mjs';
import { LeakGuard, LeakGuardError, LEAK_GUARD_ERROR_CODE } from '../src/leak-guard.mjs';
import {
  padJsonRpcPayload,
  samplePoissonDelayMs,
  shannonEntropyBits,
  ksPoissonStatistic,
  payloadUniformityScore,
  executeDecorrelatedBatch,
} from '../src/shaper.mjs';
import { PrivateBnbClient } from '../src/bnb-rpc.mjs';
import { startPrivacyProxyServer } from '../src/proxy-server.mjs';
import { createMcpDispatcher, NYXSHIELD_MCP_TOOLS } from '../src/mcp-server.mjs';
import { scanDirectoryForClearnetRpcLeaks, buildSarifReport, sha256Prefix } from '../src/audit-cli.mjs';

function makeSeededRng(seed = 42) {
  let s = seed >>> 0;
  return () => {
    s = (1664525 * s + 1013904223) >>> 0;
    return s / 0x100000000;
  };
}

function makeMockTransport({ ready = true } = {}) {
  const guard = new LeakGuard();
  const calls = [];
  const transport = {
    ready,
    leakGuard: guard,
    async rpcPrivate(url, payload, { minBucket = 512 } = {}) {
      guard.validateOutboundUrl(url, { tunnelReady: this.ready, transport: 'nym-mixnet' });
      const shaped = padJsonRpcPayload(payload, minBucket);
      calls.push({ url, method: payload.method, rawBytes: shaped.rawBytes, paddedBytes: shaped.paddedBytes });
      const method = payload.method;
      let result = '0x0';
      if (method === 'eth_blockNumber') result = '0x8743ff2';
      else if (method === 'eth_gasPrice') result = '0x3b9aca00';
      else if (method === 'eth_chainId') result = '0x38';
      else if (method === 'eth_getBalance') result = '0x1bc16d674ec80000'; // 2.0 BNB
      else if (method === 'eth_call') result = '0x' + (1n << 220n).toString(16).padStart(64, '0'); // unlimited approval!
      else if (method === 'eth_getTransactionReceipt') result = { status: '0x1', blockNumber: '0x8743ff2' };
      else if (method === 'eth_sendRawTransaction') result = '0x' + 'ab'.repeat(32);
      return {
        json: { jsonrpc: '2.0', id: payload.id ?? 1, result },
        httpStatus: 200,
        latencyMs: 42,
        rawBytes: shaped.rawBytes,
        paddedBytes: shaped.paddedBytes,
        bucket: shaped.bucket,
        transport: 'nym-mix-fetch',
      };
    },
    async checkExitIp() {
      return { exitIp: '13.140.148.249', latencyMs: 55, transport: 'nym-mix-fetch' };
    },
    async resolveHostPrivate(hostname) {
      return { hostname, ip: '52.48.137.37', latencyMs: 38, transport: 'nym-mix-dns' };
    },
    getMetrics() {
      return {
        ready: this.ready,
        bootstrapMs: 1200,
        requests: calls.length,
        dnsQueries: 1,
        wsStreams: 0,
        avgLatencyMs: 42,
        payloadUniformityScore: payloadUniformityScore(calls.map((c) => c.paddedBytes)),
        exitIpEntropyBits: 0,
        uniqueExitIps: ['13.140.148.249'],
        leakGuard: guard.getSummary(),
      };
    },
  };
  return { transport, calls };
}

test('LeakGuard blocks clearnet transport, pre-tunnel fallback, insecure HTTP, SSRF, credentials, and raw global fetch', async () => {
  const lg = new LeakGuard();
  assert.throws(() => lg.validateOutboundUrl('https://bsc-dataseed.binance.org/', { tunnelReady: false }), { code: LEAK_GUARD_ERROR_CODE });
  assert.throws(() => lg.validateOutboundUrl('https://bsc-dataseed.binance.org/', { tunnelReady: true, transport: 'clearnet' }), LeakGuardError);
  assert.throws(() => lg.validateOutboundUrl('http://bsc-dataseed.binance.org/', { tunnelReady: true }), { code: LEAK_GUARD_ERROR_CODE });
  assert.throws(() => lg.validateOutboundUrl('https://169.254.169.254/latest/meta-data/', { tunnelReady: true }), { code: LEAK_GUARD_ERROR_CODE });
  assert.throws(() => lg.validateOutboundUrl('https://user:pass@bsc-dataseed.binance.org/', { tunnelReady: true }), { code: LEAK_GUARD_ERROR_CODE });

  const ok = lg.validateOutboundUrl('https://bsc-dataseed.binance.org/', { tunnelReady: true, transport: 'nym-mixnet' });
  assert.equal(ok.hostname, 'bsc-dataseed.binance.org');

  const { headers, stripped } = lg.scrubHeaders({
    'X-Forwarded-For': '1.2.3.4',
    Cookie: 'sid=secret',
    Referer: 'https://wallet.local',
    Authorization: 'Bearer secret',
    'Content-Type': 'application/json',
  });
  assert.equal(headers['X-Forwarded-For'], undefined);
  assert.equal(headers.Cookie, undefined);
  assert.equal(headers.Authorization, undefined);
  assert.equal(headers['Content-Type'], 'application/json');
  assert.ok(stripped.includes('x-forwarded-for') && stripped.includes('cookie') && stripped.includes('authorization'));

  // Global fetch trap blocks external clearnet URLs while permitting loopback test calls
  const untrap = lg.installGlobalFetchTrap(['127.0.0.1', 'localhost']);
  try {
    await assert.rejects(() => globalThis.fetch('https://bsc-dataseed.binance.org/'), { code: LEAK_GUARD_ERROR_CODE });
  } finally {
    untrap();
  }
});

test('Traffic Shaper pads diverse JSON-RPC methods to identical RFC-8259 valid 512B buckets (100% uniformity)', () => {
  const m1 = padJsonRpcPayload({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }, 512);
  const m2 = padJsonRpcPayload({ jsonrpc: '2.0', id: 2, method: 'eth_getBalance', params: [BSC_AUDIT_TARGETS.samplePublicAddress, 'latest'] }, 512);
  const m3 = padJsonRpcPayload({ jsonrpc: '2.0', id: 3, method: 'eth_call', params: [{ to: BSC_AUDIT_TARGETS.tokens[0].address, data: encodeAllowanceCall(BSC_AUDIT_TARGETS.samplePublicAddress, BSC_AUDIT_TARGETS.spenders[0].address) }, 'latest'] }, 512);

  assert.equal(m1.paddedBytes, 512);
  assert.equal(m2.paddedBytes, 512);
  assert.equal(m3.paddedBytes, 512);
  assert.deepEqual(JSON.parse(m1.padded).method, 'eth_blockNumber');
  assert.deepEqual(JSON.parse(m3.padded).method, 'eth_call');
  assert.equal(payloadUniformityScore([m1.paddedBytes, m2.paddedBytes, m3.paddedBytes]), 100);
});

test('Poisson sampler, KS exponentiality test, Shannon entropy, and decorrelated multi-wallet batching', async () => {
  const rng = makeSeededRng(1337);
  const samples = Array.from({ length: 80 }, () => samplePoissonDelayMs(200, rng));
  const ks = ksPoissonStatistic(samples);
  assert.equal(ks.n, 80);
  assert.equal(ks.pass, true, `Expected KS pass on exponential samples, got D=${ks.dStat} vs crit=${ks.critical05}`);
  assert.ok(shannonEntropyBits(['1.1.1.1', '2.2.2.2', '3.3.3.3', '4.4.4.4']) === 2);

  const seen = [];
  const batch = await executeDecorrelatedBatch(
    [
      async () => { seen.push('w0'); return 'bal0'; },
      async () => { seen.push('w1'); return 'bal1'; },
      async () => { seen.push('w2'); return 'bal2'; },
      async () => { seen.push('w3'); return 'bal3'; },
    ],
    {
      meanDelayMs: 5,
      coverRatio: 0.5,
      rng: makeSeededRng(99),
      onDecoy: async (seq) => { seen.push(`decoy${seq}`); return 'ok'; },
    },
  );
  assert.deepEqual(batch.results, ['bal0', 'bal1', 'bal2', 'bal3']);
  assert.equal(batch.decoysSent, 2);
  assert.equal(batch.totalEmitted, 6);
  assert.equal(seen.length, 6);
});

test('Chains ABI helpers & zero-key unsigned EIP-155 BEP-20 revocation transaction builder', () => {
  assert.equal(getChain('bsc').chainId, 56);
  assert.equal(getChain('opbnb').chainId, 204);
  assert.equal(getChain('bsc-testnet').chainId, 97);
  assert.equal(isValidEvmAddress(BSC_AUDIT_TARGETS.samplePublicAddress), true);
  assert.equal(isValidEvmAddress('0x1234'), false);
  assert.equal(formatWeiToBnb('0x1bc16d674ec80000', 2), '2.00');

  const revokeCall = encodeApproveRevokeCall(BSC_AUDIT_TARGETS.spenders[0].address);
  assert.ok(revokeCall.startsWith('0x095ea7b3'));
  assert.equal(revokeCall.length, 10 + 64 + 64);
  assert.ok(revokeCall.endsWith('0'.repeat(64)));

  const tx = buildUnsignedRevokeTx({
    chainKey: 'bsc',
    tokenAddress: BSC_AUDIT_TARGETS.tokens[0].address,
    spenderAddress: BSC_AUDIT_TARGETS.spenders[0].address,
    fromAddress: BSC_AUDIT_TARGETS.samplePublicAddress,
  });
  assert.equal(tx.chainId, 56);
  assert.equal(tx.privateKeyRequired, false);
  assert.equal(tx.data, revokeCall);
});

test('Local HTTP Privacy Proxy routes /bsc over Nym and fails closed (503 NYM_LEAK_GUARD_BLOCKED) when tunnel is down', async () => {
  const { transport } = makeMockTransport({ ready: true });
  const bnb = new PrivateBnbClient(transport);
  const { server, port } = await startPrivacyProxyServer(bnb, transport, { host: '127.0.0.1', port: 0 });
  try {
    const hRes = await fetch(`http://127.0.0.1:${port}/health`);
    assert.equal(hRes.status, 200);
    const hJson = await hRes.json();
    assert.equal(hJson.status, 'ready');

    const rpcRes = await fetch(`http://127.0.0.1:${port}/bsc`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'eth_blockNumber', params: [] }),
    });
    assert.equal(rpcRes.status, 200);
    assert.equal(rpcRes.headers.get('x-nyxshield-transport'), 'nym-mix-fetch');
    assert.equal(rpcRes.headers.get('x-nyxshield-bucket-bytes'), '512');
    const rpcJson = await rpcRes.json();
    assert.equal(rpcJson.result, '0x8743ff2');

    // Simulate tunnel disconnect -> MUST fail closed with 503 NYM_LEAK_GUARD_BLOCKED!
    transport.ready = false;
    const failRes = await fetch(`http://127.0.0.1:${port}/bsc`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 8, method: 'eth_blockNumber', params: [] }),
    });
    assert.equal(failRes.status, 503);
    const failJson = await failRes.json();
    assert.equal(failJson.error.data.code, LEAK_GUARD_ERROR_CODE);
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('MCP Server handshake, 7 tools listing, multi-wallet decorrelated balance, BEP-20 audit & privacy proof', async () => {
  const { transport } = makeMockTransport({ ready: true });
  const bnb = new PrivateBnbClient(transport);
  const dispatch = createMcpDispatcher(bnb, transport);

  const init = await dispatch({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(init.result.serverInfo.name, 'nyxshield-bnb-nym');

  const list = await dispatch({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  assert.equal(list.result.tools.length, NYXSHIELD_MCP_TOOLS.length);
  assert.equal(list.result.tools.length, 7);

  const blk = await dispatch({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'bnb_private_block', arguments: { chain: 'bsc' } } });
  const blkData = JSON.parse(blk.result.content[0].text);
  assert.equal(blkData.blockNumber, 0x8743ff2);
  assert.equal(blkData.gasPriceGwei, 1);

  const audit = await dispatch({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'bnb_private_allowance_audit', arguments: { owner: BSC_AUDIT_TARGETS.samplePublicAddress, chain: 'bsc' } },
  });
  const auditData = JSON.parse(audit.result.content[0].text);
  assert.equal(auditData.findings.length, 4);
  assert.equal(auditData.findings[0].riskLevel, 'HIGH');
  assert.equal(auditData.findings[0].unsignedRevokeTx.privateKeyRequired, false);

  const proof = await dispatch({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'nym_privacy_proof', arguments: {} } });
  const proofData = JSON.parse(proof.result.content[0].text);
  assert.equal(proofData.exit.exitIp, '13.140.148.249');
  assert.equal(proofData.dns.ip, '52.48.137.37');
});

test('Static metadata-leak scanner catches clearnet BNB RPC leaks and produces valid SARIF 2.1.0', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nyx-scan-'));
  try {
    fs.writeFileSync(
      path.join(tmp, 'leaky_agent.mjs'),
      `const r = await fetch("https://bsc-dataseed.binance.org/");\nconst ws = new WebSocket("wss://bsc-rpc.publicnode.com");\n`,
    );
    const findings = scanDirectoryForClearnetRpcLeaks(tmp);
    assert.equal(findings.length, 2);
    assert.deepEqual(findings.map((f) => f.ruleId).sort(), ['NYX101', 'NYX102']);

    const sarif = buildSarifReport({ staticFindings: findings });
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].results.length, 2);

    // Ensure our own src/ directory has ZERO clearnet BNB RPC leaks!
    const selfFindings = scanDirectoryForClearnetRpcLeaks(path.resolve('src'));
    assert.equal(selfFindings.length, 0);

    // Ensure IP hash helper never returns raw IP
    const h = sha256Prefix('203.0.113.42');
    assert.ok(h.startsWith('sha256:') && !h.includes('203.0.113.42'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
