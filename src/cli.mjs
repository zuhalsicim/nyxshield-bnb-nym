#!/usr/bin/env node
/**
 * NyxShield Unified CLI:
 *   nyxshield proxy [--port 8549]         Start drop-in local BNB JSON-RPC proxy over Nym Mixnet
 *   nyxshield mcp                         Start stdio MCP Server (7 Nym-routed BNB Agent tools)
 *   nyxshield proof [--no-ws]             Run live Nym Mainnet proof & write artifacts/
 *   nyxshield audit [dir]                 Static clearnet-RPC leak scan + SARIF 2.1.0 report
 *   nyxshield ws-watch [chain] [blocks]   Stream live BNB newHeads over @nymproject/mix-websocket
 */

import fs from 'node:fs';
import path from 'node:path';
import { NyxNymTransport } from './nym-transport.mjs';
import { PrivateBnbClient } from './bnb-rpc.mjs';
import { startPrivacyProxyServer } from './proxy-server.mjs';
import { runMcpStdioServer } from './mcp-server.mjs';
import { runLiveNymProof, scanDirectoryForClearnetRpcLeaks, buildSarifReport } from './audit-cli.mjs';

const [, , cmd = 'help', ...rest] = process.argv;

async function main() {
  if (cmd === 'proxy') {
    const portIdx = rest.indexOf('--port');
    const port = portIdx >= 0 ? Number(rest[portIdx + 1]) || 8549 : 8549;
    const transport = new NyxNymTransport();
    const bnb = new PrivateBnbClient(transport);
    console.error('[NyxShield] Bootstrapping Nym 3-hop Sphinx mixnet tunnel...');
    const conn = await transport.connect();
    const { port: boundPort } = await startPrivacyProxyServer(bnb, transport, { host: '127.0.0.1', port });
    console.error(`[NyxShield] Tunnel ready in ${conn.bootstrapMs} ms`);
    console.error(`[NyxShield] Local BNB Privacy RPC Proxy listening on:`);
    console.error(`  BSC Mainnet : http://127.0.0.1:${boundPort}/bsc`);
    console.error(`  opBNB       : http://127.0.0.1:${boundPort}/opbnb`);
    console.error(`  BSC Testnet : http://127.0.0.1:${boundPort}/bsc-testnet`);
    console.error(`  Health/Stats: http://127.0.0.1:${boundPort}/health`);
    return;
  }

  if (cmd === 'mcp') {
    const transport = new NyxNymTransport();
    const bnb = new PrivateBnbClient(transport);
    await runMcpStdioServer(bnb, transport);
    return;
  }

  if (cmd === 'proof') {
    const includeWs = !rest.includes('--no-ws');
    console.log('[NyxShield] Running live 3-hop Nym Mixnet proof against BSC Mainnet, opBNB, BSC Testnet, mixDNS & MixWebSocket...');
    const { proof, proofPath, sarifPath } = await runLiveNymProof({ includeWs });
    console.log('\n=== NYXSHIELD LIVE NYM PRIVACY PROOF ===');
    console.log(`Tunnel bootstrap : ${proof.tunnel.bootstrapMs} ms`);
    console.log(`Private mixDNS   : ${proof.dnsProof.hostname} -> ${proof.dnsProof.ip} (${proof.dnsProof.latencyMs} ms)`);
    console.log(`Exit IP Masked   : ${proof.ipProof.masked} (Nym Exit IP: ${proof.ipProof.nymExitIp}, host hash: ${proof.ipProof.hostIpHash})`);
    console.log(`BSC Mainnet (56) : block ${proof.chains.bsc.blockNumber.toLocaleString()} | gas ${proof.chains.bsc.gasPriceGwei} gwei | ${proof.chains.bsc.latencyMs} ms | ${proof.chains.bsc.paddedBytes}B bucket`);
    console.log(`opBNB (204)      : block ${proof.chains.opbnb.blockNumber.toLocaleString()} | ${proof.chains.opbnb.latencyMs} ms | ${proof.chains.opbnb.paddedBytes}B bucket`);
    console.log(`BSC Testnet (97) : block ${proof.chains['bsc-testnet'].blockNumber.toLocaleString()} | ${proof.chains['bsc-testnet'].latencyMs} ms | ${proof.chains['bsc-testnet'].paddedBytes}B bucket`);
    console.log(`Decorrelated Scan: ${proof.agentDecorrelation.walletsScanned} wallets + ${proof.agentDecorrelation.decoysSent} cover decoys | KS D=${proof.agentDecorrelation.timingKs.dStat}`);
    console.log(`MixWebSocket     : ${proof.wsProof?.heads?.length || 0} live BSC blocks streamed over Nym`);
    console.log(`LeakGuard RedTeam: ${proof.redTeam.blocked}/${proof.redTeam.total} blocked | clearnet leaks = ${proof.redTeam.clearnetLeaks}`);
    console.log(`Uniformity Score : ${proof.metrics.payloadUniformityScore}/100`);
    console.log(`Saved Proof JSON : ${proofPath}`);
    console.log(`Saved SARIF 2.1.0: ${sarifPath}`);
    process.exit(0);
  }

  if (cmd === 'audit') {
    const dir = path.resolve(rest[0] || '.');
    const findings = scanDirectoryForClearnetRpcLeaks(dir);
    const sarif = buildSarifReport({ staticFindings: findings });
    const outPath = path.resolve('artifacts', 'nyxshield-static-audit.sarif');
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(sarif, null, 2) + '\n', 'utf8');
    console.log(`[NyxShield Audit] Scanned ${dir} -> ${findings.length} clearnet BNB RPC leak(s) found.`);
    for (const f of findings) {
      console.log(`  [${f.ruleId}] ${f.file}:${f.line} — ${f.message}`);
    }
    console.log(`[NyxShield Audit] SARIF 2.1.0 written to ${outPath}`);
    process.exit(findings.some((f) => f.level === 'error') ? 1 : 0);
  }

  if (cmd === 'ws-watch') {
    const chainKey = rest[0] || 'bsc';
    const maxBlocks = Number(rest[1]) || 2;
    const transport = new NyxNymTransport();
    const bnb = new PrivateBnbClient(transport);
    await transport.connect();
    const res = await bnb.watchNewHeadsPrivate({ chainKey, maxBlocks, timeoutMs: 25_000 });
    console.log(JSON.stringify(res, null, 2));
    await transport.disconnect();
    process.exit(0);
  }

  console.log(`NyxShield — Fail-Closed Nym Mixnet Privacy Gateway & MCP Server for BNB Chain

Usage:
  node src/cli.mjs proxy [--port 8549]         Drop-in local BNB JSON-RPC privacy proxy
  node src/cli.mjs mcp                         Stdio MCP server (7 Nym-routed BNB agent tools)
  node src/cli.mjs proof [--no-ws]             Execute real Nym Mixnet proof & emit JSON + SARIF
  node src/cli.mjs audit [dir]                 Scan repo for clearnet BNB RPC leaks (SARIF 2.1.0)
  node src/cli.mjs ws-watch [bsc|opbnb] [N]    Watch live BNB newHeads via @nymproject/mix-websocket
`);
}

main().catch((err) => {
  console.error('[NyxShield FATAL]', err?.message || err);
  process.exit(1);
});
