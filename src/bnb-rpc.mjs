/**
 * High-level Private BNB Chain JSON-RPC Client built on NyxNymTransport.
 * Supports BSC Mainnet, opBNB Mainnet, and BSC Testnet with automatic RPC failover,
 * RFC-8259 payload bucketing, Poisson multi-wallet decorrelation, BEP-20 allowance auditing,
 * and private WebSocket newHeads streaming.
 */

import {
  getChain,
  isValidEvmAddress,
  encodeAllowanceCall,
  buildUnsignedRevokeTx,
  formatWeiToBnb,
  BSC_AUDIT_TARGETS,
} from './chains.mjs';
import { executeDecorrelatedBatch, makeDecoyRpcPayload } from './shaper.mjs';

export class PrivateBnbClient {
  constructor(transport, { defaultChain = 'bsc', minBucket = 512 } = {}) {
    this.transport = transport;
    this.defaultChain = defaultChain;
    this.minBucket = minBucket;
    this._rpcId = 1;
  }

  nextId() {
    this._rpcId += 1;
    return this._rpcId;
  }

  /** Execute a single JSON-RPC method over Nym with fallback across healthy chain RPC endpoints. */
  async callRpc(method, params = [], chainKey = this.defaultChain) {
    const chain = getChain(chainKey);
    const payload = { jsonrpc: '2.0', id: this.nextId(), method, params };
    let lastErr;
    for (const url of chain.rpcUrls) {
      try {
        const res = await this.transport.rpcPrivate(url, payload, { minBucket: this.minBucket });
        if (res.json?.error) {
          throw new Error(`RPC error ${res.json.error.code}: ${res.json.error.message}`);
        }
        return {
          chain: chain.key,
          chainId: chain.chainId,
          method,
          endpoint: url,
          result: res.json.result,
          latencyMs: res.latencyMs,
          rawBytes: res.rawBytes,
          paddedBytes: res.paddedBytes,
          bucket: res.bucket,
          transport: res.transport,
        };
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error(`All RPC endpoints failed for ${chain.key}`);
  }

  /** Forward an arbitrary raw JSON-RPC payload (single or batch) over Nym for the local proxy. */
  async forwardRawRpc(payload, chainKey = this.defaultChain) {
    const chain = getChain(chainKey);
    let lastErr;
    for (const url of chain.rpcUrls) {
      try {
        return await this.transport.rpcPrivate(url, payload, { minBucket: this.minBucket });
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr;
  }

  async getBlockNumber(chainKey = this.defaultChain) {
    const r = await this.callRpc('eth_blockNumber', [], chainKey);
    return { ...r, blockNumber: parseInt(r.result, 16) };
  }

  async getGasPrice(chainKey = this.defaultChain) {
    const r = await this.callRpc('eth_gasPrice', [], chainKey);
    const wei = BigInt(r.result || '0x0');
    return { ...r, gasPriceWei: wei.toString(), gasPriceGwei: +(Number(wei) / 1e9).toFixed(4) };
  }

  async getBalance(address, chainKey = this.defaultChain) {
    if (!isValidEvmAddress(address)) throw new Error(`Invalid BNB address: ${address}`);
    const r = await this.callRpc('eth_getBalance', [address, 'latest'], chainKey);
    return { ...r, address, balanceWei: BigInt(r.result || '0x0').toString(), balanceBnb: formatWeiToBnb(r.result) };
  }

  async getTransactionReceipt(txHash, chainKey = this.defaultChain) {
    if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) throw new Error(`Invalid txHash: ${txHash}`);
    return this.callRpc('eth_getTransactionReceipt', [txHash], chainKey);
  }

  async broadcastRawTransaction(signedTxHex, chainKey = this.defaultChain) {
    if (!/^0x[0-9a-fA-F]{20,}$/.test(signedTxHex)) throw new Error('Invalid signed raw transaction hex');
    return this.callRpc('eth_sendRawTransaction', [signedTxHex], chainKey);
  }

  /**
   * Privacy-preserving multi-wallet balance scan with Poisson burst decorrelation + cover RPCs
   * so an RPC provider cannot cluster the agent's addresses by synchronized arrival time.
   */
  async scanWalletsDecorrelated(addresses, { chainKey = this.defaultChain, meanDelayMs = 220, coverRatio = 0.34 } = {}) {
    for (const a of addresses) {
      if (!isValidEvmAddress(a)) throw new Error(`Invalid address in batch: ${a}`);
    }
    const tasks = addresses.map((addr) => () => this.getBalance(addr, chainKey));
    const batch = await executeDecorrelatedBatch(tasks, {
      meanDelayMs,
      coverRatio,
      onDecoy: (seq) => {
        const decoy = makeDecoyRpcPayload(seq);
        return this.callRpc(decoy.method, decoy.params, chainKey);
      },
    });
    return {
      chain: chainKey,
      wallets: batch.results,
      decoysSent: batch.decoysSent,
      totalEmitted: batch.totalEmitted,
      timingKs: batch.timingKs,
    };
  }

  /**
   * Private BEP-20 Allowance Risk Auditor (zero private keys) + unsigned EIP-155 revoke tx generator.
   */
  async auditBep20Allowances(ownerAddress, { chainKey = 'bsc', meanDelayMs = 150 } = {}) {
    if (!isValidEvmAddress(ownerAddress)) throw new Error(`Invalid owner address: ${ownerAddress}`);
    const pairs = [];
    for (const token of BSC_AUDIT_TARGETS.tokens.slice(0, 2)) {
      for (const spender of BSC_AUDIT_TARGETS.spenders.slice(0, 2)) {
        pairs.push({ token, spender });
      }
    }
    const tasks = pairs.map(({ token, spender }) => async () => {
      const data = encodeAllowanceCall(ownerAddress, spender.address);
      const res = await this.callRpc('eth_call', [{ to: token.address, data }, 'latest'], chainKey);
      const allowance = BigInt(res.result && res.result !== '0x' ? res.result : '0x0');
      const isUnlimited = allowance >= (1n << 200n);
      const hasRisk = allowance > 0n;
      return {
        token: token.symbol,
        tokenAddress: token.address,
        spender: spender.label,
        spenderAddress: spender.address,
        allowanceRaw: allowance.toString(),
        unlimited: isUnlimited,
        riskLevel: isUnlimited ? 'HIGH' : hasRisk ? 'MEDIUM' : 'NONE',
        latencyMs: res.latencyMs,
        paddedBytes: res.paddedBytes,
        unsignedRevokeTx: hasRisk
          ? buildUnsignedRevokeTx({
              chainKey,
              tokenAddress: token.address,
              spenderAddress: spender.address,
              fromAddress: ownerAddress,
            })
          : null,
      };
    });

    const batch = await executeDecorrelatedBatch(tasks, {
      meanDelayMs,
      coverRatio: 0.25,
      onDecoy: (seq) => {
        const decoy = makeDecoyRpcPayload(seq);
        return this.callRpc(decoy.method, decoy.params, chainKey);
      },
    });
    return {
      owner: ownerAddress,
      chain: chainKey,
      findings: batch.results,
      decoysSent: batch.decoysSent,
      timingKs: batch.timingKs,
    };
  }

  /**
   * Subscribe to real-time BNB Chain `newHeads` headers over @nymproject/mix-websocket!
   */
  async watchNewHeadsPrivate({ chainKey = 'bsc', maxBlocks = 2, timeoutMs = 25_000 } = {}) {
    const chain = getChain(chainKey);
    const wsUrl = chain.wsUrls[0];
    const t0 = Date.now();
    const ws = await this.transport.openWebSocketPrivate(wsUrl);
    const heads = [];

    return new Promise((resolve, reject) => {
      const timer = setTimeout(async () => {
        try {
          await ws.close();
        } catch {}
        resolve({ chain: chain.key, wsUrl, heads, elapsedMs: Date.now() - t0, transport: 'nym-mix-websocket', timedOut: heads.length === 0 });
      }, timeoutMs);

      ws.addEventListener('message', async (ev) => {
        try {
          const text = typeof ev.data === 'string' ? ev.data : new TextDecoder().decode(ev.data);
          const msg = JSON.parse(text);
          if (msg.method === 'eth_subscription' && msg.params?.result?.number) {
            const h = msg.params.result;
            heads.push({
              number: parseInt(h.number, 16),
              numberHex: h.number,
              hash: h.hash,
              timestamp: parseInt(h.timestamp, 16),
              receivedAt: new Date().toISOString(),
            });
            if (heads.length >= maxBlocks) {
              clearTimeout(timer);
              try {
                await ws.close();
              } catch {}
              resolve({ chain: chain.key, wsUrl, heads, elapsedMs: Date.now() - t0, transport: 'nym-mix-websocket', timedOut: false });
            }
          }
        } catch {}
      });

      ws.addEventListener('error', (err) => {
        clearTimeout(timer);
        reject(new Error(`MixWebSocket error: ${err?.message || 'unknown'}`));
      });

      ws.send(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_subscribe', params: ['newHeads'] })).catch((e) => {
        clearTimeout(timer);
        reject(e);
      });
    });
  }
}
