/**
 * NyxShield MCP Server (Model Context Protocol — JSON-RPC 2.0 over stdio).
 * Lets autonomous AI coding / DeFi agents (Claude Code, Cursor, Codex, Gemini CLI,
 * local LLMs) interact with BNB Smart Chain, opBNB, and BSC Testnet 100% through
 * the 3-hop Nym Sphinx mixnet with zero IP, DNS, size, or burst-timing leakage.
 */

import readline from 'node:readline';
import { BSC_AUDIT_TARGETS } from './chains.mjs';

export const MCP_PROTOCOL_VERSION = '2024-11-05';

export const NYXSHIELD_MCP_TOOLS = Object.freeze([
  {
    name: 'bnb_private_block',
    description: 'Fetch latest BNB Chain block number and gas price routed 100% through the 3-hop Nym Mixnet with RFC-8259 payload padding.',
    inputSchema: {
      type: 'object',
      properties: {
        chain: { type: 'string', enum: ['bsc', 'opbnb', 'bsc-testnet'], default: 'bsc' },
      },
    },
  },
  {
    name: 'bnb_private_balance',
    description: 'Fetch native BNB balance for 1 or multiple addresses over Nym Mixnet. When given multiple addresses, applies Fisher-Yates shuffling + Poisson inter-arrival jitter + cover RPCs to defeat multi-wallet clustering.',
    inputSchema: {
      type: 'object',
      properties: {
        address: { type: 'string', description: 'Single 0x BNB address' },
        addresses: { type: 'array', items: { type: 'string' }, description: 'Multiple 0x addresses scanned with Poisson decorrelation' },
        chain: { type: 'string', enum: ['bsc', 'opbnb', 'bsc-testnet'], default: 'bsc' },
      },
    },
  },
  {
    name: 'bnb_private_allowance_audit',
    description: 'Privately audit BEP-20 token approvals on BNB Chain over Nym Mixnet and generate zero-key unsigned EIP-155 revocation transactions for high-risk spenders.',
    inputSchema: {
      type: 'object',
      properties: {
        owner: { type: 'string', description: '0x wallet address to audit (zero private key required)' },
        chain: { type: 'string', enum: ['bsc', 'opbnb', 'bsc-testnet'], default: 'bsc' },
      },
      required: ['owner'],
    },
  },
  {
    name: 'bnb_private_call',
    description: 'Execute a read-only eth_call against a BNB Chain contract over Nym Mixnet with uniform 512B+ payload bucketing.',
    inputSchema: {
      type: 'object',
      properties: {
        to: { type: 'string' },
        data: { type: 'string' },
        chain: { type: 'string', enum: ['bsc', 'opbnb', 'bsc-testnet'], default: 'bsc' },
      },
      required: ['to', 'data'],
    },
  },
  {
    name: 'bnb_private_tx_receipt',
    description: 'Privately fetch a BNB Chain transaction receipt over Nym Mixnet without revealing your IP to RPC providers.',
    inputSchema: {
      type: 'object',
      properties: {
        txHash: { type: 'string' },
        chain: { type: 'string', enum: ['bsc', 'opbnb', 'bsc-testnet'], default: 'bsc' },
      },
      required: ['txHash'],
    },
  },
  {
    name: 'bnb_private_broadcast_raw',
    description: 'Broadcast an externally/offline signed raw BNB Chain transaction (eth_sendRawTransaction) over Nym Mixnet so neither RPCs nor mempool observers see the broadcaster IP.',
    inputSchema: {
      type: 'object',
      properties: {
        signedTxHex: { type: 'string' },
        chain: { type: 'string', enum: ['bsc', 'opbnb', 'bsc-testnet'], default: 'bsc' },
      },
      required: ['signedTxHex'],
    },
  },
  {
    name: 'nym_privacy_proof',
    description: 'Verify live Nym Mixnet privacy guarantees: checks Nym Exit Gateway IP, resolves bsc-dataseed.binance.org via @nymproject/mix-dns, and reports LeakGuard 0-leak metrics.',
    inputSchema: {
      type: 'object',
      properties: {
        hostname: { type: 'string', default: 'bsc-dataseed.binance.org' },
      },
    },
  },
]);

export function createMcpDispatcher(bnbClient, transport) {
  return async function handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' } };
    }
    const { id, method, params } = msg;

    if (method === 'notifications/initialized') {
      return null; // notification requires no reply
    }

    if (method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: {
            name: 'nyxshield-bnb-nym',
            version: '1.0.0',
          },
        },
      };
    }

    if (method === 'ping') {
      return { jsonrpc: '2.0', id, result: {} };
    }

    if (method === 'tools/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: { tools: NYXSHIELD_MCP_TOOLS },
      };
    }

    if (method === 'tools/call') {
      const toolName = params?.name;
      const args = params?.arguments || {};
      try {
        let out;
        switch (toolName) {
          case 'bnb_private_block': {
            const chain = args.chain || 'bsc';
            const [blk, gas] = await Promise.all([
              bnbClient.getBlockNumber(chain),
              bnbClient.getGasPrice(chain),
            ]);
            out = { chain, blockNumber: blk.blockNumber, blockHex: blk.result, gasPriceGwei: gas.gasPriceGwei, latencyMs: blk.latencyMs, paddedBytes: blk.paddedBytes, transport: blk.transport };
            break;
          }
          case 'bnb_private_balance': {
            const chain = args.chain || 'bsc';
            if (Array.isArray(args.addresses) && args.addresses.length > 0) {
              out = await bnbClient.scanWalletsDecorrelated(args.addresses, { chainKey: chain });
            } else {
              const addr = args.address || BSC_AUDIT_TARGETS.samplePublicAddress;
              out = await bnbClient.getBalance(addr, chain);
            }
            break;
          }
          case 'bnb_private_allowance_audit': {
            out = await bnbClient.auditBep20Allowances(args.owner, { chainKey: args.chain || 'bsc' });
            break;
          }
          case 'bnb_private_call': {
            out = await bnbClient.callRpc('eth_call', [{ to: args.to, data: args.data }, 'latest'], args.chain || 'bsc');
            break;
          }
          case 'bnb_private_tx_receipt': {
            out = await bnbClient.getTransactionReceipt(args.txHash, args.chain || 'bsc');
            break;
          }
          case 'bnb_private_broadcast_raw': {
            out = await bnbClient.broadcastRawTransaction(args.signedTxHex, args.chain || 'bsc');
            break;
          }
          case 'nym_privacy_proof': {
            const host = args.hostname || 'bsc-dataseed.binance.org';
            const [exit, dns] = await Promise.all([
              transport.checkExitIp(),
              transport.resolveHostPrivate(host),
            ]);
            out = { exit, dns, metrics: transport.getMetrics() };
            break;
          }
          default:
            return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown MCP tool: ${toolName}` } };
        }
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
            isError: false,
          },
        };
      } catch (err) {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify({ error: err.message, code: err.code || 'TOOL_ERROR' }, null, 2) }],
            isError: true,
          },
        };
      }
    }

    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
  };
}

export async function runMcpStdioServer(bnbClient, transport) {
  await transport.connect();
  const dispatch = createMcpDispatcher(bnbClient, transport);
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      const reply = await dispatch(req);
      if (reply) {
        process.stdout.write(JSON.stringify(reply) + '\n');
      }
    } catch (err) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } }) + '\n',
      );
    }
  });
}
