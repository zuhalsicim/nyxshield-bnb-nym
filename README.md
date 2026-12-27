# NYXSHIELD — Fail-Closed Nym Mixnet Privacy Gateway, MCP Server & Metadata-Leak Auditor for BNB Chain

> **Built for the BNB Privacy Hackathon — Nym Track (`Network Privacy for Wallets, Apps and Agents`)**
>
> **Live Zero-CDN Browser Observatory:** https://zuhalsicim.github.io/nyxshield-bnb-nym/  
> **Demo Video (`1:54` Spoken Walkthrough, 1280×720 H.264):** https://github.com/zuhalsicim/nyxshield-bnb-nym/releases/download/v1.0.0/nyxshield-demo.mp4  
> **Verified Live Proof Artifact:** [`artifacts/live-nym-proof.json`](artifacts/live-nym-proof.json) · **SARIF 2.1.0 CI Audit:** [`artifacts/nyxshield-audit.sarif`](artifacts/nyxshield-audit.sarif)

---

## Why NyxShield?

Even when BNB Chain users or autonomous AI DeFi agents use fresh wallets or privacy contracts, **network-layer metadata deanonymizes them immediately**:
1. **IP-to-Wallet Linkage:** Every `eth_getBalance`, `eth_call`, and `eth_sendRawTransaction` reveals your IP address and geolocation directly to RPC providers.
2. **OS/ISP DNS Leakage:** Resolving `bsc-dataseed.binance.org` via the host OS leaks BNB Chain usage before a single packet reaches a proxy.
3. **Multi-Wallet Burst Clustering:** When an AI agent checks 3–10 wallet balances in a tight loop from one IP, the RPC node links all wallets permanently.
4. **Payload-Size Fingerprinting & Silent Fallbacks:** Distinct JSON-RPC byte lengths betray which method was called, and buggy libraries silently fall back to clearnet `fetch()` if a tunnel hiccups.

**NyxShield** solves **all four leaks end-to-end** using the **entire Nym Smolmix Trifecta** (`@nymproject/mix-fetch@3.1.2` + `@nymproject/mix-dns@0.3.7` + `@nymproject/mix-websocket@0.3.7` sharing ONE `@nymproject/mix-tunnel@0.3.7` 3-hop Sphinx mixnet tunnel) across **three real surfaces**:
- **`nyxshield mcp`** — Full Model Context Protocol (MCP) server exposing **7 Nym-routed BNB Chain Agent tools** (for Claude Code, Cursor, Codex, Gemini CLI, and local AI agents) with Fisher-Yates wallet shuffling, Poisson jitter, and cover RPCs.
- **`nyxshield proxy`** — Drop-in localhost JSON-RPC privacy proxy (`http://127.0.0.1:8549/bsc`, `/opbnb`, `/bsc-testnet`) for MetaMask, Viem, Ethers v6, and Foundry `cast` with zero private-key exposure.
- **`nyxshield audit` & `nyxshield proof`** — Automated static + runtime **Metadata-Leak Auditor & SARIF 2.1.0 CI Gate** blocking clearnet BNB RPC leaks before merge.

---

## Architecture

```mermaid
flowchart LR
    A["Autonomous AI Agent (MCP)<br/>or MetaMask / Viem / Foundry"] --> B["Fail-Closed LeakGuard<br/>NYM_LEAK_GUARD_BLOCKED<br/>Header Scrubber + Fetch Trap"]
    B --> C["Anti-Correlation Shaper<br/>512B RFC-8259 Buckets<br/>Poisson Jitter + Cover RPCs"]
    C --> D["Nym Smolmix Trifecta<br/>mix-fetch · mix-dns · mix-websocket<br/>(3-Hop Sphinx Mixnet + SURBs)"]
    D --> E["Nym Exit IPR<br/>Host IP Masked"]
    E --> F["BNB Smart Chain (56)<br/>opBNB (204)<br/>BSC Testnet (97)"]
```

---

## Verified Real Live Nym Mainnet Receipts (Zero Mocks)

Captured live on **December 27, 2026** via `node src/cli.mjs proof` ([`artifacts/live-nym-proof.json`](artifacts/live-nym-proof.json) — host clearnet IP is hashed locally via SHA-256 and never persisted):

| Verification Check | Real Live Result | Transport / Enforcement |
|---|---|---|
| **Nym Tunnel Bootstrap** | **`2,493 ms`** (`624` auto-discovered IPRs) | `@nymproject/mix-tunnel@0.3.7` (`smolmix-wasm`) |
| **Private DNS (`bsc-dataseed.binance.org`)** | **`52.49.84.217`** (`2,069 ms`, 0 OS/ISP leaks) | `@nymproject/mix-dns@0.3.7` |
| **Exit IP Masking Proof** | **Nym Exit IP `185.46.70.70`** (`masked: true`, `hostIpHash != exitIpHash`) | `@nymproject/mix-fetch@3.1.2` |
| **BSC Mainnet (Chain 56)** | **Block `#141,836,821`** (`0.05 gwei`, `1,987 ms`, `512B` bucket) | `@nymproject/mix-fetch@3.1.2` |
| **opBNB Mainnet (Chain 204)** | **Block `#221,110,379`** (`4,167 ms`, `512B` bucket) | `@nymproject/mix-fetch@3.1.2` |
| **BSC Testnet (Chain 97)** | **Block `#150,962,882`** (`12,393 ms`, `512B` bucket) | `@nymproject/mix-fetch@3.1.2` |
| **Multi-Wallet Decorrelation** | **3 wallets + 1 cover decoy**, warm latency **`380–660 ms`**, KS `D=0.5896 <= 0.7852` (`PASS`) | Fisher-Yates + Poisson + Decoys |
| **Live WebSocket `newHeads` Stream** | **2 live BSC blocks streamed** (`#141,836,877`, `#141,836,878` in `4.66s`) | `@nymproject/mix-websocket@0.3.7` |
| **Payload Uniformity Score** | **`100 / 100`** (`512B` RFC-8259 uniform buckets) | `src/shaper.mjs` |
| **LeakGuard Red-Team & Static Audit** | **`5/5` attack vectors blocked (`NYM_LEAK_GUARD_BLOCKED`), `0` clearnet leaks, `0` SARIF findings** | `src/leak-guard.mjs` + `nyxshield audit` |

---

## Quickstart (Node.js >= 22)

```bash
npm install
npm test                    # Run full 7-suite automated verification (100% pass)
node src/cli.mjs proof      # Run real live Nym Mixnet proof -> artifacts/live-nym-proof.json & SARIF 2.1.0
node src/cli.mjs proxy      # Start drop-in local BNB privacy proxy on http://127.0.0.1:8549/bsc
node src/cli.mjs mcp        # Start stdio MCP server exposing 7 Nym-routed BNB Agent tools
node src/cli.mjs audit src  # Static clearnet BNB RPC leak scan (exits non-zero on leaks)
npm run web:build           # Build zero-CDN browser observatory into web/dist
```

### Connecting AI Agents (`nyxshield-mcp`)
Add to your MCP client config (Claude Code, Cursor, Codex, Gemini CLI):
```json
{
  "mcpServers": {
    "nyxshield-bnb": {
      "command": "node",
      "args": ["src/cli.mjs", "mcp"]
    }
  }
}
```

### Connecting MetaMask / Viem / Ethers / Foundry
- **MetaMask / Foundry:** Point your BSC RPC URL to `http://127.0.0.1:8549/bsc` (or `/opbnb`, `/bsc-testnet`).
- **Viem:** `http('https://bsc-dataseed.binance.org/', { fetchFn: transport.getViemFetchFn(), timeout: 60_000 })`
- **Ethers v6:** `request.getUrlFunc = transport.getEthersGetUrlFn()`

---

## License
MIT License — see [`LICENSE`](LICENSE).
