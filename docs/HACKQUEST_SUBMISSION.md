# BNB Privacy Hackathon (Nym Track) — Ready-to-Paste HackQuest Submission Pack

**Hackathon:** BNB Privacy Hackathon (https://www.hackquest.io/hackathons/BNB-Privacy-Hackathon)  
**Target Track:** **Nym — Network Privacy for Wallets, Apps and Agents ($10,000 USD)**  
**Deadline:** January 15, 2027 (23:59 UTC)

---

## Project Title
`NyxShield — Fail-Closed Nym Mixnet Privacy Gateway, MCP Server & Metadata-Leak Auditor for BNB Chain Agents and Wallets`

## Tagline (One-Liner)
`Zero-leak 3-hop Nym Sphinx Mixnet privacy for BNB Chain wallets & autonomous AI agents using the full Nym Smolmix Trifecta (mix-fetch + mix-dns + mix-websocket), Poisson decorrelation, and SARIF CI leak gates.`

## Links
- **GitHub Repository:** `https://github.com/zuhalsicim/nyxshield-bnb-nym`
- **Live Interactive App (Zero-CDN, Strict-CSP Browser Nym Observatory):** `https://zuhalsicim.github.io/nyxshield-bnb-nym/`
- **Demo Video (YouTube):** *(paste YouTube URL after uploading `docs/nyxshield-demo.mp4`)*

---

## Project Description (HackQuest Submission Body)
Even when BNB Chain users or autonomous AI DeFi agents rotate addresses or use privacy protocols, network-layer metadata exposes them immediately: RPC providers log host IPs against wallet queries, OS DNS resolvers expose `bsc-dataseed` lookups, multi-wallet balance bursts cluster addresses by arrival time, and accidental clearnet `fetch()` fallbacks break privacy silently.

**NyxShield** is a fail-closed, MIT-licensed network privacy stack built specifically for **BNB Smart Chain (56), opBNB (204), and BSC Testnet (97)** using the **complete Nym Smolmix SDK Trifecta** (`@nymproject/mix-fetch@3.1.2`, `@nymproject/mix-dns@0.3.7`, `@nymproject/mix-websocket@0.3.7` sharing one `@nymproject/mix-tunnel@0.3.7` 3-hop Sphinx tunnel):

1. **Autonomous Agent MCP Server (`nyxshield mcp`):** Exposes 7 Model Context Protocol tools (`bnb_private_block`, `bnb_private_balance`, `bnb_private_allowance_audit`, `bnb_private_call`, `bnb_private_tx_receipt`, `bnb_private_broadcast_raw`, `nym_privacy_proof`) so Claude Code, Cursor, Codex, Gemini CLI, and local DeFi agents interact with BNB Chain without ever leaking operator IP, DNS, or wallet cluster timing.
2. **Anti-Correlation Traffic Shaper:** Pads diverse JSON-RPC methods into identical RFC-8259 `512B` buckets (`100/100` uniformity score), applies Fisher-Yates wallet order shuffling + Poisson inter-arrival jitter + decoy cover RPCs, and validates timing randomness via a Kolmogorov-Smirnov test.
3. **Fail-Closed LeakGuard (`NYM_LEAK_GUARD_BLOCKED`):** Deterministically refuses pre-tunnel clearnet fallbacks, HTTP downgrades, SSRF hosts, identifying headers, and raw `globalThis.fetch` leaks (`5/5` red-team vectors blocked, `0` clearnet leaks).
4. **Drop-In Local JSON-RPC Proxy (`localhost:8549`) & Zero-Key BEP-20 Revocation Builder:** Works out of the box with MetaMask, Viem, Ethers v6, and Foundry without ever touching private keys.
5. **SARIF 2.1.0 Metadata-Leak CI Gate (`nyxshield audit`) & Live Zero-CDN Browser Observatory:** Lets any BNB developer block clearnet RPC leaks in GitHub Actions, and lets judges execute real live Nym mixnet proofs (`mixDNS`, Exit IP mask, BSC/opBNB/Testnet RPCs, and `MixWebSocket` `newHeads`) directly in their browser with zero external CDNs.

**Verified Live Nym Mainnet Receipts (`artifacts/live-nym-proof.json`):**
- Tunnel bootstrap: `2,493 ms` (624 auto-discovered IPRs)
- Private `mixDNS('bsc-dataseed.binance.org')`: `52.49.84.217` (`2,069 ms`, 0 ISP DNS leaks)
- Exit IP masked: `185.46.70.70` (`masked: true`, warm mixnet RPC latency `380–660 ms`)
- Live chains verified over Nym: BSC Mainnet `#141,836,821`, opBNB `#221,110,379`, BSC Testnet `#150,962,882`
- Live `MixWebSocket` `newHeads`: 2 live BSC blocks (`#141,836,877` & `#141,836,878`) streamed over Nym
- LeakGuard & SARIF audit: `5/5` red-team vectors blocked, `100/100` payload uniformity, `0` clearnet leaks.

---

## Ready-to-Post X (Twitter) Announcement (Required by BNB Privacy Hackathon)
```text
Built NyxShield for the @BNBCHAIN Privacy Hackathon (@nymproject Track) 🛡️

Autonomous BNB agents & wallets leak IP, DNS & multi-wallet timing metadata on every RPC call.

NyxShield routes EVERYTHING through Nym's 3-hop Sphinx mixnet using ALL 3 Smolmix SDKs:
✅ @nymproject/mix-fetch (BSC, opBNB & Testnet RPCs in 380–660ms warm!)
✅ @nymproject/mix-dns (0 OS/ISP DNS leaks)
✅ @nymproject/mix-websocket (live BSC newHeads over Nym!)
✅ 7-tool MCP server for AI agents + Poisson jitter + 512B uniform padding
✅ Fail-closed LeakGuard (NYM_LEAK_GUARD_BLOCKED) + SARIF 2.1.0 CI gate

Live zero-CDN browser demo: https://zuhalsicim.github.io/nyxshield-bnb-nym/
Code (MIT): https://github.com/zuhalsicim/nyxshield-bnb-nym

#BNBPrivacyHackathon #Nym #BNBChain #Privacy #MCP
```
