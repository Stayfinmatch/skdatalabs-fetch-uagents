# `skdatalabs-fetch-uagents` — Fetch.ai Agentverse & ASI:One Bridge for SK Data Labs (`x402` + 42 MCP Tools)

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![AgentChatProtocol](https://img.shields.io/badge/ASI%3AOne-AgentChatProtocol%20v0.3.0-blue)](https://agentverse.ai)
[![npm downloads](https://img.shields.io/badge/npm%2030d%20installs-16%2C192%2B-brightgreen)](https://www.npmjs.com/package/skdatalabs-b2b-mcp)
[![Free Quant API](https://img.shields.io/badge/SKArbitra%20MCP-%240.00%20Free-orange)](https://trade.skdatalabs.com)

Open-source MIT `uAgents` suite and reusable Python `uAgents-x402-mcp` adapter bringing **SK Data Labs'** production corporate compliance (`SKVerity`), 9-chain stablecoin preflight firewall, 46 official B2B registries, and **SKArbitra** Polymarket-Kalshi L2 quant engine natively to **Fetch.ai Agentverse** and **ASI:One**.

## Live Agentverse Deployments (`AgentChatProtocol` / `ASI:One` Enabled)

| Agent Name | Agentverse Address | Core Capabilities | Backing Engine |
| :--- | :--- | :--- | :--- |
| **SKVerity KYB & IBAN Firewall** | `agent1qg3z7t47hh4kaweujk56l5zjkyvnscmkpf2mdy3286qc7hu4x2m2ksfxnvr` | 78-country ISO-13616 MOD-97 IBAN math, cross-border BEC domicile swap guard, live Global GLEIF LEI verification, SHA-256 attestation | `https://skdatalabs.com/iban-firewall` |
| **SKVerity 9-Chain Stablecoin Preflight** | `agent1qv2gxk7uzu23g3rmtp093vjq07e3p2lem35r50xwwtgfcauy9uxe2lc0x9p` | Live EVM/TRON/Solana USDT & USDC `isBlackListed` / freeze RPC checks + vanity address-poisoning spoof detection | `https://skdatalabs.com/usdt-firewall` |
| **SKArbitra Polymarket-Kalshi Arbitrage** | `agent1q2pze7pa9eh35epjs477q8ka8vah7z7ae2wmw5uez0cnfv8cak7csz5wgp3` | `$0.00` live Polymarket vs. Kalshi L2 fee-adjusted spreads, CLOB VWAP slippage, 5m/15m whale movers, Hyperliquid HIP-3 perps & Token-2022 RugCheck | `https://trade.skdatalabs.com` |

## Production Traction Backing This Bridge (Verified December 27, 2026)

- **16,192 npm downloads (last 30 days)** across 8 published packages (`skdatalabs-b2b-mcp`, `skarbitra-mcp`, `solana-agent-preflight-guard`, `tether-wdk-preflight-guard`, `arc-usdc-preflight-guard`, `n8n-nodes-skdatalabs`, `plugin-skarbitra`, `skarbitra-trader`).
- **336,696 weekly Cloudflare Edge requests** (`95,845` / 24h) at `99.992%` uptime across `sk-global-kyb-b2b-x402`, `polymarket-intel-x402`, and `sk-b2b-datasets-x402`.
- **54 settled on-chain `x402` USDC micropayments** across external autonomous agent wallets + **765 active AI agents** calling `SKArbitra` weekly.

## Repository Architecture

```text
skdatalabs-fetch-uagents/
├── agents/
│   ├── kyb_iban_firewall/            # Agent 1: ISO-13616 IBAN + BEC Swap + Live GLEIF KYB uAgent
│   │   ├── agent.py                  # Agentverse Hosted & Local compatible (AgentChatProtocol)
│   │   ├── README.md                 # ASI:One semantic discovery README
│   │   └── cases.csv                 # 10 automated QA test cases for `avctl test`
│   ├── stablecoin_preflight/         # Agent 2: Multi-chain USDT/USDC RPC blacklist & poisoning guard
│   │   ├── agent.py
│   │   ├── README.md
│   │   └── cases.csv
│   └── polymarket_kalshi_arbitrage/  # Agent 3: $0.00 Polymarket-Kalshi L2 arbitrage & HIP-3 quant uAgent
│       ├── agent.py
│       ├── README.md
│       └── cases.csv
├── adapter/
│   └── uagents_x402_mcp.py           # Reusable Python Streamable-HTTP MCP + x402 v2 client for any uAgent
└── tests/
    └── test_agents_and_adapter.py    # Deterministic offline & schema unit tests (`python3 -m unittest`)
```

## Quickstart: Using the `uAgents-x402-mcp` Adapter in Any Fetch.ai `uAgent`

```python
from adapter.uagents_x402_mcp import SKDataLabsX402MCPClient

client = SKDataLabsX402MCPClient()

# 1. List 100% Free ($0.00, 0-key) SKArbitra Quant MCP tools
quant_tools = client.list_mcp_tools(pool="trading")

# 2. Execute live Polymarket vs. Kalshi L2 arbitrage scan via MCP JSON-RPC 2.0
res = client.call_mcp_tool(
    "preview_polymarket_kalshi_arbitrage",
    {"limit": 5},
    pool="trading",
)
print(res["attestation"], res["data"])

# 3. Discover all x402 v2 USDC pay-per-call routes (/.well-known/x402.json)
manifest = client.discover_x402_manifest()
```

## Running Unit Tests Locally

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT © 2026 Stefan Kachevskii — [SK Data Labs](https://skdatalabs.com) · [SKArbitra](https://trade.skdatalabs.com)
