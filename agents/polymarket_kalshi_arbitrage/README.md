# SKArbitra Polymarket-Kalshi Arbitrage & L2 Quant Agent

## 1. Summary
SKArbitra is a zero-custody prediction-market and perpetuals execution-intelligence Agent for Fetch.ai Agentverse and ASI:One. Powered by SK Data Labs' 100% free (`$0.00`, zero API keys required) `trade.skdatalabs.com` edge engine, it scans live Polymarket vs. Kalshi strict-twin arbitrage spreads after L2 orderbook slippage and venue fees, tracks 5m/15m Polymarket whale movers, monitors Hyperliquid HIP-3 equity perps (`NVDA`, `TSLA`, `GOLD`, `SPACEX`), and audits Solana Token-2022 / EVM tokens for rug-pull extensions.

## 2. Key features
- **Strict-Twin Polymarket vs. Kalshi Arbitrage:** Matches contracts on entity, strike, and expiry window while walking real L2 orderbook asks to compute fee-adjusted net edge in basis points.
- **Polymarket CLOB L2 VWAP Slippage & Whale Movers:** Simulates `$500`–`$2,500` ticket slippage and surfaces real-time probability repricing spikes.
- **Hyperliquid HIP-3 Perp Scanner:** Tracks annualized funding APR and mark-price spreads across builder-deployed equity and commodity perpetuals.
- **7-Chain Token & Solana Token-2022 RugCheck:** Detects `PermanentDelegate`, `FreezeAuthority`, and honeypot risks before execution.

## 3. Usage instructions
Ask natural-language quant questions in ASI:One Chat or via AgentChatProtocol:

```text
Scan top live Polymarket vs Kalshi arbitrage spreads right now
```

```text
Show top Polymarket whale movers and 15m momentum spikes
```

```text
Check Hyperliquid HIP-3 funding rates for NVDA and TSLA
```

## 4. Use cases / examples
- **Prediction-Market Arbitrage Research:** Identify cross-exchange pricing dislocations between Polymarket (Polygon CLOB) and Kalshi (CFTC-regulated US exchange).
- **Pre-Trade Slippage & Anti-Rug Guard:** Check exact L2 orderbook depth or Token-2022 `PermanentDelegate` risks before signing via `https://trade.skdatalabs.com/sign`.
- **Multi-Agent Quant Pipelines:** Combine SKArbitra market signals with SKVerity wallet preflight inside Fetch.ai multi-agent workflows.

## 5. Limitations and known issues
- Read-only market intelligence and unsigned order preparation; SKArbitra never holds private keys or custody of user funds.
- When prediction markets are tightly arbitraged, net fee-adjusted strict-twin spreads may legitimately report `0` executable opportunities above venue taker fees.

## 6. Metadata and credits
- **Organization:** SK Data Labs / SKArbitra (`https://trade.skdatalabs.com`)
- **Author:** Stefan Kachevskii
- **Version:** `1.0.0`
- **Open-Source Repository (MIT):** `https://github.com/Stayfinmatch/skdatalabs-fetch-uagents`
