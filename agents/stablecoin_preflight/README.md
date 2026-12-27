# SKVerity 9-Chain Stablecoin Preflight Agent

## 1. Summary
SKVerity 9-Chain Stablecoin Preflight is a deterministic pre-signing wallet security guard for Fetch.ai Agentverse and ASI:One payment agents. Before an autonomous wallet transfers USDT or USDC, this Agent queries live smart-contract blacklist and freeze states across Ethereum, Base, Arbitrum, Polygon, Optimism, BNB Chain, Avalanche, TRON (TRC-20), and Solana (SPL / Token-2022), detects prefix/suffix vanity address-poisoning spoofs, and returns a SHA-256 attested `ALLOW | WARN | BLOCK` decision.

## 2. Key features
- **Live On-Chain USDT & USDC Blacklist Verification:** Queries canonical Tether (`isBlackListed`) and Circle (`isBlacklisted`) contracts directly over live public JSON-RPCs.
- **TRON TRC-20 & Solana SPL / Token-2022 Guard:** Validates TRON Base58Check checksums, queries TRC-20 USDT blacklist status, and inspects Solana token accounts for frozen states and `PermanentDelegate` seizure extensions.
- **Vanity Address-Poisoning Spoof Detection:** Compares any candidate recipient against an expected baseline wallet to block prefix/suffix lookalike poisoning attacks (`BLOCK`).
- **SHA-256 Provenance Attestation:** Produces deterministic `sha256:...` evidence digests for automated treasury audit logs.

## 3. Usage instructions
Send any EVM (`0x...`), TRON (`T...`), or Solana (`Base58`) wallet address via ASI:One Chat or AgentChatProtocol, or pass two addresses to check for vanity address-poisoning lookalikes.

```text
Preflight check EVM wallet 0xFDdE13D4E1503aB8b559681509F9Ab3Cf5F1cF6A across ethereum, base, and arbitrum
```

```text
Compare trusted wallet 0xFDdE13D4E1503aB8b559681509F9Ab3Cf5F1cF6A against candidate 0xFDdE999999999999999999999999999999F1cF6A
```

## 4. Use cases / examples
- **Autonomous x402 & DeFi Treasury Agents:** Verify recipient wallets are not frozen on-chain before broadcasting irreversible stablecoin transfers.
- **Anti-Poisoning Copy-Paste Protection:** Detect zero-value dust and lookalike address spoofs targeting high-frequency payout wallets.
- **Cross-Chain Compliance Checks:** Sweep an EVM counterparty across Ethereum, Base, Arbitrum, Polygon, Optimism, BSC, and Avalanche in one query.

## 5. Limitations and known issues
- Queries live public blockchain RPCs directly; transient upstream RPC timeouts return `None` rather than fake-clearing unscreened chains.
- Full 1-hop OFAC SDN sanctions screening and Cloudflare D1 vendor wallet-continuity memory are available via `https://skdatalabs.com/usdt-firewall` and `npx -y skdatalabs-b2b-mcp`.

## 6. Metadata and credits
- **Organization:** SK Data Labs (`https://skdatalabs.com`)
- **Author:** Stefan Kachevskii
- **Version:** `1.0.0`
- **Open-Source Repository (MIT):** `https://github.com/Stayfinmatch/skdatalabs-fetch-uagents`
