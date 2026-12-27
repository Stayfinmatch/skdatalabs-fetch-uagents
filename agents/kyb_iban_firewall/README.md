# SKVerity KYB & IBAN Firewall Agent

## 1. Summary
SKVerity KYB & IBAN Firewall is an autonomous pre-payment corporate compliance and Business Email Compromise (BEC) fraud guard for Fetch.ai Agentverse and ASI:One. Before an AI agent or accounts-payable workflow releases a bank wire, it deterministically validates 78-country ISO-13616 IBAN MOD-97 checksums, detects cross-border supplier-vs-bank domicile swaps, verifies live corporate legal status against the official Global GLEIF LEI registry, and returns a SHA-256 attested `PASS | REVIEW | BLOCK` verdict.

## 2. Key features
- **Deterministic ISO-13616 IBAN Validation:** Verifies country-specific lengths and MOD-97 checksums across 78+ SEPA, UK, Swiss, MENA, and global banking jurisdictions with zero LLM hallucination.
- **BEC Cross-Border & Silent Swap Detection:** Immediately flags `REVIEW / HIGH RISK` when an invoice routes funds to a foreign bank IBAN that disagrees with the supplier's registered corporate jurisdiction or a known baseline IBAN.
- **Live Global GLEIF LEI Entity Verification:** Queries official GLEIF records in real time for legal name, 20-character LEI, registered country, and active registration status.
- **SHA-256 Cryptographic Provenance:** Attaches a canonical `sha256:...` digest to every compliance report and bridges seamlessly to SK Data Labs' 42-tool MCP & `x402` USDC ecosystem.

## 3. Usage instructions
Send a natural-language message via ASI:One Chat or the AgentChatProtocol containing any combination of a supplier legal name, expected 2-letter ISO country, invoice IBAN, baseline IBAN, or 20-character LEI.

```text
Verify supplier Siemens AG in DE with invoice IBAN DE89370400440532013000
```

```text
Check supplier Danone in FR presenting foreign payout IBAN LT121000011101001000
```

## 4. Use cases / examples
- **Autonomous Procurement & Treasury Agents:** Gate outgoing SEPA/SWIFT invoice approvals before execution.
- **BEC Wire-Fraud Prevention:** Catch spoofed vendor invoices where attackers substitute a cross-border NeoBank IBAN (`LT`, `GB`) for a domestic German (`DE`) or French (`FR`) supplier.
- **Counterparty Onboarding:** Instantly look up official GLEIF LEI entity status in chat.

## 5. Limitations and known issues
- Bank account holder title matching requires banking-rail VoP/CoP; ISO-13616 verifies mathematical validity, bank country domicile, and baseline continuity.
- Deep 4-registry parallel dossiers (27-state EU VIES VAT, France INSEE, US SEC EDGAR, and 26,340+ OFAC SDN sanctions) are available via `npx -y skdatalabs-b2b-mcp` and `https://skdatalabs.com/iban-firewall`.

## 6. Metadata and credits
- **Organization:** SK Data Labs (`https://skdatalabs.com`)
- **Author:** Stefan Kachevskii
- **Version:** `1.0.0`
- **Open-Source Repository (MIT):** `https://github.com/Stayfinmatch/skdatalabs-fetch-uagents`
