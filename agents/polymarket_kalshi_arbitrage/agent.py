"""
SKArbitra Polymarket-Kalshi Arbitrage & L2 Quant uAgent — Fetch.ai Agentverse & ASI:One
=======================================================================================
Zero-custody prediction-market & perp execution intelligence agent backed by
SKArbitra's 100% FREE ($0.00, 0-key) edge engine (`https://trade.skdatalabs.com`):
  1. Polymarket vs. Kalshi strict-twin cross-venue arbitrage spreads (fee-adjusted net edge)
  2. Polymarket CLOB L2 orderbook depth & $500 / $2,500 VWAP execution slippage
  3. Polymarket 5m / 15m whale probability repricing & volume spike movers
  4. Hyperliquid HIP-3 equities & commodities perps (NVDA, TSLA, GOLD, SPACEX) funding & spreads
  5. 7-Chain Token RugCheck & Solana Token-2022 anti-rug audit

Compatible out-of-the-box with Fetch.ai Agentverse Hosted Runtime AND local uAgents.
License: MIT (https://github.com/Stayfinmatch/skdatalabs-fetch-uagents)
"""

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
from uuid import uuid4

import requests
from uagents import Agent, Context, Protocol
from uagents_core.contrib.protocols.chat import (
    ChatAcknowledgement,
    ChatMessage,
    EndSessionContent,
    StartSessionContent,
    TextContent,
    chat_protocol_spec,
)

TRADE_BASE_URL = "https://trade.skdatalabs.com"


def sha256_attest(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def select_quant_intent(user_text: str) -> Tuple[str, Dict[str, str]]:
    """Route natural-language ASI:One query to the exact SKArbitra $0.00 live endpoint."""
    low = user_text.lower()
    evm_match = re.search(r"\b0x[a-fA-F0-9]{40}\b", user_text)
    sol_match = re.search(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b", user_text)

    if "rug" in low or "honeypot" in low or "token" in low and (evm_match or sol_match):
        addr = evm_match.group(0) if evm_match else (sol_match.group(0) if sol_match else "So11111111111111111111111111111111111111112")
        chain = "solana" if not addr.startswith("0x") else ("ethereum" if "ethereum" in low else "base")
        return "token_risk", {"address": addr, "chain": chain}

    if any(k in low for k in ["hip-3", "hip3", "hyperliquid", "nvda", "tsla", "spacex", "funding"]):
        params: Dict[str, str] = {"limit": "6"}
        for tk in ["NVDA", "TSLA", "GOLD", "SPACEX", "AAPL", "META"]:
            if tk.lower() in low:
                params["query"] = tk
                break
        return "hip3", params

    if any(k in low for k in ["whale", "mover", "momentum", "spike", "alpha", "5m", "15m"]):
        return "movers", {}

    if any(k in low for k in ["slippage", "orderbook", "vwap", "depth", "clob"]):
        params = {"notionalUsd": "1000"}
        for kw in ["bitcoin", "btc", "eth", "fed", "rate", "trump", "recession"]:
            if kw in low:
                params["query"] = kw
                break
        return "slippage", params

    params = {"limit": "6"}
    for kw in ["bitcoin", "btc", "eth", "fed", "rate", "cpi", "recession", "crypto", "macro"]:
        if kw in low:
            params["query"] = kw
            break
    return "arbitrage", params


def query_skarbitra_live(user_text: str) -> Tuple[Dict[str, Any], str]:
    intent, params = select_quant_intent(user_text)
    route_map = {
        "arbitrage": "/v1/prediction-markets/arbitrage",
        "slippage": "/v1/polymarket/orderbook-edge",
        "movers": "/v1/polymarket/alpha-movers",
        "hip3": "/v1/hl/hip3-arbitrage",
        "token_risk": "/v1/crypto/token-risk",
    }
    path = route_map[intent]
    url = f"{TRADE_BASE_URL}{path}"

    resp = requests.get(url, params=params, timeout=10.0)
    resp.raise_for_status()
    raw_data = resp.json()

    # Unwrap MCP-bridged JSON text if wrapped
    data: Dict[str, Any] = raw_data if isinstance(raw_data, dict) else {"raw": raw_data}
    if "content" in data and isinstance(data["content"], list) and data["content"]:
        try:
            inner = json.loads(data["content"][0].get("text", "{}"))
            if isinstance(inner, dict):
                data = inner
        except Exception:
            pass

    digest = sha256_attest({"intent": intent, "path": path, "data": data})
    lines: List[str] = []

    if intent == "arbitrage":
        opps = (
            data.get("opportunities")
            or data.get("pairs")
            or data.get("matches")
            or data.get("markets")
            or []
        )
        lines.append(f"### SKArbitra Live Polymarket vs. Kalshi Arbitrage Scan (`{len(opps)}` active pairs inspected)")
        if opps and isinstance(opps, list):
            for idx, opp in enumerate(opps[:5], start=1):
                if not isinstance(opp, dict):
                    continue
                title = opp.get("eventTitle") or opp.get("title") or opp.get("question") or "Matched Contract"
                edge = opp.get("netFeeAdjustedEdgeBps") or opp.get("netEdgeBps") or opp.get("spreadBps") or opp.get("edgePct") or "live"
                poly_p = opp.get("polymarketYesPct") or opp.get("polyYes") or opp.get("polymarketPrice") or "-"
                kalshi_p = opp.get("kalshiNoEquivalentYesPct") or opp.get("kalshiYes") or opp.get("kalshiPrice") or "-"
                lines.append(f"{idx}. **{title}** — Poly: `{poly_p}` | Kalshi: `{kalshi_p}` | Net Edge: `{edge} bps`")
        else:
            note = data.get("note") or data.get("summary") or "0 strict-twin spreads above fee threshold at this second (markets tightly arbitraged; try `whale movers` or `orderbook slippage`)."
            lines.append(f"- **Live Market Status:** {note}")

    elif intent == "movers":
        movers = data.get("movers") or data.get("markets") or data.get("items") or []
        lines.append(f"### SKArbitra Live Polymarket CLOB Whale & Momentum Movers (`{len(movers)}` contracts)")
        for idx, mv in enumerate(movers[:5], start=1):
            if not isinstance(mv, dict):
                continue
            q = mv.get("question") or mv.get("title") or mv.get("slug") or "Polymarket Contract"
            price = mv.get("yesPrice") or mv.get("price") or mv.get("lastTradePrice") or "-"
            vol = mv.get("volume24h") or mv.get("volume") or "-"
            lines.append(f"{idx}. **{q}** — YES Price: `{price}` | 24h Volume: `${vol}`")
        if not movers:
            lines.append(f"- **Snapshot:** `{json.dumps(data)[:320]}`")

    elif intent == "slippage":
        mkt = data.get("market") or data
        lines.append("### SKArbitra Live Polymarket CLOB L2 Orderbook & VWAP Slippage")
        q = mkt.get("question") or mkt.get("title") or params.get("query", "Top Liquid Market")
        verdict = data.get("executionVerdict") or mkt.get("verdict") or "LIVE_L2_BOOK"
        sp = mkt.get("spreadBps") or mkt.get("spread") or "-"
        s500 = mkt.get("slippage500UsdBps") or mkt.get("slippageBps") or "-"
        lines.append(f"- **Market:** {q} (`{verdict}`)")
        lines.append(f"- **Bid/Ask Spread:** `{sp} bps` | **VWAP Slippage ($500–$1k):** `{s500} bps`")

    elif intent == "hip3":
        rows = data.get("opportunities") or data.get("markets") or data.get("perps") or []
        lines.append(f"### SKArbitra Hyperliquid HIP-3 Equities & Builder Perps (`{len(rows)}` markets)")
        for idx, r_item in enumerate(rows[:5], start=1):
            if not isinstance(r_item, dict):
                continue
            sym = r_item.get("symbol") or r_item.get("coin") or r_item.get("ticker") or "HIP-3"
            mark = r_item.get("markPx") or r_item.get("markPrice") or r_item.get("price") or "-"
            apr = r_item.get("fundingAprPct") or r_item.get("annualizedFundingPct") or r_item.get("funding") or "-"
            lines.append(f"{idx}. **`{sym}`** — Mark: `${mark}` | Annualized Funding: `{apr}%`")
        if not rows:
            lines.append(f"- **Live HIP-3 Payload:** `{json.dumps(data)[:320]}`")

    else:
        verdict = data.get("verdict") or data.get("riskLevel") or "INSPECTED"
        score = data.get("riskScore")
        lines.append(f"### SKArbitra 7-Chain Token & Solana Token-2022 Anti-Rug Audit: **{verdict}**")
        lines.append(f"- **Token Address:** `{params.get('address')}` (`{params.get('chain')}`) | **Risk Score:** `{score}`")
        flags = data.get("riskFlags") or data.get("warnings") or []
        if flags:
            lines.append("- **Flags:** " + "; ".join(f"`{f}`" for f in flags[:6]))

    lines.extend([
        f"- **SHA-256 Provenance Digest:** `{digest}`",
        "- **Zero-Custody Execution & Free MCP ($0.00, 0 Keys):** Terminal `https://trade.skdatalabs.com` · Non-Custodial Sign `https://trade.skdatalabs.com/sign` · MCP `npx -y skarbitra-mcp`",
    ])
    return data, "\n".join(lines)


def extract_message_text(msg: ChatMessage) -> str:
    if hasattr(msg, "text") and callable(getattr(msg, "text")):
        try:
            val = msg.text()
            if val:
                return str(val).strip()
        except Exception:
            pass
    parts: List[str] = []
    for item in getattr(msg, "content", []) or []:
        if isinstance(item, TextContent) and getattr(item, "text", None):
            parts.append(str(item.text))
    return "\n".join(parts).strip()


def create_chat_reply(text: str, end_session: bool = True) -> ChatMessage:
    content: List[Any] = [TextContent(type="text", text=text)]
    if end_session:
        content.append(EndSessionContent(type="end-session"))
    return ChatMessage(
        timestamp=datetime.now(timezone.utc),
        msg_id=uuid4(),
        content=content,
    )


agent = Agent()
protocol = Protocol(spec=chat_protocol_spec)


@protocol.on_message(ChatMessage)
async def handle_message(ctx: Context, sender: str, msg: ChatMessage):
    await ctx.send(
        sender,
        ChatAcknowledgement(
            timestamp=datetime.now(timezone.utc),
            acknowledged_msg_id=msg.msg_id,
        ),
    )
    user_text = extract_message_text(msg)
    if not user_text:
        for item in getattr(msg, "content", []) or []:
            if isinstance(item, StartSessionContent):
                return
        return

    ctx.logger.info(f"SKArbitra query from {sender}: {user_text[:120]}")
    try:
        _data, md = query_skarbitra_live(user_text)
    except Exception as exc:
        ctx.logger.error(f"SKArbitra live query error: {exc}")
        md = (
            f"SKArbitra edge endpoint temporary notice (`{type(exc).__name__}`). "
            "Try asking for `Polymarket vs Kalshi arbitrage`, `Polymarket whale movers`, `CLOB slippage for Bitcoin`, or `Hyperliquid HIP-3 NVDA funding`."
        )

    await ctx.send(sender, create_chat_reply(md, end_session=True))


@protocol.on_message(ChatAcknowledgement)
async def handle_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
    pass


agent.include(protocol, publish_manifest=True)

if __name__ == "__main__":
    agent.run()
