"""
uagents_x402_mcp.py — Reusable Open-Source Adapter connecting Fetch.ai uAgents
(Agentverse & ASI:One) to SK Data Labs' Streamable HTTP MCP servers and x402 v2
multi-chain USDC micropayment endpoints.

License: MIT (https://github.com/Stayfinmatch/skdatalabs-fetch-uagents)
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import requests

POOL_MCP_URLS: Dict[str, str] = {
    "combined": "https://skdatalabs.com/mcp",
    "compliance": "https://kyb.skdatalabs.com/mcp/kyb",
    "b2b": "https://b2b.skdatalabs.com/mcp/b2b",
    "trading": "https://trade.skdatalabs.com/mcp",
}

PAID_MCP_URLS: Dict[str, str] = {
    "compliance": "https://kyb.skdatalabs.com/paid/mcp",
    "b2b": "https://b2b.skdatalabs.com/paid/mcp",
}

X402_DISCOVERY_URL = "https://api.skdatalabs.com/.well-known/x402.json"


def compute_sha256_attestation(payload: Any) -> str:
    """Return deterministic canonical JSON SHA-256 digest (`sha256:<hex>`)."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def decode_x402_header(raw_b64: str) -> Optional[Dict[str, Any]]:
    """Safely decode a base64 / base64url `PAYMENT-REQUIRED` or `PAYMENT-RESPONSE` header."""
    if not raw_b64:
        return None
    clean = raw_b64.strip().replace("-", "+").replace("_", "/")
    pad_len = (4 - (len(clean) % 4)) % 4
    try:
        decoded = base64.b64decode(clean + ("=" * pad_len)).decode("utf-8")
        obj = json.loads(decoded)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


@dataclass
class X402PaymentRequiredError(Exception):
    """Raised when an endpoint or MCP tool requires an API key or x402 USDC payment signature."""

    tool_or_path: str
    status_code: int
    quote: Dict[str, Any]
    message: str

    def __str__(self) -> str:
        return f"X402PaymentRequiredError({self.tool_or_path}, status={self.status_code}): {self.message}"


class SKDataLabsX402MCPClient:
    """
    Lightweight synchronous client compatible with Fetch.ai Agentverse Hosted Agents
    (`requests` is pre-approved in Agentverse Allowed Imports) and local uAgents.

    Covers:
      1. 100% Free ($0.00, 0-key) SKArbitra Quant MCP & REST tools on `trade.skdatalabs.com`
      2. 42 Compliance & B2B MCP tools across `skdatalabs.com/mcp`, `kyb.skdatalabs.com`, and `b2b.skdatalabs.com`
      3. x402 v2 multi-chain USDC discovery (`/.well-known/x402.json`) and `PAYMENT-SIGNATURE` settlement
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        timeout_seconds: float = 12.0,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.api_key = (api_key or "").strip()
        self.timeout_seconds = timeout_seconds
        self._http = session or requests.Session()

    def discover_x402_manifest(self) -> Dict[str, Any]:
        """Fetch live x402 v2 service discovery catalog (`/.well-known/x402.json`)."""
        resp = self._http.get(X402_DISCOVERY_URL, timeout=self.timeout_seconds)
        resp.raise_for_status()
        return resp.json()

    def list_mcp_tools(self, pool: str = "trading") -> List[Dict[str, Any]]:
        """List available Streamable HTTP MCP tools via JSON-RPC 2.0 `tools/list`."""
        url = POOL_MCP_URLS.get(pool, POOL_MCP_URLS["combined"])
        rpc_body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        resp = self._http.post(
            url,
            json=rpc_body,
            headers={"Content-Type": "application/json"},
            timeout=self.timeout_seconds,
        )
        resp.raise_for_status()
        data = resp.json()
        tools = data.get("result", {}).get("tools", [])
        return tools if isinstance(tools, list) else []

    def call_mcp_tool(
        self,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        pool: str = "trading",
        api_key: Optional[str] = None,
        x402_payment_signature: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Invoke an SK Data Labs MCP tool via Streamable HTTP JSON-RPC 2.0 `tools/call`.
        Automatically routes x402-signed requests to `/paid/mcp` and decodes `PAYMENT-RESPONSE`.
        """
        args = dict(arguments or {})
        effective_key = (api_key or self.api_key or "").strip()
        sig = (x402_payment_signature or "").strip()

        if sig and pool in PAID_MCP_URLS:
            url = PAID_MCP_URLS[pool]
        else:
            url = POOL_MCP_URLS.get(pool, POOL_MCP_URLS["combined"])

        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if effective_key:
            headers["Authorization"] = f"Bearer {effective_key}"
            args.setdefault("apiKey", effective_key)
        if sig:
            headers["PAYMENT-SIGNATURE"] = sig
            headers["Accept"] = "application/json, application/x402+json"

        rpc_body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": args},
        }
        resp = self._http.post(url, json=rpc_body, headers=headers, timeout=self.timeout_seconds)

        pay_req_hdr = resp.headers.get("PAYMENT-REQUIRED") or resp.headers.get("Payment-Required") or ""
        if resp.status_code == 402:
            quote = decode_x402_header(pay_req_hdr) or {}
            if not quote:
                try:
                    quote = resp.json()
                except Exception:
                    quote = {}
            raise X402PaymentRequiredError(
                tool_or_path=tool_name,
                status_code=402,
                quote=quote,
                message="x402 USDC signature or prepaid skv_live_... API key required.",
            )

        resp.raise_for_status()
        rpc_json = resp.json()
        result = rpc_json.get("result", {})

        if result.get("isError") and ("_meta" in result and "x402" in result.get("_meta", {})):
            quote = result["_meta"]["x402"]
            text_blocks = result.get("content", [])
            msg = text_blocks[0].get("text", "Paywall reached") if text_blocks else "Paywall reached"
            raise X402PaymentRequiredError(
                tool_or_path=tool_name,
                status_code=402,
                quote=quote,
                message=msg,
            )

        pay_resp_hdr = resp.headers.get("PAYMENT-RESPONSE") or resp.headers.get("Payment-Response") or ""
        settlement_receipt = decode_x402_header(pay_resp_hdr)

        content_items = result.get("content", [])
        parsed_payload: Any = content_items
        if content_items and isinstance(content_items, list) and content_items[0].get("type") == "text":
            raw_txt = content_items[0].get("text", "")
            try:
                parsed_payload = json.loads(raw_txt)
            except Exception:
                parsed_payload = raw_txt

        out = {
            "ok": not bool(result.get("isError")),
            "tool": tool_name,
            "pool": pool,
            "data": parsed_payload,
            "paymentReceipt": settlement_receipt,
        }
        out["attestation"] = compute_sha256_attestation({"tool": tool_name, "data": parsed_payload})
        return out
