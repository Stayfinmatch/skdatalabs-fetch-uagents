"""
Deterministic unit test suite for `skdatalabs-fetch-uagents`:
  - Validates ISO-13616 MOD-97 IBAN checksum & cross-border BEC swap detection
  - Validates TRON Base58Check address decoding & vanity address-poisoning detection
  - Validates SKArbitra query intent router
  - Validates `SKDataLabsX402MCPClient` SHA-256 attestation & x402 base64 header decoding
  - Stubs `uagents` & `uagents_core` cleanly if running in a minimal CI container without uagents installed
"""

import base64
import json
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _install_uagents_stub_if_missing() -> None:
    try:
        import requests
    except ImportError:
        m=types.ModuleType("requests"); m.Session=object; sys.modules["requests"]=m
    try:
        import uagents  # noqa: F401
        import uagents_core.contrib.protocols.chat  # noqa: F401
        return
    except ImportError:
        pass

    uagents_mod = types.ModuleType("uagents")

    class DummyProtocol:
        def __init__(self, spec=None, name=None, version=None):
            self.spec = spec

        def on_message(self, _model):
            def decorator(fn):
                return fn
            return decorator

    class DummyAgent:
        def __init__(self, *args, **kwargs):
            pass

        def include(self, *args, **kwargs):
            pass

        def run(self):
            pass

    class DummyContext:
        pass

    uagents_mod.Agent = DummyAgent
    uagents_mod.Context = DummyContext
    uagents_mod.Protocol = DummyProtocol
    sys.modules["uagents"] = uagents_mod

    for mod_name in [
        "uagents_core",
        "uagents_core.contrib",
        "uagents_core.contrib.protocols",
    ]:
        sys.modules[mod_name] = types.ModuleType(mod_name)

    chat_mod = types.ModuleType("uagents_core.contrib.protocols.chat")

    class _Base:
        def __init__(self, **kwargs):
            for k, v in kwargs.items():
                setattr(self, k, v)

    class TextContent(_Base):
        pass

    class StartSessionContent(_Base):
        pass

    class EndSessionContent(_Base):
        pass

    class ChatAcknowledgement(_Base):
        pass

    class ChatMessage(_Base):
        def text(self) -> str:
            parts = [
                c.text for c in getattr(self, "content", [])
                if isinstance(c, TextContent) and hasattr(c, "text")
            ]
            return "\n".join(parts)

    chat_mod.TextContent = TextContent
    chat_mod.StartSessionContent = StartSessionContent
    chat_mod.EndSessionContent = EndSessionContent
    chat_mod.ChatAcknowledgement = ChatAcknowledgement
    chat_mod.ChatMessage = ChatMessage
    chat_mod.chat_protocol_spec = "AgentChatProtocol_0.3.0"
    sys.modules["uagents_core.contrib.protocols.chat"] = chat_mod


_install_uagents_stub_if_missing()

from adapter.uagents_x402_mcp import compute_sha256_attestation, decode_x402_header  # noqa: E402
from agents.kyb_iban_firewall.agent import parse_kyb_query, validate_iban_iso13616  # noqa: E402
from agents.polymarket_kalshi_arbitrage.agent import select_quant_intent  # noqa: E402
from agents.stablecoin_preflight.agent import base58check_to_hex20, detect_vanity_poisoning  # noqa: E402


class TestSKDataLabsFetchUAgents(unittest.TestCase):
    def test_valid_german_and_uk_ibans(self):
        de = validate_iban_iso13616("DE89 3704 0044 0532 0130 00")
        self.assertTrue(de["valid"])
        self.assertEqual(de["country"], "DE")

        gb = validate_iban_iso13616("GB29NWBK60161331926819")
        self.assertTrue(gb["valid"])
        self.assertEqual(gb["country"], "GB")

    def test_invalid_iban_mod97_and_length(self):
        bad_chk = validate_iban_iso13616("DE00370400440532013000")
        self.assertFalse(bad_chk["valid"])
        self.assertEqual(bad_chk["reason"], "MOD97_CHECKSUM_FAILED")

        bad_len = validate_iban_iso13616("DE8937040044053201")
        self.assertFalse(bad_len["valid"])
        self.assertIn("LENGTH_MISMATCH", bad_len["reason"])

    def test_kyb_query_parser_extracts_bec_mismatch_inputs(self):
        parsed = parse_kyb_query("Check supplier Danone in FR with foreign IBAN LT121000011101001000")
        self.assertEqual(parsed["company"], "Danone")
        self.assertEqual(parsed["country"], "FR")
        self.assertEqual(parsed["iban"], "LT121000011101001000")

    def test_tron_base58check_decoder(self):
        # Official Tether TRC-20 USDT contract on TRON Mainnet
        hex20 = base58check_to_hex20("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")
        self.assertIsNotNone(hex20)
        self.assertEqual(len(hex20), 40)
        # Corrupted checksum must return None
        self.assertIsNone(base58check_to_hex20("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj61"))

    def test_vanity_address_poisoning_detector(self):
        trusted = "0xFDdE13D4E1503aB8b559681509F9Ab3Cf5F1cF6A"
        spoof = "0xFDdE999999999999999999999999999999F1cF6A"
        unrelated = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"

        res_spoof = detect_vanity_poisoning(trusted, spoof)
        self.assertTrue(res_spoof["spoofDetected"])
        self.assertGreaterEqual(res_spoof["matchingPrefixChars"], 4)
        self.assertGreaterEqual(res_spoof["matchingSuffixChars"], 6)

        res_clean = detect_vanity_poisoning(trusted, unrelated)
        self.assertFalse(res_clean["spoofDetected"])

    def test_quant_intent_routing(self):
        intent1, p1 = select_quant_intent("Scan Hyperliquid HIP-3 funding rates for NVDA")
        self.assertEqual(intent1, "hip3")
        self.assertEqual(p1.get("query"), "NVDA")

        intent2, _ = select_quant_intent("Show Polymarket whale movers and 15m spikes")
        self.assertEqual(intent2, "movers")

        intent3, p3 = select_quant_intent("Check token rug risk for 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
        self.assertEqual(intent3, "token_risk")
        self.assertEqual(p3["chain"], "base")

    def test_adapter_sha256_and_x402_header_decoder(self):
        d1 = compute_sha256_attestation({"b": 2, "a": 1})
        d2 = compute_sha256_attestation({"a": 1, "b": 2})
        self.assertEqual(d1, d2)
        self.assertTrue(d1.startswith("sha256:"))

        sample_quote = {"x402Version": 2, "accepts": [{"network": "eip155:8453", "amount": "50000"}]}
        encoded = base64.b64encode(json.dumps(sample_quote).encode("utf-8")).decode("ascii")
        decoded = decode_x402_header(encoded)
        self.assertEqual(decoded["x402Version"], 2)


if __name__ == "__main__":
    unittest.main()
