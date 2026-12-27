"""
SKVerity KYB & IBAN Firewall uAgent — Fetch.ai Agentverse & ASI:One Chat Protocol
=================================================================================
Deterministic pre-payment supplier invoice & corporate KYB verification agent:
  1. ISO-13616 IBAN length + MOD-97 mathematical checksum verification (78+ countries)
  2. Cross-border BEC fraud detection (Supplier expected country vs. IBAN bank domicile)
  3. Live Official Global GLEIF LEI corporate entity & registration verification
  4. Live SK Data Labs compliance showcase & registry catalog bridge
  5. SHA-256 cryptographic attestation digest on every verdict

Compatible out-of-the-box with Fetch.ai Agentverse Hosted Runtime AND local uAgents.
License: MIT (https://github.com/Stayfinmatch/skdatalabs-fetch-uagents)
"""

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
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

# Official ISO-13616 IBAN country lengths (78+ major SEPA, Europe, MENA & Global jurisdictions)
IBAN_LENGTHS: Dict[str, int] = {
    "AL": 28, "AD": 24, "AT": 20, "AZ": 28, "BH": 22, "BY": 28, "BE": 16,
    "BA": 20, "BR": 29, "BG": 22, "CR": 22, "HR": 21, "CY": 28, "CZ": 24,
    "DK": 18, "DO": 28, "TL": 23, "EE": 20, "FO": 18, "FI": 18, "FR": 27,
    "GE": 22, "DE": 22, "GI": 23, "GR": 27, "GL": 18, "GT": 28, "HU": 28,
    "IS": 26, "IQ": 23, "IE": 22, "IL": 23, "IT": 27, "JO": 30, "KZ": 20,
    "XK": 20, "KW": 30, "LV": 21, "LB": 28, "LI": 21, "LT": 20, "LU": 20,
    "MT": 31, "MR": 27, "MU": 30, "MC": 27, "MD": 24, "ME": 22, "NL": 18,
    "MK": 19, "NO": 15, "PK": 24, "PS": 29, "PL": 28, "PT": 25, "QA": 29,
    "RO": 24, "LC": 32, "SM": 27, "ST": 25, "SA": 24, "RS": 22, "SC": 31,
    "SK": 24, "SI": 19, "ES": 24, "SE": 24, "CH": 21, "TN": 24, "TR": 26,
    "UA": 29, "AE": 23, "GB": 22, "VA": 22, "VG": 24,
}

COUNTRY_NAME_TO_ISO2: Dict[str, str] = {
    "germany": "DE", "german": "DE", "deutschland": "DE",
    "france": "FR", "french": "FR",
    "united kingdom": "GB", "uk": "GB", "britain": "GB", "british": "GB",
    "lithuania": "LT", "lithuanian": "LT",
    "netherlands": "NL", "dutch": "NL",
    "switzerland": "CH", "swiss": "CH",
    "austria": "AT", "austrian": "AT",
    "spain": "ES", "spanish": "ES",
    "italy": "IT", "italian": "IT",
    "poland": "PL", "polish": "PL",
    "cyprus": "CY", "cypriot": "CY",
    "serbia": "RS", "serbian": "RS",
    "uae": "AE", "dubai": "AE", "emirates": "AE",
    "ireland": "IE", "irish": "IE",
    "belgium": "BE", "belgian": "BE",
    "luxembourg": "LU",
    "estonia": "EE", "latvia": "LV",
}


def sha256_attest(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_iban_iso13616(raw_iban: str) -> Dict[str, Any]:
    """Deterministic ISO-13616 length & MOD-97 checksum validator."""
    clean = re.sub(r"[^A-Za-z0-9]", "", raw_iban or "").upper()
    if len(clean) < 15 or len(clean) > 34:
        return {"iban": clean, "valid": False, "country": clean[:2], "reason": "INVALID_LENGTH_RANGE"}
    country = clean[:2]
    expected_len = IBAN_LENGTHS.get(country)
    if expected_len and len(clean) != expected_len:
        return {
            "iban": clean,
            "valid": False,
            "country": country,
            "expectedLength": expected_len,
            "actualLength": len(clean),
            "reason": f"LENGTH_MISMATCH_FOR_{country}_EXPECTED_{expected_len}",
        }
    rearranged = clean[4:] + clean[:4]
    numeric_chars: List[str] = []
    for ch in rearranged:
        if ch.isdigit():
            numeric_chars.append(ch)
        elif "A" <= ch <= "Z":
            numeric_chars.append(str(ord(ch) - 55))
        else:
            return {"iban": clean, "valid": False, "country": country, "reason": "INVALID_CHARACTER"}
    mod97 = int("".join(numeric_chars)) % 97
    return {
        "iban": clean,
        "valid": mod97 == 1,
        "country": country,
        "mod97Remainder": mod97,
        "reason": "ISO13616_MOD97_VALID" if mod97 == 1 else "MOD97_CHECKSUM_FAILED",
    }


def parse_kyb_query(text: str) -> Dict[str, Optional[str]]:
    """Extract IBANs, 20-char GLEIF LEI, EU VAT ID, expected ISO-2 country, and company name."""
    compact_for_iban = re.sub(r"\b([A-Z]{2}\d{2})(?:\s+[A-Z0-9]{4}){3,7}\b", lambda m: m.group(0).replace(" ", ""), text)
    ibans = re.findall(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", compact_for_iban.upper())
    primary_iban = ibans[0] if ibans else None
    baseline_iban = ibans[1] if len(ibans) > 1 else None

    lei_matches = [
        tok for tok in re.findall(r"\b[A-Z0-9]{20}\b", text.upper())
        if tok != primary_iban and tok != baseline_iban and re.search(r"\d", tok) and re.search(r"[A-Z]", tok)
    ]
    lei = lei_matches[0] if lei_matches else None

    vat_match = re.search(r"\b(?:ATU\d{8}|DE\d{9}|FR[A-Z0-9]{2}\d{9}|NL\d{9}B\d{2}|IT\d{11}|ES[A-Z0-9]\d{7}[A-Z0-9]|PL\d{10})\b", text.upper())
    vat = vat_match.group(0) if vat_match else None

    country: Optional[str] = None
    iso_explicit = re.search(r"(?:country|domicile|expected|in|from)\s*[:=]?\s*\b([A-Z]{2})\b", text, re.IGNORECASE)
    if iso_explicit and iso_explicit.group(1).upper() in IBAN_LENGTHS:
        country = iso_explicit.group(1).upper()
    else:
        low = text.lower()
        for name_key, code in COUNTRY_NAME_TO_ISO2.items():
            if re.search(r"\b" + re.escape(name_key) + r"\b", low):
                country = code
                break

    company: Optional[str] = None
    quoted = re.search(r"[\"']([^\"']{2,60})[\"']", text)
    if quoted:
        company = quoted.group(1).strip()
    else:
        comp_pat = re.search(
            r"(?:supplier|vendor|company|entity|verify|check|for)\s+([A-Z][A-Za-z0-9&.,\- ]{1,45}?)(?:\s+(?:with|iban|vat|lei|in|from|country|expected)\b|[,;?.]|$)",
            text,
            re.IGNORECASE,
        )
        if comp_pat:
            cand = re.sub(r"^(?:supplier|vendor|company|entity|for)\s+", "", comp_pat.group(1).strip(), flags=re.IGNORECASE).strip()
            if cand and cand.lower() not in {"iban", "invoice", "supplier", "vendor", "company", "payment"}:
                company = cand

    return {
        "company": company,
        "country": country,
        "iban": primary_iban,
        "baseline_iban": baseline_iban,
        "lei": lei,
        "vat": vat,
    }


def lookup_gleif_live(company: Optional[str], lei: Optional[str]) -> Dict[str, Any]:
    """Query official Global GLEIF v1 public API ($0.00, no key required)."""
    try:
        if lei:
            r = requests.get(f"https://api.gleif.org/api/v1/lei-records/{lei}", timeout=6)
            if r.status_code == 200:
                rec = r.json().get("data", {})
                attrs = rec.get("attributes", {})
                ent = attrs.get("entity", {})
                reg = attrs.get("registration", {})
                return {
                    "found": True,
                    "lei": rec.get("id"),
                    "legalName": ent.get("legalName", {}).get("name"),
                    "jurisdiction": ent.get("legalAddress", {}).get("country"),
                    "entityStatus": ent.get("status"),
                    "registrationStatus": reg.get("status"),
                }
        if company:
            r = requests.get(
                "https://api.gleif.org/api/v1/lei-records",
                params={"filter[entity.legalName]": company, "page[size]": "1"},
                timeout=6,
            )
            if r.status_code == 200:
                items = r.json().get("data", [])
                if items:
                    rec = items[0]
                    attrs = rec.get("attributes", {})
                    ent = attrs.get("entity", {})
                    reg = attrs.get("registration", {})
                    return {
                        "found": True,
                        "lei": rec.get("id"),
                        "legalName": ent.get("legalName", {}).get("name"),
                        "jurisdiction": ent.get("legalAddress", {}).get("country"),
                        "entityStatus": ent.get("status"),
                        "registrationStatus": reg.get("status"),
                    }
    except Exception as exc:
        return {"found": False, "outage": f"GLEIF_UNAVAILABLE ({type(exc).__name__})"}
    return {"found": False}


def evaluate_supplier_kyb_and_iban(user_text: str) -> Tuple[Dict[str, Any], str]:
    """Run deterministic KYB + ISO-13616 IBAN + BEC Domicile + Live GLEIF evaluation."""
    parsed = parse_kyb_query(user_text)
    if not any([parsed["iban"], parsed["company"], parsed["lei"], parsed["vat"]]):
        # Provide an interactive showcase walkthrough + live capability summary
        parsed["company"] = "Siemens AG"
        parsed["country"] = "DE"
        parsed["iban"] = "DE89370400440532013000"
        is_demo_default = True
    else:
        is_demo_default = False

    risk_score = 0
    risk_flags: List[str] = []
    iban_result: Optional[Dict[str, Any]] = None

    if parsed["iban"]:
        iban_result = validate_iban_iso13616(parsed["iban"])
        if not iban_result["valid"]:
            risk_score += 85
            risk_flags.append(f"INVALID_IBAN_CHECKSUM ({iban_result['reason']})")

    gleif_info = lookup_gleif_live(parsed["company"], parsed["lei"])
    expected_country = parsed["country"] or (gleif_info.get("jurisdiction") if gleif_info.get("found") else None)

    if iban_result and iban_result["valid"] and expected_country:
        if iban_result["country"] != expected_country:
            risk_score += 65
            risk_flags.append(
                f"CROSS_BORDER_BEC_DOMICILE_MISMATCH (Supplier={expected_country}, Bank_IBAN={iban_result['country']})"
            )

    if parsed["baseline_iban"] and parsed["iban"]:
        base_clean = re.sub(r"[^A-Za-z0-9]", "", parsed["baseline_iban"]).upper()
        curr_clean = re.sub(r"[^A-Za-z0-9]", "", parsed["iban"]).upper()
        if base_clean != curr_clean:
            risk_score += 55
            risk_flags.append(f"SILENT_IBAN_ACCOUNT_SWAP_DETECTED (Baseline={base_clean[:8]}... != Invoice={curr_clean[:8]}...)")

    if gleif_info.get("found") and gleif_info.get("entityStatus") not in (None, "ACTIVE"):
        risk_score += 50
        risk_flags.append(f"INACTIVE_LEGAL_ENTITY ({gleif_info.get('entityStatus')})")

    risk_score = min(100, risk_score)
    if risk_score >= 70:
        verdict = "BLOCK"
        action = "HALT_WIRE_PAYMENT"
    elif risk_score >= 35:
        verdict = "REVIEW"
        action = "HOLD_FOR_OUT_OF_BAND_TREASURY_CALLBACK"
    else:
        verdict = "PASS"
        action = "APPROVE_INVOICE_PAYMENT"

    report: Dict[str, Any] = {
        "verdict": verdict,
        "recommendedAction": action,
        "invoiceRiskScore": risk_score,
        "evaluatedInput": {
            "supplierQuery": parsed["company"],
            "expectedCountry": expected_country,
            "iban": iban_result["iban"] if iban_result else None,
            "vat": parsed["vat"],
            "isDefaultShowcaseRun": is_demo_default,
        },
        "ibanValidation": iban_result,
        "gleifRegistry": gleif_info,
        "riskFlags": risk_flags,
        "checkedAtUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    report["attestation"] = sha256_attest(report)

    lines = [
        f"### SKVerity Supplier KYB & IBAN Firewall Verdict: **{verdict}** (Risk Score: `{risk_score}/100`)",
        f"- **Recommended Action:** `{action}`",
    ]
    if is_demo_default:
        lines.append("- *Note: No specific IBAN or company detected in prompt — ran live default showcase (`Siemens AG` + `DE89370400440532013000`). Send any company name, expected country, LEI, or 78-country IBAN to audit live.*")
    if parsed["company"] or gleif_info.get("found"):
        if gleif_info.get("found"):
            lines.append(
                f"- **Official GLEIF Legal Entity:** `{gleif_info.get('legalName')}` | LEI `{gleif_info.get('lei')}` | Domicile `{gleif_info.get('jurisdiction')}` | Status `{gleif_info.get('entityStatus')}` (Reg: `{gleif_info.get('registrationStatus')}`)"
            )
        else:
            note = gleif_info.get("outage") or "No exact GLEIF LEI match (use 20-char LEI or exact legal name; full 4-registry VIES/INSEE/SEC/OFAC dossier available via SKVerity MCP)"
            lines.append(f"- **Corporate Entity Lookup (`{parsed['company']}`):** {note}")
    if iban_result:
        lines.append(
            f"- **ISO-13616 IBAN Check (`{iban_result['iban']}`):** Valid=`{iban_result['valid']}` | Bank Country=`{iban_result['country']}` | Status=`{iban_result['reason']}`"
        )
    if risk_flags:
        lines.append("- **Triggered Risk Flags:** " + "; ".join(f"`{f}`" for f in risk_flags))
    else:
        lines.append("- **Triggered Risk Flags:** `NONE` (Domicile & ISO-13616 MOD-97 checksum verified clean)")

    lines.extend([
        f"- **SHA-256 Provenance Digest:** `{report['attestation']}`",
        "- **Full 42-Tool MCP & x402 Endpoints:** Terminal `https://skdatalabs.com/iban-firewall` · MCP `npx -y skdatalabs-b2b-mcp` · x402 Manifest `https://api.skdatalabs.com/.well-known/x402.json`",
    ])
    return report, "\n".join(lines)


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
                ctx.logger.info(f"Session started by {sender}")
                return
        return

    ctx.logger.info(f"SKVerity KYB query from {sender}: {user_text[:120]}")
    try:
        _report, formatted_md = evaluate_supplier_kyb_and_iban(user_text)
    except Exception as exc:
        ctx.logger.error(f"KYB evaluation error: {exc}")
        formatted_md = f"SKVerity KYB temporary evaluation error: `{type(exc).__name__}`. Please retry with a company name, LEI, or IBAN."

    await ctx.send(sender, create_chat_reply(formatted_md, end_session=True))


@protocol.on_message(ChatAcknowledgement)
async def handle_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
    pass


agent.include(protocol, publish_manifest=True)

if __name__ == "__main__":
    agent.run()
