# File: ~/ai-secops/control_plane/egress_scrubber.py
# WHY: Fail-closed RE2 Zone-1 to Zone-4 egress scrubber, pre-tool traversal guard, and <450 BPE untrusted tool output wrapper for google-adk 2.16.0.
from __future__ import annotations

import base64
import ipaddress
import json
import logging
import re as stdlib_re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Literal, Pattern

from google.adk.agents.callback_context import CallbackContext
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types

logger = logging.getLogger("secops.egress_scrubber")

try:
    import re2 as _re_engine

    USING_RE2 = True
except ImportError:
    _re_engine = stdlib_re
    USING_RE2 = False


def _compile_linear(pattern: str) -> Pattern[str]:
    return _re_engine.compile(pattern)


try:
    import tiktoken as _tiktoken

    _BPE_ENCODER = _tiktoken.get_encoding("o200k_base")
except Exception:
    _BPE_ENCODER = None


def count_bpe_tokens(text: str) -> int:
    if _BPE_ENCODER is not None:
        return len(_BPE_ENCODER.encode(text, disallowed_special=()))
    return max(1, (len(text) + 2) // 3)


def truncate_to_bpe_limit(text: str, max_tokens: int) -> tuple[str, bool]:
    if max_tokens <= 0:
        return "", True
    if _BPE_ENCODER is not None:
        ids = _BPE_ENCODER.encode(text, disallowed_special=())
        if len(ids) <= max_tokens:
            return text, False
        return _BPE_ENCODER.decode(ids[:max_tokens]), True
    if count_bpe_tokens(text) <= max_tokens:
        return text, False
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if count_bpe_tokens(text[:mid]) <= max_tokens:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo], True


_PRIVATE_V4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("0.0.0.0/8"),
)

_PRIVATE_V6_NETS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("::/128"),
)

_HEX_OR_COLON = frozenset("0123456789abcdefABCDEF:")
_B64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-")

_IDEOGRAPHIC_DOT_TRANS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
_MAX_PERCENT_ESCAPES = 256
_ZERO_WIDTH_RE = _compile_linear(
    "[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\u061c\ufeff\U000e0000-\U000e007f]"
)
_IPV4_RE = _compile_linear(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}")
_ALT_IPV4_HEX_RE = _compile_linear(r"(?i)\b0x[0-9a-f]{8}\b")
_ALT_IPV4_OCTAL_RE = _compile_linear(r"\b0[0-7]{1,3}(?:\.0?[0-7]{1,3}){3}\b")
_ALT_IPV4_DWORD_RE = _compile_linear(r"\b[1-3][0-9]{8,9}\b")
_B64URL_CANDIDATE_RE = _compile_linear(r"[A-Za-z0-9+/_-]{12,256}={0,2}")
_IPV6_RE = _compile_linear(r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f.]{0,15}){2,7}")
_INTERNAL_FQDN_RE = _compile_linear(
    r"(?i)\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){0,6}"
    r"\.(?:local|internal|lan|corp|intranet|localdomain|home\.arpa|ts\.net|priv|ad)\b"
)
_B64_CANDIDATE_RE = _compile_linear(r"[A-Za-z0-9+/]{16,256}={0,2}")

_SECRET_PATTERNS: dict[str, Pattern[str]] = {
    "GOOGLE_API_KEY": _compile_linear(r"\bAIza[0-9A-Za-z_-]{20,45}\b"),
    "AWS_ACCESS_KEY": _compile_linear(r"\b(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}\b"),
    "GITHUB_TOKEN": _compile_linear(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,255}\b|\bgithub_pat_[A-Za-z0-9_]{22,255}\b"
    ),
    "OPENAI_KEY": _compile_linear(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,200}\b"),
    "ANTHROPIC_KEY": _compile_linear(r"\bsk-ant-[A-Za-z0-9_-]{20,200}\b"),
    "PRIVATE_KEY_PEM": _compile_linear(r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----"),
    "BEARER_SECRET": _compile_linear(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,512}"),
    "JWT_TOKEN": _compile_linear(
        r"\beyJ[A-Za-z0-9_-]{10,500}\.eyJ[A-Za-z0-9_-]{10,1000}\.[A-Za-z0-9_-]{10,500}\b"
    ),
}

_PHI_PATTERNS: dict[str, Pattern[str]] = {
    "US_SSN": _compile_linear(r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b"),
    "MRN_TAG": _compile_linear(
        r"(?i)\b(?:MRN|Medical[ _-]?Record[ _-]?Number)[:#=\s]{1,4}[A-Za-z0-9-]{5,20}\b"
    ),
    "DOB_TAG": _compile_linear(
        r"(?i)\b(?:DOB|Date[ _-]?of[ _-]?Birth)[:=\s]{1,4}(?:19|20)[0-9]{2}[-/][01][0-9][-/][0-3][0-9]\b"
    ),
    "EMAIL_PII": _compile_linear(
        r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,12}\b"
    ),
}

_TAG_BREAKOUT_RE = _compile_linear(r"(?i)</?untrusted_tool_output[^>]*>")
_SENSITIVE_PATH_RE = _compile_linear(
    r"(?i)(?:\.\./|/etc/shadow|/etc/passwd|/\.ssh/|/\.aws/|/\.env\b|\.kube/config)"
)


def _is_restricted_ipv4(cand: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(cand)
    except ValueError:
        return False
    return any(addr in net for net in _PRIVATE_V4_NETS)


def _is_restricted_ipv6(cand: str) -> bool:
    try:
        addr = ipaddress.IPv6Address(cand)
    except ValueError:
        return False
    if addr.ipv4_mapped is not None:
        return any(addr.ipv4_mapped in net for net in _PRIVATE_V4_NETS)
    return any(addr in net for net in _PRIVATE_V6_NETS)


@dataclass(frozen=True)
class ScrubberFinding:
    category: str
    span_start: int
    span_end: int
    matched_value: str
    location: str = ""


@dataclass
class EgressPolicyConfig:
    mode: Literal["block", "tokenize"] = "block"
    explicit_hostnames: frozenset[str] = frozenset({"BASTION-WS", "BASTION-LAPTOP", "wsl-bastion"})
    allowed_zone4_models: frozenset[str] = frozenset(
        {"gemini-4-hydrogen", "gemini-4-neon", "gemini-4-carbon"}
    )
    block_uninspectable_binary: bool = True
    max_scan_chars: int = 512_000


@dataclass
class InvocationTokenVault:
    forward: dict[str, str] = field(default_factory=dict)
    reverse: dict[str, str] = field(default_factory=dict)
    counters: dict[str, int] = field(default_factory=dict)

    def get_or_create_placeholder(self, category: str, raw_value: str) -> str:
        existing = self.forward.get(raw_value)
        if existing is not None:
            return existing
        seq = self.counters.get(category, 0) + 1
        self.counters[category] = seq
        placeholder = f"__ZONE1_{category}_{seq:03d}__"
        self.forward[raw_value] = placeholder
        self.reverse[placeholder] = raw_value
        return placeholder

    def rehydrate(self, text: str) -> str:
        if not self.reverse:
            return text
        out = text
        for placeholder in sorted(self.reverse, key=len, reverse=True):
            if placeholder in out:
                out = out.replace(placeholder, self.reverse[placeholder])
        return out


class DeterministicEgressScrubber:
    def __init__(self, config: EgressPolicyConfig) -> None:
        self.config = config
        escaped_hosts = [
            stdlib_re.escape(h)
            for h in sorted(config.explicit_hostnames, key=len, reverse=True)
            if h
        ]
        self._hostname_re: Pattern[str] | None = (
            _compile_linear(r"(?i)(?:" + "|".join(escaped_hosts) + r")")
            if escaped_hosts
            else None
        )

    @staticmethod
    def _normalize(text: str) -> str:
        if text.isascii():
            return text
        nfkc = unicodedata.normalize("NFKC", text).translate(_IDEOGRAPHIC_DOT_TRANS)
        return _ZERO_WIDTH_RE.sub("", nfkc)

    def scan_text(self, text: str, location: str = "", _depth: int = 0) -> list[ScrubberFinding]:
        if len(text) > self.config.max_scan_chars:
            return [
                ScrubberFinding(
                    category="OVERSIZED_PAYLOAD_FAIL_CLOSED",
                    span_start=0,
                    span_end=min(len(text), 64),
                    matched_value="<exceeds max_scan_chars>",
                    location=location,
                )
            ]

        norm = self._normalize(text)
        n = len(norm)
        findings: list[ScrubberFinding] = []

        for m in _IPV4_RE.finditer(norm):
            s, e = m.start(), m.end()
            if (s > 0 and (norm[s - 1].isdigit() or (norm[s - 1] == "." and s >= 2 and norm[s - 2].isdigit()))) or (e < n and (norm[e].isdigit() or (norm[e] == "." and e + 1 < n and norm[e + 1].isdigit()))):
                continue
            val = m.group(0)
            if _is_restricted_ipv4(val):
                findings.append(ScrubberFinding("PRIVATE_IPV4", s, e, val, location))

        for m in _IPV6_RE.finditer(norm):
            s, e = m.start(), m.end()
            if (s > 0 and norm[s - 1] in _HEX_OR_COLON) or (e < n and norm[e] in _HEX_OR_COLON):
                continue
            val = m.group(0)
            if _is_restricted_ipv6(val):
                findings.append(ScrubberFinding("PRIVATE_IPV6", s, e, val, location))

        for m in _INTERNAL_FQDN_RE.finditer(norm):
            findings.append(
                ScrubberFinding("INTERNAL_FQDN", m.start(), m.end(), m.group(0), location)
            )

        if self._hostname_re is not None:
            for m in self._hostname_re.finditer(norm):
                s, e = m.start(), m.end()
                if (s > 0 and norm[s - 1].isalnum()) or (e < n and norm[e].isalnum()):
                    continue
                findings.append(ScrubberFinding("INTERNAL_HOSTNAME", s, e, m.group(0), location))

        for label, pat in _SECRET_PATTERNS.items():
            for m in pat.finditer(norm):
                findings.append(ScrubberFinding(label, m.start(), m.end(), m.group(0), location))

        for label, pat in _PHI_PATTERNS.items():
            for m in pat.finditer(norm):
                findings.append(ScrubberFinding(label, m.start(), m.end(), m.group(0), location))

        for m in _ALT_IPV4_HEX_RE.finditer(norm):
            try:
                ip_int = int(m.group(0), 16)
                if 0 <= ip_int <= 0xFFFFFFFF and _is_restricted_ipv4(str(ipaddress.IPv4Address(ip_int))):
                    findings.append(ScrubberFinding("OBFUSCATED_HEX_IPV4", m.start(), m.end(), m.group(0), location))
            except ValueError:
                pass
        for m in _ALT_IPV4_OCTAL_RE.finditer(norm):
            parts = m.group(0).split(".")
            try:
                octets = [int(x, 8) if (len(x) > 1 and x.startswith("0")) else int(x, 10) for x in parts]
                if all(0 <= o <= 255 for o in octets):
                    cand_ip = ".".join(str(o) for o in octets)
                    if _is_restricted_ipv4(cand_ip):
                        findings.append(ScrubberFinding("OBFUSCATED_OCTAL_IPV4", m.start(), m.end(), m.group(0), location))
            except ValueError:
                pass
        for m in _ALT_IPV4_DWORD_RE.finditer(norm):
            try:
                ip_int = int(m.group(0), 10)
                if 0 <= ip_int <= 0xFFFFFFFF and _is_restricted_ipv4(str(ipaddress.IPv4Address(ip_int))):
                    findings.append(ScrubberFinding("OBFUSCATED_DWORD_IPV4", m.start(), m.end(), m.group(0), location))
            except ValueError:
                pass

        if _depth == 0:
            pct_count = norm.count("%")
            if pct_count > _MAX_PERCENT_ESCAPES:
                findings.append(
                    ScrubberFinding("PERCENT_BOMB_FAIL_CLOSED", 0, min(n, 64), f"pct_count={pct_count}", location)
                )
            elif pct_count > 0:
                cur_url = norm
                seen_views = {norm}
                for _round in range(3):
                    nxt = urllib.parse.unquote(cur_url)
                    if nxt == cur_url or nxt in seen_views:
                        break
                    seen_views.add(nxt)
                    cur_url = nxt
                    for sub in self.scan_text(cur_url, location=f"{location}:url", _depth=1):
                        findings.append(
                            ScrubberFinding(
                                f"URL_ENCODED_{sub.category}", 0, n, sub.matched_value, location
                            )
                        )
            for m in _B64URL_CANDIDATE_RE.finditer(norm):
                s, e = m.start(), m.end()
                if (s > 0 and norm[s - 1] in _B64_CHARS) or (e < n and norm[e] in _B64_CHARS):
                    continue
                chunk = m.group(0)
                if len(chunk) % 4 == 1:
                    continue
                padded = chunk + ("=" * ((4 - len(chunk) % 4) % 4))
                try:
                    raw_b = base64.urlsafe_b64decode(padded.encode("ascii"))
                    decoded = raw_b.decode("utf-8")
                except Exception:
                    continue
                if decoded.isprintable():
                    for sub in self.scan_text(decoded, location=f"{location}:b64", _depth=1):
                        findings.append(
                            ScrubberFinding(f"BASE64_{sub.category}", s, e, chunk, location)
                        )

        return findings

    def redact_text(
        self, text: str, vault: InvocationTokenVault, location: str = ""
    ) -> tuple[str, list[ScrubberFinding]]:
        findings = self.scan_text(text, location=location)
        if not findings:
            return text, []

        for f in findings:
            if f.category.startswith(("URL_ENCODED_", "BASE64_", "OVERSIZED_")):
                return text, findings

        norm = self._normalize(text)
        ordered = sorted(findings, key=lambda x: (x.span_start, -(x.span_end - x.span_start)))
        non_overlapping: list[ScrubberFinding] = []
        cursor = -1
        for f in ordered:
            if f.span_start >= cursor:
                non_overlapping.append(f)
                cursor = f.span_end

        pieces: list[str] = []
        last = 0
        for f in non_overlapping:
            pieces.append(norm[last : f.span_start])
            pieces.append(vault.get_or_create_placeholder(f.category, f.matched_value))
            last = f.span_end
        pieces.append(norm[last:])
        redacted = "".join(pieces)

        residual = self.scan_text(redacted, location=f"{location}:reverify")
        if residual:
            return text, residual
        return redacted, []


def _scrub_json_obj(
    obj: Any,
    scrubber: DeterministicEgressScrubber,
    vault: InvocationTokenVault | None,
    location: str,
) -> tuple[Any, list[ScrubberFinding]]:
    violations: list[ScrubberFinding] = []
    if isinstance(obj, str):
        if vault is None:
            violations.extend(scrubber.scan_text(obj, location=location))
            return obj, violations
        new_str, hard_hits = scrubber.redact_text(obj, vault, location=location)
        violations.extend(hard_hits)
        return new_str, violations
    if isinstance(obj, dict):
        new_dict: dict[Any, Any] = {}
        for k, v in obj.items():
            k_str = str(k)
            violations.extend(scrubber.scan_text(k_str, location=f"{location}.key({k_str})"))
            new_v, v_hits = _scrub_json_obj(v, scrubber, vault, f"{location}.{k_str}")
            violations.extend(v_hits)
            new_dict[k] = new_v
        return new_dict, violations
    if isinstance(obj, list):
        new_list = []
        for idx, item in enumerate(obj):
            new_item, item_hits = _scrub_json_obj(item, scrubber, vault, f"{location}[{idx}]")
            violations.extend(item_hits)
            new_list.append(new_item)
        return new_list, violations
    return obj, violations


def _build_blocked_response(reason: str, categories: list[str]) -> LlmResponse:
    unique_cats = sorted(set(categories))
    msg = (
        f"[EGRESS_BLOCKED] Zone-1 -> Zone-4 transfer denied ({reason}). "
        f"Matched categories: {', '.join(unique_cats) if unique_cats else 'FAIL_CLOSED'}."
    )
    return LlmResponse(
        content=types.Content(role="model", parts=[types.Part.from_text(text=msg)]),
        error_code="EGRESS_POLICY_VIOLATION",
        error_message=msg,
    )


def build_zone4_egress_callbacks(
    config: EgressPolicyConfig | None = None,
) -> tuple[Any, Any]:
    cfg = config or EgressPolicyConfig()
    scrubber = DeterministicEgressScrubber(cfg)
    vaults: dict[str, InvocationTokenVault] = {}

    def _scrub_part(
        part: types.Part, vault: InvocationTokenVault | None, loc: str
    ) -> list[ScrubberFinding]:
        hits: list[ScrubberFinding] = []
        if part.text:
            if vault is None:
                hits.extend(scrubber.scan_text(part.text, location=f"{loc}.text"))
            else:
                redacted, hard_hits = scrubber.redact_text(part.text, vault, location=f"{loc}.text")
                hits.extend(hard_hits)
                if not hard_hits:
                    part.text = redacted
        if part.function_call is not None:
            hits.extend(
                scrubber.scan_text(part.function_call.name or "", location=f"{loc}.fc.name")
            )
            if part.function_call.args is not None:
                new_args, arg_hits = _scrub_json_obj(
                    part.function_call.args, scrubber, vault, f"{loc}.fc.args"
                )
                hits.extend(arg_hits)
                if vault is not None and not arg_hits:
                    part.function_call.args = new_args
        if part.function_response is not None:
            hits.extend(
                scrubber.scan_text(part.function_response.name or "", location=f"{loc}.fr.name")
            )
            if part.function_response.response is not None:
                new_resp, resp_hits = _scrub_json_obj(
                    part.function_response.response, scrubber, vault, f"{loc}.fr.response"
                )
                hits.extend(resp_hits)
                if vault is not None and not resp_hits:
                    part.function_response.response = new_resp
            if getattr(part.function_response, "parts", None):
                for p_idx, sub_p in enumerate(part.function_response.parts):
                    hits.extend(_scrub_part(sub_p, vault, f"{loc}.fr.parts[{p_idx}]"))
        if part.executable_code is not None and part.executable_code.code:
            hits.extend(scrubber.scan_text(part.executable_code.code, location=f"{loc}.exec_code"))
        if part.code_execution_result is not None and part.code_execution_result.output:
            hits.extend(
                scrubber.scan_text(part.code_execution_result.output, location=f"{loc}.exec_out")
            )
        if part.file_data is not None:
            hits.extend(
                scrubber.scan_text(part.file_data.file_uri or "", location=f"{loc}.file_uri")
            )
        if part.inline_data is not None and cfg.block_uninspectable_binary:
            hits.append(
                ScrubberFinding(
                    "UNINSPECTABLE_BINARY_BLOB", 0, 0, "<inline_data>", f"{loc}.inline_data"
                )
            )
        return hits

    def zone4_before_model_callback(
        callback_context: CallbackContext,
        llm_request: LlmRequest,
    ) -> LlmResponse | None:
        try:
            target_model = llm_request.model or ""
            if cfg.allowed_zone4_models and target_model not in cfg.allowed_zone4_models:
                return _build_blocked_response(
                    f"disallowed Zone-4 model '{target_model}'", ["MODEL_ALLOWLIST"]
                )

            vault: InvocationTokenVault | None = None
            if cfg.mode == "tokenize":
                inv_id = getattr(callback_context, "invocation_id", "default")
                vault = vaults.setdefault(inv_id, InvocationTokenVault())

            violations: list[ScrubberFinding] = []

            for c_idx, content in enumerate(llm_request.contents or []):
                for p_idx, part in enumerate(content.parts or []):
                    violations.extend(_scrub_part(part, vault, f"contents[{c_idx}].parts[{p_idx}]"))

            req_cfg = llm_request.config
            if req_cfg is not None:
                sys_inst = getattr(req_cfg, "system_instruction", None)
                if isinstance(sys_inst, str):
                    if vault is None:
                        violations.extend(scrubber.scan_text(sys_inst, "config.system_instruction"))
                    else:
                        redacted, hard_hits = scrubber.redact_text(
                            sys_inst, vault, "config.system_instruction"
                        )
                        violations.extend(hard_hits)
                        if not hard_hits:
                            req_cfg.system_instruction = redacted
                elif isinstance(sys_inst, types.Content):
                    for p_idx, part in enumerate(sys_inst.parts or []):
                        violations.extend(_scrub_part(part, vault, f"config.sys_inst[{p_idx}]"))
                elif isinstance(sys_inst, list):
                    for s_idx, item in enumerate(sys_inst):
                        if isinstance(item, str):
                            violations.extend(
                                scrubber.scan_text(item, f"config.system_instruction[{s_idx}]")
                            )
                        elif isinstance(item, types.Part):
                            violations.extend(_scrub_part(item, vault, f"config.sys_inst[{s_idx}]"))

                for t_idx, tool_entry in enumerate(getattr(req_cfg, "tools", None) or []):
                    dumped = (
                        tool_entry.model_dump(mode="json", exclude_none=True)
                        if hasattr(tool_entry, "model_dump")
                        else str(tool_entry)
                    )
                    _, t_hits = _scrub_json_obj(dumped, scrubber, None, f"config.tools[{t_idx}]")
                    violations.extend(t_hits)

                labels = getattr(req_cfg, "labels", None)
                if isinstance(labels, dict):
                    _, l_hits = _scrub_json_obj(labels, scrubber, None, "config.labels")
                    violations.extend(l_hits)

                for forbidden_knob in ("temperature", "top_p", "top_k"):
                    if getattr(req_cfg, forbidden_knob, None) is not None:
                        setattr(req_cfg, forbidden_knob, None)

            for priv_attr in ("_dynamic_instructions", "_transient_user_contents"):
                priv_val = getattr(llm_request, priv_attr, None)
                if priv_val:
                    violations.extend(scrubber.scan_text(str(priv_val), f"private.{priv_attr}"))

            if violations:
                cats = [v.category for v in violations]
                logger.warning(
                    "Zone-4 egress blocked: mode=%s model=%s categories=%s count=%d",
                    cfg.mode,
                    target_model,
                    sorted(set(cats)),
                    len(violations),
                )
                return _build_blocked_response("sensitive Zone-1 data detected", cats)

            return None
        except Exception as exc:
            logger.exception("Egress scrubber internal error; failing closed: %s", exc)
            return _build_blocked_response("scrubber runtime error", ["SCRUBBER_INTERNAL_ERROR"])

    def zone4_after_model_callback(
        callback_context: CallbackContext,
        llm_response: LlmResponse,
    ) -> LlmResponse | None:
        if cfg.mode != "tokenize":
            return None
        inv_id = getattr(callback_context, "invocation_id", "default")
        vault = vaults.get(inv_id)
        if vault is None or llm_response.content is None:
            return None
        for part in llm_response.content.parts or []:
            if part.text:
                part.text = vault.rehydrate(part.text)
        if llm_response.turn_complete is not False and not llm_response.partial:
            vaults.pop(inv_id, None)
        return llm_response

    return zone4_before_model_callback, zone4_after_model_callback


def build_zone1_before_tool_callback(
    *,
    egress_config: EgressPolicyConfig | None = None,
    zone4_tool_names: frozenset[str] = frozenset({"zone4_cloud_architect"}),
) -> Any:
    cfg = egress_config or EgressPolicyConfig(mode="block")
    scrubber = DeterministicEgressScrubber(cfg)

    def zone1_before_tool_callback(
        tool: BaseTool,
        args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        try:
            serialized = json.dumps(args or {}, sort_keys=True, default=str)
            if tool.name in zone4_tool_names and cfg.mode == "block":
                hits = scrubber.scan_text(serialized, location=f"before_tool.{tool.name}")
                if hits:
                    cats = sorted({h.category for h in hits})
                    return {
                        "status": "blocked",
                        "error": (
                            f"[EGRESS_BLOCKED] Pre-tool escalation gate denied '{tool.name}'. "
                            f"Matched categories: {', '.join(cats)}"
                        ),
                    }
            if tool.name not in zone4_tool_names and _SENSITIVE_PATH_RE.search(serialized):
                return {
                    "status": "blocked",
                    "error": f"[TOOL_POLICY_DENIED] Disallowed sensitive path argument for '{tool.name}'.",
                }
            return None
        except Exception as exc:
            logger.exception("before_tool_callback error; failing closed: %s", exc)
            return {"status": "blocked", "error": "[TOOL_POLICY_DENIED] Internal validation error."}

    return zone1_before_tool_callback


_WRAP_OPEN = "<untrusted_tool_output>\n"
_WRAP_CLOSE = "\n</untrusted_tool_output>"
_TRUNC_MARKER = "\n...[TRUNCATED_TO_450_BPE_CAP]"


def sanitize_and_wrap_tool_output(
    tool_response: Any,
    *,
    max_bpe_tokens: int = 449,
) -> dict[str, Any]:
    if isinstance(tool_response, dict):
        cleaned = dict(tool_response)
        if "structuredContent" in cleaned and "content" in cleaned:
            cleaned.pop("content", None)
        if isinstance(cleaned.get("content"), list):
            safe_blocks = []
            for block in cleaned["content"]:
                if isinstance(block, dict) and block.get("type") in ("image", "audio"):
                    safe_blocks.append(
                        {"type": block.get("type"), "omitted": "binary_base64_stripped"}
                    )
                else:
                    safe_blocks.append(block)
            cleaned["content"] = safe_blocks
        raw_text = json.dumps(cleaned, sort_keys=True, ensure_ascii=False, default=str)
    else:
        raw_text = str(tool_response)

    neutralized = _TAG_BREAKOUT_RE.sub("[STRIPPED_DELIMITER]", raw_text)

    wrapper_overhead = count_bpe_tokens(_WRAP_OPEN + _WRAP_CLOSE)
    marker_overhead = count_bpe_tokens(_TRUNC_MARKER)
    inner_budget = max(16, max_bpe_tokens - wrapper_overhead)

    if count_bpe_tokens(neutralized) > inner_budget:
        trimmed, _ = truncate_to_bpe_limit(neutralized, max(8, inner_budget - marker_overhead))
        body = trimmed + _TRUNC_MARKER
        was_truncated = True
    else:
        body = neutralized
        was_truncated = False

    wrapped = f"{_WRAP_OPEN}{body}{_WRAP_CLOSE}"

    final_tokens = count_bpe_tokens(wrapped)
    while final_tokens >= 450 and len(body) > 16:
        body = body[: int(len(body) * 0.85)]
        wrapped = f"{_WRAP_OPEN}{body}{_WRAP_CLOSE}"
        final_tokens = count_bpe_tokens(wrapped)
        was_truncated = True

    return {
        "wrapped_output": wrapped,
        "bpe_tokens": final_tokens,
        "truncated": was_truncated,
    }


def enforce_untrusted_tool_output_callback(
    tool: BaseTool,
    args: dict[str, Any],
    tool_context: ToolContext,
    tool_response: dict[str, Any],
) -> dict[str, Any]:
    return sanitize_and_wrap_tool_output(tool_response, max_bpe_tokens=449)
