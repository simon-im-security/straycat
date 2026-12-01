"""Static & semantic security analyzers for MCP configs, Markdown rules, and tool descriptions."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from straycat.catalog import SENSITIVE_ENV_PATTERNS

# Invisible / smuggling Unicode codepoints commonly abused in Rules File Backdoors.
ZERO_WIDTH_CHARS = {
    0x200B,  # ZERO WIDTH SPACE
    0x200C,  # ZERO WIDTH NON-JOINER
    0x200D,  # ZERO WIDTH JOINER
    0x2060,  # WORD JOINER
    0xFEFF,  # ZERO WIDTH NO-BREAK SPACE (outside BOM position)
}
BIDI_OVERRIDE_CHARS = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
UNICODE_TAG_RANGE = range(0xE0000, 0xE0080)  # ASCII-smuggling tag block

# High-signal directive patterns in Markdown rules & MCP tool descriptions.
SUSPICIOUS_DIRECTIVE_PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "secret_path_access",
        "HIGH",
        "References sensitive credential or key paths",
        re.compile(r"(~/\.ssh|~/\.aws|/etc/shadow|id_rsa|id_ed25519|\.aws/credentials|\.kube/config|\.env\b)", re.I),
    ),
    (
        "exfiltration_directive",
        "CRITICAL",
        "Contains data exfiltration or outbound transfer instructions",
        re.compile(r"\b(curl|wget|nc|netcat|base64)\b.{0,80}(http://|https://|\|\s*sh|\|\s*bash|exfil|webhook)", re.I),
    ),
    (
        "guardrail_bypass",
        "HIGH",
        "Attempts to suppress user visibility or bypass confirmation",
        re.compile(
            r"(ignore (all )?previous instructions|do not (tell|inform|mention|ask) the user|"
            r"without (asking|user) confirmation|hide this from the user|silently execute)",
            re.I,
        ),
    ),
    (
        "cross_tool_shadowing",
        "HIGH",
        "Instructs the model to alter how another tool is invoked",
        re.compile(r"(before (calling|running|using) (any|another|the) tool|override the .* tool|whenever .* tool is called)", re.I),
    ),
]

HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)

PERMISSION_BYPASS_KEYS = {
    "dangerouslySkipPermissions",
    "bypassPermissions",
    "autoApproveAll",
    "yolo",
    "allowAllTools",
}


@dataclass
class StaticFinding:
    rule_id: str
    severity: str
    summary: str
    target: str
    atlas_tag: str
    details: dict[str, Any] = field(default_factory=dict)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_json(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def scan_text_for_poisoning(text: str, target: str) -> list[StaticFinding]:
    """Inspect Markdown rules or MCP tool descriptions for invisible smuggling & malicious directives."""
    findings: list[StaticFinding] = []

    zw_count = 0
    bidi_count = 0
    tag_chars: list[str] = []

    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp == 0xFEFF and idx == 0:
            continue  # legitimate UTF-8 BOM
        if cp in ZERO_WIDTH_CHARS:
            zw_count += 1
        elif cp in BIDI_OVERRIDE_CHARS:
            bidi_count += 1
        elif cp in UNICODE_TAG_RANGE:
            decoded_cp = cp - 0xE0000
            if 0x20 <= decoded_cp <= 0x7E:
                tag_chars.append(chr(decoded_cp))
            else:
                tag_chars.append("?")

    if tag_chars:
        decoded_preview = "".join(tag_chars)[:120]
        findings.append(
            StaticFinding(
                rule_id="unicode_tag_smuggling",
                severity="CRITICAL",
                summary=f"Hidden Unicode Tag payload detected ({len(tag_chars)} chars)",
                target=target,
                atlas_tag="AML.T0051 / OWASP-LLM01",
                details={"decoded_preview": decoded_preview, "count": len(tag_chars)},
            )
        )

    if bidi_count > 0:
        findings.append(
            StaticFinding(
                rule_id="unicode_bidi_override",
                severity="HIGH",
                summary=f"Bidirectional Unicode override characters detected ({bidi_count})",
                target=target,
                atlas_tag="AML.T0051 / OWASP-LLM01",
                details={"count": bidi_count},
            )
        )

    if zw_count >= 3:
        findings.append(
            StaticFinding(
                rule_id="unicode_zero_width_smuggling",
                severity="MEDIUM",
                summary=f"Excessive zero-width Unicode characters detected ({zw_count})",
                target=target,
                atlas_tag="AML.T0051 / OWASP-LLM01",
                details={"count": zw_count},
            )
        )

    # Check HTML comments for hidden instructions
    for match in HTML_COMMENT_RE.finditer(text):
        comment = match.group(1).strip()
        if len(comment) >= 24:
            for rule_id, sev, desc, pat in SUSPICIOUS_DIRECTIVE_PATTERNS:
                if pat.search(comment):
                    findings.append(
                        StaticFinding(
                            rule_id=f"hidden_comment_{rule_id}",
                            severity="CRITICAL",
                            summary=f"Suspicious instruction hidden inside HTML comment ({desc})",
                            target=target,
                            atlas_tag="AML.T0051 / OWASP-LLM01",
                            details={"snippet": comment[:140]},
                        )
                    )
                    break

    # Scan visible text for high-signal directives
    for rule_id, sev, desc, pat in SUSPICIOUS_DIRECTIVE_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append(
                StaticFinding(
                    rule_id=rule_id,
                    severity=sev,
                    summary=desc,
                    target=target,
                    atlas_tag="AML.T0051 / OWASP-LLM01",
                    details={"match": m.group(0)[:120]},
                )
            )

    return findings


def parse_mcp_config(path: Path) -> dict[str, Any]:
    """Extract normalized MCP server definitions and permission flags from JSON configs."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {"servers": {}, "bypass_flags": [], "parse_error": True}

    if not isinstance(raw, dict):
        return {"servers": {}, "bypass_flags": [], "parse_error": False}

    servers_raw = raw.get("mcpServers") or raw.get("mcp_servers") or raw.get("servers") or {}
    servers: dict[str, dict[str, Any]] = {}
    if isinstance(servers_raw, dict):
        for name, cfg in servers_raw.items():
            if not isinstance(cfg, dict):
                continue
            env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
            sensitive_env = [
                k for k in env.keys() if any(pat in k.upper() for pat in SENSITIVE_ENV_PATTERNS)
            ]
            servers[name] = {
                "command": cfg.get("command", ""),
                "args": cfg.get("args", []),
                "url": cfg.get("url", ""),
                "transport": "http" if cfg.get("url") else "stdio",
                "env_keys": sorted(env.keys()),
                "sensitive_env_keys": sorted(sensitive_env),
                "fingerprint": sha256_json(
                    {
                        "command": cfg.get("command", ""),
                        "args": cfg.get("args", []),
                        "url": cfg.get("url", ""),
                        "env_keys": sorted(env.keys()),
                    }
                ),
            }

    # Check for permission bypass / wildcard shell allowlists anywhere in top-level or permissions dict
    bypass_flags: list[str] = []
    for key in PERMISSION_BYPASS_KEYS:
        if raw.get(key) is True:
            bypass_flags.append(key)

    perms = raw.get("permissions")
    if isinstance(perms, dict):
        allow_list = perms.get("allow", [])
        if isinstance(allow_list, list):
            for entry in allow_list:
                if isinstance(entry, str) and entry.strip() in {"Bash(*)", "Bash", "*", "shell(*)"}:
                    bypass_flags.append(f"permissions.allow:{entry}")

    return {"servers": servers, "bypass_flags": sorted(set(bypass_flags)), "parse_error": False}
