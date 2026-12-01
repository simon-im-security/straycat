"""DFIR helpers: hash-chain log verification, unified terminal diff, and .tar.gz triage bundle export."""

from __future__ import annotations

import difflib
import hashlib
import io
import json
import socket
import tarfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from straycat.discovery import discover_host
from straycat.paths import StraycatPaths


@dataclass
class ChainVerifyResult:
    path: Path
    total_lines: int
    valid: bool
    broken_line: int | None = None
    reason: str = ""


def verify_jsonl_chain(log_file: Path) -> ChainVerifyResult:
    """Verify every line's `integrity.prev_sha256` matches the SHA-256 of the preceding line."""
    if not log_file.exists():
        return ChainVerifyResult(log_file, 0, True, reason="File does not exist yet (0 records).")

    lines = [l for l in log_file.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
    if not lines:
        return ChainVerifyResult(log_file, 0, True, reason="Empty log (0 records).")

    expected_prev = "GENESIS"
    for idx, raw_line in enumerate(lines, start=1):
        try:
            obj = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            return ChainVerifyResult(log_file, len(lines), False, broken_line=idx, reason=f"Invalid JSON: {exc}")

        got_prev = (obj.get("integrity") or {}).get("prev_sha256")
        if got_prev != expected_prev:
            return ChainVerifyResult(
                log_file,
                len(lines),
                False,
                broken_line=idx,
                reason=f"Hash chain mismatch at line {idx} (expected {expected_prev[:12]}..., got {str(got_prev)[:12]}...)",
            )
        expected_prev = hashlib.sha256(raw_line.encode("utf-8")).hexdigest()

    return ChainVerifyResult(log_file, len(lines), True, reason="Chain intact.")


def diff_baseline_files(baseline: dict[str, Any]) -> list[tuple[str, str]]:
    """Return list of (path, unified_diff_text) for drifted MCP configs and Markdown rule files."""
    diffs: list[tuple[str, str]] = []

    # 1. Markdown rule files (compare saved snapshot text vs live disk text)
    for path_str, meta in baseline.get("rule_files", {}).items():
        p = Path(path_str)
        old_text = meta.get("content", "")
        if not p.exists():
            diffs.append((path_str, f"--- {path_str} (baseline)\n+++ {path_str} (DELETED)\n"))
            continue
        cur_text = p.read_text(encoding="utf-8", errors="replace")
        if old_text and cur_text != old_text:
            ud = "".join(
                difflib.unified_diff(
                    old_text.splitlines(keepends=True),
                    cur_text.splitlines(keepends=True),
                    fromfile=f"{path_str} (baseline)",
                    tofile=f"{path_str} (current)",
                )
            )
            if ud:
                diffs.append((path_str, ud))

    # 2. MCP config files (compare normalized servers + bypass flags JSON)
    from straycat.scanner import parse_mcp_config

    for path_str, old_cfg in baseline.get("mcp_configs", {}).items():
        p = Path(path_str)
        if not p.exists():
            diffs.append((path_str, f"--- {path_str} (baseline)\n+++ {path_str} (DELETED)\n"))
            continue
        cur_cfg = parse_mcp_config(p)
        old_norm = json.dumps(
            {"servers": old_cfg.get("servers", {}), "bypass_flags": old_cfg.get("bypass_flags", [])},
            indent=2,
            sort_keys=True,
        )
        cur_norm = json.dumps(
            {"servers": cur_cfg.get("servers", {}), "bypass_flags": cur_cfg.get("bypass_flags", [])},
            indent=2,
            sort_keys=True,
        )
        if old_norm != cur_norm:
            ud = "".join(
                difflib.unified_diff(
                    old_norm.splitlines(keepends=True),
                    cur_norm.splitlines(keepends=True),
                    fromfile=f"{path_str} (baseline)",
                    tofile=f"{path_str} (current)",
                )
            )
            if ud:
                diffs.append((path_str, ud))

    return diffs


def export_forensic_bundle(paths: StraycatPaths, output_path: str | Path | None = None) -> Path:
    """Create a .tar.gz incident triage bundle with baseline, logs, chain verification, and live AI snapshot."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    host = socket.gethostname().replace(" ", "_")
    out = Path(output_path).expanduser().resolve() if output_path else Path.cwd() / f"straycat-bundle-{host}-{ts}.tar.gz"
    out.parent.mkdir(parents=True, exist_ok=True)

    extra_paths: list[str] = []
    if paths.baseline_file.exists():
        try:
            extra_paths = json.loads(paths.baseline_file.read_text(encoding="utf-8")).get("extra_paths", [])
        except Exception:
            pass

    live_snap = discover_host(extra_paths=extra_paths)
    ev_verify = verify_jsonl_chain(paths.events_log)
    act_verify = verify_jsonl_chain(paths.activity_log)

    manifest = {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "hostname": host,
        "integrity_verification": {
            "events_log": {"valid": ev_verify.valid, "lines": ev_verify.total_lines, "reason": ev_verify.reason},
            "activity_log": {"valid": act_verify.valid, "lines": act_verify.total_lines, "reason": act_verify.reason},
        },
        "live_snapshot": {
            "mcp_configs": live_snap.mcp_configs,
            "rule_files": {k: {"sha256": v.get("sha256"), "size": v.get("size")} for k, v in live_snap.rule_files.items()},
            "model_manifests": live_snap.model_manifests,
            "process_trees": live_snap.process_trees,
        },
    }

    with tarfile.open(out, "w:gz") as tar:
        # Add manifest + live snapshot
        m_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        info = tarfile.TarInfo(name="triage_manifest.json")
        info.size = len(m_bytes)
        tar.addfile(info, io.BytesIO(m_bytes))

        # Add baseline, events, activity, and any rotated .jsonl.gz archives
        for fpath, arcname in [
            (paths.baseline_file, "baseline.json"),
            (paths.events_log, "events.jsonl"),
            (paths.activity_log, "activity.jsonl"),
        ]:
            if fpath.exists():
                tar.add(fpath, arcname=arcname)

        if paths.log_dir.exists():
            for gz in sorted(paths.log_dir.glob("*.jsonl.gz")):
                tar.add(gz, arcname=f"archives/{gz.name}")

    return out
