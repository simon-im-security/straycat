"""Auto-discovery of AI configs, MCP servers, Markdown rules, model manifests, and running AI trees."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from straycat.catalog import MCP_CONFIG_GLOBS, MODEL_DIRS, RULE_FILE_NAMES
from straycat.proc_monitor import AIProcessTree, scan_ai_process_trees
from straycat.scanner import parse_mcp_config, sha256_file

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".cache",
}


@dataclass
class HostSnapshot:
    mcp_configs: dict[str, dict[str, Any]] = field(default_factory=dict)
    rule_files: dict[str, dict[str, Any]] = field(default_factory=dict)
    model_manifests: dict[str, str] = field(default_factory=dict)
    process_trees: list[dict[str, Any]] = field(default_factory=list)


def _candidate_home_dirs() -> list[Path]:
    """If running with root/read-all privileges on Linux, inspect /home/*; else current user's home."""
    homes: list[Path] = [Path.home()]
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if is_root and Path("/home").exists():
        for entry in Path("/home").iterdir():
            if entry.is_dir() and entry not in homes:
                homes.append(entry)
    return homes


def _walk_limited(root: Path, max_depth: int = 3) -> list[Path]:
    found: list[Path] = []
    if not root.exists() or not root.is_dir():
        return found
    root_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        curr = Path(dirpath)
        depth = len(curr.parts) - root_depth
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        if depth >= max_depth:
            dirnames[:] = []
        for fn in filenames:
            if fn in RULE_FILE_NAMES or fn in {".mcp.json", "mcp.json"}:
                found.append(curr / fn)
    return found


def discover_host(extra_paths: list[str | Path] | None = None, include_procs: bool = True) -> HostSnapshot:
    """Scan standard AI/MCP locations, optional extra paths, and running Linux AI process trees."""
    snap = HostSnapshot()
    homes = _candidate_home_dirs()

    # 1. Known MCP & agent config paths in home dirs
    candidate_configs: set[Path] = set()
    candidate_rules: set[Path] = set()

    for home in homes:
        for rel in MCP_CONFIG_GLOBS:
            p = home / rel
            if p.is_file():
                candidate_configs.add(p.resolve())
        for rname in RULE_FILE_NAMES:
            p = home / rname
            if p.is_file():
                candidate_rules.add(p.resolve())
        # Check ~/.claude and ~/.gemini/antigravity for Markdown rules
        for subdir in (".claude", ".gemini/antigravity", ".cursor"):
            sub = home / subdir
            if sub.is_dir():
                for p in _walk_limited(sub, max_depth=3):
                    if p.name in RULE_FILE_NAMES:
                        candidate_rules.add(p.resolve())
                    elif p.suffix == ".json":
                        candidate_configs.add(p.resolve())

    # 2. Current working directory + any user-specified extra paths
    scan_roots: list[Path] = [Path.cwd()]
    for ep in extra_paths or []:
        p = Path(ep).expanduser().resolve()
        if p.is_file():
            if p.suffix == ".json":
                candidate_configs.add(p)
            else:
                candidate_rules.add(p)
        elif p.is_dir():
            scan_roots.append(p)

    for root in scan_roots:
        for p in _walk_limited(root, max_depth=3):
            if p.name in RULE_FILE_NAMES:
                candidate_rules.add(p.resolve())
            elif p.suffix == ".json":
                candidate_configs.add(p.resolve())

    # 3. Hash and parse discovered MCP configs
    for cfg_path in sorted(candidate_configs):
        try:
            parsed = parse_mcp_config(cfg_path)
            parsed["sha256"] = sha256_file(cfg_path)
            snap.mcp_configs[str(cfg_path)] = parsed
        except Exception:
            continue

    # 4. Hash discovered Markdown rule files (and keep compact text snapshot for `straycat diff`)
    for rule_path in sorted(candidate_rules):
        try:
            text = rule_path.read_text(encoding="utf-8", errors="replace")
            snap.rule_files[str(rule_path)] = {
                "sha256": sha256_file(rule_path),
                "size": len(text),
                "content": text[:65536],
            }
        except Exception:
            continue

    # 5. Hash local model manifests (e.g. Ollama)
    for home in homes:
        for mrel in MODEL_DIRS:
            mdir = home / mrel
            if not mdir.is_dir():
                continue
            for dirpath, _, filenames in os.walk(mdir):
                for fn in filenames:
                    fp = Path(dirpath) / fn
                    if fp.is_file() and fp.stat().st_size < 2_000_000:
                        try:
                            snap.model_manifests[str(fp.resolve())] = sha256_file(fp)
                        except Exception:
                            continue

    # 6. Running Linux AI ("adult") process trees
    if include_procs:
        trees: list[AIProcessTree] = scan_ai_process_trees()
        for t in trees:
            snap.process_trees.append(
                {
                    "tool_name": t.tool_name,
                    "root_pid": t.root_pid,
                    "uid": t.uid,
                    "comm": t.comm,
                    "cmdline": t.cmdline,
                    "children": t.children,
                    "listening_ports": t.listening_ports,
                    "outbound_connections": t.outbound_connections,
                    "suspicious_children": t.suspicious_children,
                }
            )

    return snap
