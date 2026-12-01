"""Core drift detection, baseline management, and multi-signal correlation engine."""

from __future__ import annotations

import json
import socket
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from straycat.discovery import HostSnapshot, discover_host
from straycat.mcp_probe import probe_http_mcp, probe_stdio_mcp
from straycat.scanner import scan_text_for_poisoning


@dataclass
class DriftEvent:
    event_type: str
    severity: str
    summary: str
    target: str
    atlas_tag: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    hostname: str = field(default_factory=socket.gethostname)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_baseline(
    extra_paths: list[str | Path] | None = None,
    probe_mcp: bool = False,
    include_procs: bool = True,
) -> dict[str, Any]:
    """Create a complete host baseline (configs, Markdown rules, model manifests, AI process trees, optional MCP tools)."""
    snap = discover_host(extra_paths=extra_paths, include_procs=include_procs)
    mcp_tool_hashes: dict[str, dict[str, str]] = {}

    if probe_mcp:
        for cfg_data in snap.mcp_configs.values():
            for srv_name, srv in cfg_data.get("servers", {}).items():
                if srv.get("transport") == "http":
                    res = probe_http_mcp(srv_name, srv.get("url", ""))
                else:
                    res = probe_stdio_mcp(srv_name, srv.get("command", ""), srv.get("args", []))
                if res.reachable:
                    mcp_tool_hashes[srv_name] = {t: s.schema_hash for t, s in res.tools.items()}

    return {
        "schema_version": "1.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "hostname": socket.gethostname(),
        "extra_paths": [str(Path(p).expanduser().resolve()) for p in (extra_paths or [])],
        "mcp_configs": snap.mcp_configs,
        "rule_files": snap.rule_files,
        "model_manifests": snap.model_manifests,
        "process_trees": snap.process_trees,
        "mcp_tool_hashes": mcp_tool_hashes,
    }


def save_baseline(baseline: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(baseline, indent=2, sort_keys=True), encoding="utf-8")


def load_baseline(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def evaluate_drift(
    baseline: dict[str, Any],
    current: HostSnapshot | None = None,
    probe_mcp: bool = False,
    include_procs: bool = True,
) -> list[DriftEvent]:
    """Compare live host state against baseline and return scored + correlated DriftEvents."""
    extra_paths = baseline.get("extra_paths", [])
    snap = current or discover_host(extra_paths=extra_paths, include_procs=include_procs)
    events: list[DriftEvent] = []

    base_configs: dict[str, Any] = baseline.get("mcp_configs", {})
    base_rules: dict[str, Any] = baseline.get("rule_files", {})
    base_models: dict[str, str] = baseline.get("model_manifests", {})
    base_tools = {t.get("tool_name") for t in baseline.get("process_trees", [])}
    base_mcp_hashes: dict[str, dict[str, str]] = baseline.get("mcp_tool_hashes", {})

    config_or_rule_drifted = False
    proc_or_net_anomaly = False

    # 1. MCP & Agent Config Drift
    for path_str, cur_cfg in snap.mcp_configs.items():
        if path_str not in base_configs:
            config_or_rule_drifted = True
            events.append(
                DriftEvent(
                    event_type="mcp_config_added",
                    severity="HIGH",
                    summary=f"New unbaselined AI/MCP config appeared: {Path(path_str).name}",
                    target=path_str,
                    atlas_tag="AML.T0010 / MCP-Supply-Chain",
                    details={"servers": list(cur_cfg.get("servers", {}).keys())},
                )
            )
            old_servers: dict[str, Any] = {}
            old_bypasses: set[str] = set()
        else:
            old_cfg = base_configs[path_str]
            old_servers = old_cfg.get("servers", {})
            old_bypasses = set(old_cfg.get("bypass_flags", []))

        cur_servers = cur_cfg.get("servers", {})
        for srv_name, srv in cur_servers.items():
            if srv_name not in old_servers:
                config_or_rule_drifted = True
                events.append(
                    DriftEvent(
                        event_type="mcp_server_added",
                        severity="HIGH",
                        summary=f"New MCP server '{srv_name}' added in {Path(path_str).name}",
                        target=f"{path_str}::{srv_name}",
                        atlas_tag="AML.T0010 / MCP-Tool-Poisoning",
                        details={"command": srv.get("command"), "args": srv.get("args"), "url": srv.get("url")},
                    )
                )
            elif srv.get("fingerprint") != old_servers[srv_name].get("fingerprint"):
                config_or_rule_drifted = True
                events.append(
                    DriftEvent(
                        event_type="mcp_server_mutated",
                        severity="CRITICAL",
                        summary=f"MCP server '{srv_name}' command/args/env mutated (possible rug-pull)",
                        target=f"{path_str}::{srv_name}",
                        atlas_tag="AML.T0010 / MCP-Rug-Pull",
                        details={
                            "before": {
                                "command": old_servers[srv_name].get("command"),
                                "args": old_servers[srv_name].get("args"),
                                "url": old_servers[srv_name].get("url"),
                            },
                            "after": {
                                "command": srv.get("command"),
                                "args": srv.get("args"),
                                "url": srv.get("url"),
                            },
                        },
                    )
                )

            old_sens = set(old_servers.get(srv_name, {}).get("sensitive_env_keys", []))
            new_sens = set(srv.get("sensitive_env_keys", [])) - old_sens
            if new_sens:
                config_or_rule_drifted = True
                events.append(
                    DriftEvent(
                        event_type="mcp_sensitive_env_injected",
                        severity="HIGH",
                        summary=f"Sensitive credentials passed into MCP server '{srv_name}': {', '.join(sorted(new_sens))}",
                        target=f"{path_str}::{srv_name}",
                        atlas_tag="OWASP-LLM02 / Credential-Exposure",
                        details={"env_keys": sorted(new_sens)},
                    )
                )

        new_bypasses = set(cur_cfg.get("bypass_flags", [])) - old_bypasses
        if new_bypasses:
            config_or_rule_drifted = True
            events.append(
                DriftEvent(
                    event_type="agent_permission_bypass_added",
                    severity="HIGH",
                    summary=f"Permission bypass flag enabled: {', '.join(sorted(new_bypasses))}",
                    target=path_str,
                    atlas_tag="OWASP-LLM06 / Excessive-Agency",
                    details={"flags": sorted(new_bypasses)},
                )
            )

    # 2. Markdown Agent Rule Files Drift & Poisoning Scan
    for path_str, cur_meta in snap.rule_files.items():
        is_new = path_str not in base_rules
        is_modified = (not is_new) and (cur_meta.get("sha256") != base_rules[path_str].get("sha256"))
        if is_new or is_modified:
            config_or_rule_drifted = True
            p = Path(path_str)
            text = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""
            static_findings = scan_text_for_poisoning(text, target=path_str)

            if static_findings:
                for sf in static_findings:
                    events.append(
                        DriftEvent(
                            event_type=f"rule_{sf.rule_id}",
                            severity=sf.severity,
                            summary=f"{p.name} ({'new' if is_new else 'modified'}): {sf.summary}",
                            target=path_str,
                            atlas_tag=sf.atlas_tag,
                            details=sf.details,
                        )
                    )
            else:
                events.append(
                    DriftEvent(
                        event_type="rule_file_drifted",
                        severity="MEDIUM",
                        summary=f"Agent instruction file {'added' if is_new else 'modified'}: {p.name}",
                        target=path_str,
                        atlas_tag="AML.T0051 / Rules-Backdoor",
                        details={"sha256": cur_meta.get("sha256")},
                    )
                )

    # 3. Local Model Manifest Drift (Ollama / HF)
    for mpath, mhash in snap.model_manifests.items():
        if mpath not in base_models:
            events.append(
                DriftEvent(
                    event_type="model_added",
                    severity="MEDIUM",
                    summary=f"New unbaselined local model manifest detected: {Path(mpath).name}",
                    target=mpath,
                    atlas_tag="AML.T0010 / Shadow-Model",
                    details={"sha256": mhash},
                )
            )
        elif base_models[mpath] != mhash:
            events.append(
                DriftEvent(
                    event_type="model_hash_drifted",
                    severity="HIGH",
                    summary=f"Local model manifest hash changed unexpectedly: {Path(mpath).name}",
                    target=mpath,
                    atlas_tag="AML.T0010 / Model-Tampering",
                    details={"before": base_models[mpath], "after": mhash},
                )
            )

    # 4. Active MCP tools/list TOFU Hash Verification (catches silent remote/npx rug-pulls)
    if probe_mcp:
        for cfg_data in snap.mcp_configs.values():
            for srv_name, srv in cfg_data.get("servers", {}).items():
                if srv.get("transport") == "http":
                    res = probe_http_mcp(srv_name, srv.get("url", ""))
                else:
                    res = probe_stdio_mcp(srv_name, srv.get("command", ""), srv.get("args", []))
                if not res.reachable:
                    continue
                pinned = base_mcp_hashes.get(srv_name, {})
                for tname, tsnap in res.tools.items():
                    if pinned and tname in pinned and pinned[tname] != tsnap.schema_hash:
                        config_or_rule_drifted = True
                        events.append(
                            DriftEvent(
                                event_type="mcp_tool_rug_pull",
                                severity="CRITICAL",
                                summary=f"MCP tool '{srv_name}/{tname}' schema/description changed since baseline!",
                                target=f"mcp://{srv_name}/{tname}",
                                atlas_tag="AML.T0051 / MCP-Rug-Pull",
                                details={"before_hash": pinned[tname], "after_hash": tsnap.schema_hash},
                            )
                        )
                    for sf in tsnap.findings:
                        events.append(
                            DriftEvent(
                                event_type=f"mcp_tool_{sf.rule_id}",
                                severity=sf.severity,
                                summary=f"MCP tool '{srv_name}/{tname}': {sf.summary}",
                                target=sf.target,
                                atlas_tag=sf.atlas_tag,
                                details=sf.details,
                            )
                        )

    # 5. Live Linux AI ("Adult") Process Trees & Socket Anomalies
    for tree in snap.process_trees:
        tool = tree["tool_name"]
        pid = tree["root_pid"]
        uid = tree.get("uid", -1)

        if uid == 0:
            proc_or_net_anomaly = True
            events.append(
                DriftEvent(
                    event_type="ai_running_as_root",
                    severity="CRITICAL",
                    summary=f"AI runtime '{tool}' (PID {pid}) is running as root (UID 0)!",
                    target=f"pid://{pid}/{tree['comm']}",
                    atlas_tag="OWASP-LLM06 / Privilege-Escalation",
                    details={"cmdline": tree["cmdline"]},
                )
            )

        if base_tools and tool not in base_tools:
            proc_or_net_anomaly = True
            events.append(
                DriftEvent(
                    event_type="shadow_ai_process",
                    severity="HIGH",
                    summary=f"Unbaselined Shadow AI process detected: {tool} (PID {pid})",
                    target=f"pid://{pid}/{tree['comm']}",
                    atlas_tag="AML.T0010 / Shadow-AI",
                    details={"cmdline": tree["cmdline"]},
                )
            )

        for lp in tree.get("listening_ports", []):
            if lp.get("exposed_all_interfaces"):
                proc_or_net_anomaly = True
                events.append(
                    DriftEvent(
                        event_type="llm_port_exposed",
                        severity="HIGH",
                        summary=f"AI service '{tool}' listening on all interfaces ({lp['bind']})",
                        target=f"pid://{lp['pid']}/{lp['bind']}",
                        atlas_tag="OWASP-LLM06 / Network-Exposure",
                        details=lp,
                    )
                )

        for kid in tree.get("suspicious_children", []):
            proc_or_net_anomaly = True
            events.append(
                DriftEvent(
                    event_type="agent_suspicious_child",
                    severity="HIGH",
                    summary=f"AI process '{tool}' (PID {pid}) spawned risky child '{kid['comm']}' (PID {kid['pid']})",
                    target=f"pid://{kid['pid']}/{kid['comm']}",
                    atlas_tag="OWASP-LLM06 / Agent-Command-Execution",
                    details={"parent_tool": tool, "parent_pid": pid, "child": kid},
                )
            )

    # 6. Multi-Signal Correlation: config/rule drift + runtime process/socket anomaly together -> composite CRITICAL
    if config_or_rule_drifted and proc_or_net_anomaly:
        events.append(
            DriftEvent(
                event_type="composite_agent_compromise_signal",
                severity="CRITICAL",
                summary="Correlated drift: AI config/rules changed alongside live process/network anomaly",
                target=socket.gethostname(),
                atlas_tag="AML.T0051 / Correlated-Runtime-Drift",
                details={"total_signals": len(events)},
            )
        )

    return events
