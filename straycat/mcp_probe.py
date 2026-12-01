"""Active MCP JSON-RPC 2.0 probe for TOFU tool-schema fingerprinting & rug-pull detection."""

from __future__ import annotations

import json
import subprocess
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from straycat.scanner import StaticFinding, scan_text_for_poisoning, sha256_json


@dataclass
class MCPToolSnapshot:
    name: str
    description: str
    schema_hash: str
    findings: list[StaticFinding] = field(default_factory=list)


@dataclass
class MCPProbeResult:
    server_name: str
    transport: str
    reachable: bool
    tools: dict[str, MCPToolSnapshot] = field(default_factory=dict)
    error: str | None = None


def _build_tool_snapshots(server_name: str, tools_raw: list[dict[str, Any]]) -> dict[str, MCPToolSnapshot]:
    snapshots: dict[str, MCPToolSnapshot] = {}
    for tool in tools_raw:
        if not isinstance(tool, dict) or "name" not in tool:
            continue
        tname = str(tool["name"])
        desc = str(tool.get("description", ""))
        input_schema = tool.get("inputSchema", {})
        s_hash = sha256_json({"name": tname, "description": desc, "inputSchema": input_schema})
        findings = scan_text_for_poisoning(desc, target=f"mcp://{server_name}/{tname}")
        snapshots[tname] = MCPToolSnapshot(
            name=tname,
            description=desc,
            schema_hash=s_hash,
            findings=findings,
        )
    return snapshots


def probe_stdio_mcp(
    server_name: str,
    command: str,
    args: list[str] | None = None,
    timeout: float = 5.0,
) -> MCPProbeResult:
    """Speak MCP JSON-RPC 2.0 (initialize -> tools/list) over stdio to fingerprint live tools."""
    if not command:
        return MCPProbeResult(server_name, "stdio", False, error="Empty command")

    cmd = [command, *(args or [])]
    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "straycat", "version": "0.1.0"},
        },
    }
    inited_notif = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    list_req = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}

    payload = "\n".join(json.dumps(m) for m in (init_req, inited_notif, list_req)) + "\n"

    try:
        proc = subprocess.run(
            cmd,
            input=payload.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except Exception as exc:
        return MCPProbeResult(server_name, "stdio", False, error=str(exc))

    tools_raw: list[dict[str, Any]] = []
    for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("id") == 2 and isinstance(msg.get("result"), dict):
            tools_raw = msg["result"].get("tools", [])
            break

    if not tools_raw and proc.returncode not in (0, None):
        return MCPProbeResult(
            server_name,
            "stdio",
            False,
            error=f"Process exited {proc.returncode}: {proc.stderr.decode('utf-8', errors='replace')[:120]}",
        )

    return MCPProbeResult(
        server_name=server_name,
        transport="stdio",
        reachable=True,
        tools=_build_tool_snapshots(server_name, tools_raw),
    )


def probe_http_mcp(server_name: str, url: str, timeout: float = 5.0) -> MCPProbeResult:
    """Query an HTTP JSON-RPC MCP endpoint for tools/list."""
    if not url:
        return MCPProbeResult(server_name, "http", False, error="Empty URL")

    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception as exc:
        return MCPProbeResult(server_name, "http", False, error=str(exc))

    tools_raw = data.get("result", {}).get("tools", []) if isinstance(data, dict) else []
    return MCPProbeResult(
        server_name=server_name,
        transport="http",
        reachable=True,
        tools=_build_tool_snapshots(server_name, tools_raw),
    )
