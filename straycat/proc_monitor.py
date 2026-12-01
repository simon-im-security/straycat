"""Linux /proc full parent-to-child AI process tree & socket-to-PID monitor."""

from __future__ import annotations

import os
import platform
import socket
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from straycat.catalog import (
    AI_PROCESS_SIGNATURES,
    LOCAL_LLM_PORTS,
    SUSPICIOUS_AGENT_CHILDREN,
)


@dataclass
class ProcInfo:
    pid: int
    ppid: int
    uid: int
    comm: str
    cmdline: str
    exe: str = ""
    socket_inodes: set[str] = field(default_factory=set)


@dataclass
class SocketEntry:
    inode: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str


@dataclass
class AIProcessTree:
    tool_name: str
    root_pid: int
    uid: int
    comm: str
    cmdline: str
    children: list[dict[str, Any]] = field(default_factory=list)
    listening_ports: list[dict[str, Any]] = field(default_factory=list)
    outbound_connections: list[dict[str, Any]] = field(default_factory=list)
    suspicious_children: list[dict[str, Any]] = field(default_factory=list)


def _decode_ipv4(hex_ip: str) -> str:
    try:
        packed = bytes.fromhex(hex_ip)
        return socket.inet_ntoa(packed[::-1])
    except Exception:
        return hex_ip


def _parse_proc_net_tcp(proc_net_path: Path) -> dict[str, SocketEntry]:
    """Parse /proc/net/tcp into inode -> SocketEntry."""
    entries: dict[str, SocketEntry] = {}
    if not proc_net_path.exists():
        return entries

    try:
        lines = proc_net_path.read_text(encoding="utf-8", errors="replace").splitlines()[1:]
    except Exception:
        return entries

    state_map = {"01": "ESTABLISHED", "0A": "LISTEN"}
    for line in lines:
        parts = line.split()
        if len(parts) < 10:
            continue
        local_hex, local_port_hex = parts[1].split(":")
        remote_hex, remote_port_hex = parts[2].split(":")
        state = state_map.get(parts[3].upper(), parts[3].upper())
        inode = parts[9]
        if inode == "0":
            continue
        entries[inode] = SocketEntry(
            inode=inode,
            local_ip=_decode_ipv4(local_hex),
            local_port=int(local_port_hex, 16),
            remote_ip=_decode_ipv4(remote_hex),
            remote_port=int(remote_port_hex, 16),
            state=state,
        )
    return entries


def _read_all_linux_procs() -> dict[int, ProcInfo]:
    procs: dict[int, ProcInfo] = {}
    proc_root = Path("/proc")
    if not proc_root.exists():
        return procs

    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat_text = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            rparen = stat_text.rfind(")")
            lparen = stat_text.find("(")
            if lparen == -1 or rparen == -1:
                continue
            comm = stat_text[lparen + 1 : rparen]
            rest = stat_text[rparen + 2 :].split()
            ppid = int(rest[1]) if len(rest) > 1 else 0

            cmdline_bytes = (entry / "cmdline").read_bytes()
            cmdline = cmdline_bytes.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            if not cmdline:
                cmdline = comm

            uid = -1
            try:
                for line in (entry / "status").read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("Uid:"):
                        uid = int(line.split()[1])
                        break
            except Exception:
                pass

            exe = ""
            try:
                exe = os.readlink(entry / "exe")
            except Exception:
                pass

            inodes: set[str] = set()
            fd_dir = entry / "fd"
            try:
                for fd in fd_dir.iterdir():
                    try:
                        link = os.readlink(fd)
                        if link.startswith("socket:[") and link.endswith("]"):
                            inodes.add(link[8:-1])
                    except Exception:
                        continue
            except Exception:
                pass

            procs[pid] = ProcInfo(
                pid=pid,
                ppid=ppid,
                uid=uid,
                comm=comm,
                cmdline=cmdline,
                exe=exe,
                socket_inodes=inodes,
            )
        except Exception:
            continue

    return procs


def _match_ai_tool(proc: ProcInfo) -> str | None:
    haystack = f"{proc.comm} {proc.cmdline} {proc.exe}".lower()
    if "straycat" in haystack:
        return None
    for tool_name, sigs in AI_PROCESS_SIGNATURES.items():
        for sig in sigs:
            if sig.lower() in haystack:
                return tool_name
    return None


def scan_ai_process_trees() -> list[AIProcessTree]:
    """Find all top-level ('adult') AI processes on Linux and map their full child trees & sockets."""
    if platform.system().lower() != "linux":
        return []

    procs = _read_all_linux_procs()
    if not procs:
        return []

    sockets = _parse_proc_net_tcp(Path("/proc/net/tcp"))

    # Build parent -> children map
    children_map: dict[int, list[int]] = {}
    for pid, p in procs.items():
        children_map.setdefault(p.ppid, []).append(pid)

    # Identify all matching AI PIDs
    matched: dict[int, str] = {}
    for pid, p in procs.items():
        tool = _match_ai_tool(p)
        if tool:
            matched[pid] = tool

    # Keep only the top-most ("adult") AI ancestor for each tree so we don't duplicate sub-processes
    adult_pids: list[int] = []
    for pid in matched:
        curr = procs[pid].ppid
        has_ai_ancestor = False
        visited: set[int] = {pid}
        while curr > 1 and curr in procs and curr not in visited:
            visited.add(curr)
            if curr in matched:
                has_ai_ancestor = True
                break
            curr = procs[curr].ppid
        if not has_ai_ancestor:
            adult_pids.append(pid)

    trees: list[AIProcessTree] = []
    for root_pid in sorted(adult_pids):
        root = procs[root_pid]
        tool_name = matched[root_pid]

        # BFS to collect full descendant tree
        queue = list(children_map.get(root_pid, []))
        descendants: list[ProcInfo] = []
        seen: set[int] = {root_pid}
        while queue:
            cid = queue.pop(0)
            if cid in seen or cid not in procs:
                continue
            seen.add(cid)
            descendants.append(procs[cid])
            queue.extend(children_map.get(cid, []))

        all_tree_procs = [root, *descendants]
        listening: list[dict[str, Any]] = []
        outbound: list[dict[str, Any]] = []
        suspicious_kids: list[dict[str, Any]] = []

        for p in descendants:
            base = Path(p.comm).name.lower()
            if base in SUSPICIOUS_AGENT_CHILDREN:
                suspicious_kids.append({"pid": p.pid, "comm": p.comm, "cmdline": p.cmdline[:160]})

        for p in all_tree_procs:
            for inode in p.socket_inodes:
                s = sockets.get(inode)
                if not s:
                    continue
                if s.state == "LISTEN":
                    exposed = s.local_ip in ("0.0.0.0", "::")
                    listening.append(
                        {
                            "pid": p.pid,
                            "bind": f"{s.local_ip}:{s.local_port}",
                            "exposed_all_interfaces": exposed,
                            "known_llm_port": LOCAL_LLM_PORTS.get(s.local_port, ""),
                        }
                    )
                elif s.state == "ESTABLISHED" and s.remote_ip not in ("127.0.0.1", "0.0.0.0"):
                    outbound.append(
                        {
                            "pid": p.pid,
                            "comm": p.comm,
                            "remote": f"{s.remote_ip}:{s.remote_port}",
                        }
                    )

        trees.append(
            AIProcessTree(
                tool_name=tool_name,
                root_pid=root.pid,
                uid=root.uid,
                comm=root.comm,
                cmdline=root.cmdline[:200],
                children=[{"pid": d.pid, "comm": d.comm, "cmdline": d.cmdline[:140]} for d in descendants],
                listening_ports=listening,
                outbound_connections=outbound,
                suspicious_children=suspicious_kids,
            )
        )

    return trees
