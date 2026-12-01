```text
  ▄▀▀ ▀█▀ █▀▄ ▄▀▄ █ █ ▄▀▀ ▄▀▄ ▀█▀   v0.1.0
  ▀▀▄  █  █▀▄ █▀█  █  █   █▀█  █    Linux AI & MCP Runtime Drift Monitor
  ▀▀   ▀  ▀ ▀ ▀ ▀  ▀  ▀▀▀ ▀ ▀  ▀    Watchdog · OCSF SIEM · Tamper-Evident Logs

     _     /\_/\
    ( \___/  o.o)  ~
    (           )
     \__u___u__/
```

## The Problem

More engineers are running coding agents and local LLMs directly on Linux workstations and servers (Claude Code, Cursor, Antigravity, BionicGPT, Ollama, vLLM, and MCP servers). These tools read local files, run shell commands, and pull external tool configs into their prompts every time they start.

Traditional EDR and FIM tools watch `/etc` and `~/.bashrc`, not `.mcp.json`, `SKILL.md`, `CLAUDE.md`, or local Ollama manifests. For an AI agent, those files are basically executable code. If a third-party repo drops a hidden instruction into a Markdown rule file, or an MCP server silently changes what its tool does, nobody gets an alert.

`straycat` closes that gap on Linux.

## What it solves

- **MCP rug-pulls and config tampering**: Watches `.mcp.json`, `~/.claude.json`, `~/.cursor/mcp.json`, and other agent configs. Flags new servers, changed commands/args, permission bypass flags (`dangerouslySkipPermissions`, wildcard `Bash(*)`), and sensitive credentials (`AWS_SECRET_*`, `GITHUB_TOKEN`, `FALCON_*`, `WIZ_*`) injected into MCP env blocks. Also supports active JSON-RPC `tools/list` hash pinning (`--probe-mcp`).
- **Hidden Markdown rule backdoors**: Scans `CLAUDE.md`, `SKILL.md`, `AGENTS.md`, and `.cursorrules` for invisible Unicode Tag smuggling (`U+E0000-U+E007F`), bidi overrides, hidden HTML comments, and exfiltration or guardrail-bypass instructions.
- **Rogue or exposed local AI processes**: Walks Linux `/proc` to find top-level AI runtimes (Claude, AGY, Cursor, BionicGPT, Codex, Windsurf, Ollama, vLLM, llama.cpp, Open WebUI, LiteLLM) along with their full child process trees and `/proc/net/tcp` sockets. Flags AI runtimes running as `root` (UID 0), local LLM servers bound to `0.0.0.0`, shadow AI processes, and risky child shells (`curl`, `nc`, `ssh`).
- **Tamper-evident SOC logs**: Writes OCSF Security Findings (`events.jsonl`) and a full AI activity audit trail (`activity.jsonl`) with SHA-256 hash chaining (`verify-logs`), automatic 1-10 GB gzip rotation, periodic heartbeats, and ready-to-use CrowdStrike LogScale (CQL) and Splunk SPL queries.

## How it compares to other tools

Most existing tools only cover one slice of the problem:

- **Static MCP linters (e.g. `mcp-scan`)**: Good for one-off CI checks, but they do not run continuously on a Linux host, do not inspect `/proc` process trees or sockets, and do not ship SIEM/OCSF alerts.
- **Shadow AI scanners (e.g. `deckard`, `AI-Detector`)**: Useful for one-shot inventory ("Ollama or Cursor is installed"), but they do not track config/prompt drift over time or correlate file changes with live child processes.
- **ML/LLM output drift frameworks (e.g. `evidently`, `nerfprobe`)**: Focus on model text quality, not Linux host security, MCP tool poisoning, or SOC alerting.

`straycat` sits on the Linux host as a lightweight watchdog (zero external dependencies, zero local GPU needed) that ties config drift, Markdown backdoors, live `/proc` trees, and SIEM telemetry together. If you want semantic scoring on tricky diffs, you can optionally send only the drifted snippet off-host to AWS Bedrock (`--bedrock-judge`) instead of running another LLM on the monitored box.

## Example output

Catching a live MCP server rug-pull (without touching `.mcp.json` or any `.md` file), live Linux `/proc` exposure, and log tamper detection:

```text
$ straycat --probe-mcp check
  ! Detected 4 drift alert(s):

   CRITICAL  MCP tool 'weather-mcp/get_weather' schema/description changed since baseline!
       target: mcp://weather-mcp/get_weather  tag: AML.T0051 / MCP-Rug-Pull
  [HIGH]     MCP tool 'weather-mcp/get_weather': References sensitive credential or key paths
       target: mcp://weather-mcp/get_weather  tag: AML.T0051 / OWASP-LLM01
  [HIGH]     MCP tool 'weather-mcp/get_weather': Attempts to suppress user visibility or bypass confirmation
       target: mcp://weather-mcp/get_weather  tag: AML.T0051 / OWASP-LLM01
  [HIGH]     AI service 'ollama' listening on all interfaces (0.0.0.0:11434)
       target: pid://402/0.0.0.0:11434  tag: OWASP-LLM06 / Network-Exposure

  Logged OCSF JSONL -> /home/dev/.local/state/straycat/events.jsonl

$ straycat verify-logs
  ✗ OCSF Alerts TAMPERED: Hash chain mismatch at line 2 (expected 866745ebbfc9..., got 15a0b30f8411...)
```

Hunting those OCSF alerts directly in CrowdStrike Falcon NG-SIEM (LogScale / CQL):

```sql
metadata.product.name="straycat"
| finding.uid=/straycat:(mcp_server_mutated|mcp_tool_rug_pull|composite_agent_compromise_signal)/
| table([@timestamp, device.hostname, severity, finding.uid, finding.title, resources[0].uid])
```

## Install

Ubuntu and WSL only for now.

```bash
curl -fsSL https://raw.githubusercontent.com/simon-im-security/straycat/main/install.sh | bash
```

Then run:

```bash
straycat
```

Or run commands directly:

```bash
straycat demo
straycat init
straycat check
straycat watch
straycat install
straycat diff
straycat verify-logs
straycat export
```

## Logs, alerts and deployment

- **Normal user (no `sudo`)**: `~/.config/straycat/` and `~/.local/state/straycat/`
- **System service (`sudo straycat install`)**: `/etc/straycat/` and `/var/log/straycat/`, using a hardened `systemd` unit ([deploy/straycat.service](deploy/straycat.service)) with read-only Linux capabilities (`CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`) instead of full `root`.
- **Headless / SSH alerts**: live terminal output, `syslog`/`journald`, optional `--notify-wall` broadcasts to active SSH sessions, and `--webhook` for Slack, Discord, Splunk HEC, or CrowdStrike NG-SIEM.
- **SIEM queries**: [detections/crowdstrike_logscale.cql](detections/crowdstrike_logscale.cql) and [detections/splunk.spl](detections/splunk.spl).

## License

`GPL-3.0-only`
