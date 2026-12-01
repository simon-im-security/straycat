```text
  ▄▀▀ ▀█▀ █▀▄ ▄▀▄ █ █ ▄▀▀ ▄▀▄ ▀█▀   v0.1.0
  ▀▀▄  █  █▀▄ █▀█  █  █   █▀█  █    Linux AI & MCP Runtime Drift Monitor
  ▀▀   ▀  ▀ ▀ ▀ ▀  ▀  ▀▀▀ ▀ ▀  ▀    Linux /proc · MCP Watchdog · Tamper-Evident Logs

         /\_/\
       =( ^.^ )=
      (         )
       \__u_u__/
```

![Platform](https://img.shields.io/badge/platform-Ubuntu%20%7C%20WSL-E95420?style=flat-square)
![Dependencies](https://img.shields.io/badge/dependencies-zero%20external-2EA043?style=flat-square)
![Focus](https://img.shields.io/badge/monitors-%2Fproc%20%7C%20MCP%20%7C%20Markdown-1F6FEB?style=flat-square)
![License](https://img.shields.io/badge/license-GPL--3.0-8957E5?style=flat-square)

## The Problem

More engineers are running coding agents and local LLMs directly on Linux workstations and servers (Claude Code, Cursor, Antigravity, BionicGPT, Ollama, vLLM, and MCP servers). These processes spawn shell commands, open local sockets, read project files, and pull external tool configs into their prompts every time they run.

> [!IMPORTANT]
> Traditional EDR and FIM tools watch `/etc` and `~/.bashrc`, not live AI agent process trees, local LLM sockets bound to `0.0.0.0`, `.mcp.json`, or `SKILL.md` / `CLAUDE.md` rule files. If an agent spawns a rogue shell, exposes Ollama to the network, or silently has its MCP tools or Markdown rules tampered with, nobody gets an alert.

`straycat` closes that gap on Linux as a lightweight host watchdog.

## What it monitors

| Layer | What `straycat` watches | What it flags |
|---|---|---|
| **1. Live Linux Processes & Sockets** (`/proc`) | Top-level AI runtimes (Claude, AGY, Cursor, BionicGPT, Codex, Windsurf, Ollama, vLLM, llama.cpp, Open WebUI, LiteLLM), their full child process trees, and `/proc/net/tcp` | AI runtimes running as `root` (UID 0), local LLM services listening on `0.0.0.0`, unapproved shadow AI processes, and risky child shells (`curl`, `nc`, `ssh`) |
| **2. MCP Configs & Live Tool Rug-Pulls** | `.mcp.json`, `~/.claude.json`, `~/.cursor/mcp.json`, and active JSON-RPC `tools/list` hash pinning (`--probe-mcp`) | New servers, changed commands/args, permission bypass flags (`dangerouslySkipPermissions`, `Bash(*)`), secrets in env blocks (`AWS_SECRET_*`, `GITHUB_TOKEN`, `FALCON_*`, `WIZ_*`), and silent tool description changes |
| **3. Markdown & Agent Rule Files** | `CLAUDE.md`, `SKILL.md`, `AGENTS.md`, `.cursorrules`, and local model manifests | Invisible Unicode Tag smuggling (`U+E0000–U+E007F`), Trojan Source bidi overrides, hidden HTML comments, and exfiltration or guardrail-bypass instructions |
| **4. Tamper-Evident Logs** | `events.jsonl` (alerts) and `activity.jsonl` (full AI activity audit trail) | SHA-256 hash-chain breaks (`verify-logs`), with automatic 1–10 GB gzip rotation and periodic heartbeats |

## How it compares

- **Static MCP linters (e.g. `mcp-scan`)**: Good for one-off CI checks, but they do not run continuously on a Linux host or inspect `/proc` process trees and sockets.
- **Shadow AI scanners (e.g. `deckard`, `AI-Detector`)**: Useful for one-shot inventory ("Ollama or Cursor is installed"), but they do not track live child processes or config/prompt drift over time.
- **ML/LLM output drift frameworks (e.g. `evidently`, `nerfprobe`)**: Focus on model text quality, not Linux host security, `/proc` exposure, or MCP tool poisoning.

> [!TIP]
> Zero external dependencies and zero local GPU required. If you want optional semantic scoring on tricky diffs, `--bedrock-judge` sends only the drifted snippet off-host to AWS Bedrock instead of running another LLM on the monitored box.

## Example output

Catching live Linux `/proc` exposure, a live MCP server rug-pull (without touching `.mcp.json` or any `.md` file), and log tampering:

```diff
$ straycat --probe-mcp check
  ! Detected 4 drift alert(s):

- CRITICAL  MCP tool 'weather-mcp/get_weather' schema/description changed since baseline!
            target: mcp://weather-mcp/get_weather  tag: AML.T0051 / MCP-Rug-Pull
- [HIGH]    MCP tool 'weather-mcp/get_weather': References sensitive credential or key paths
            target: mcp://weather-mcp/get_weather  tag: AML.T0051 / OWASP-LLM01
- [HIGH]    MCP tool 'weather-mcp/get_weather': Attempts to suppress user visibility or bypass confirmation
            target: mcp://weather-mcp/get_weather  tag: AML.T0051 / OWASP-LLM01
- [HIGH]    AI service 'ollama' listening on all interfaces (0.0.0.0:11434)
            target: pid://402/0.0.0.0:11434  tag: OWASP-LLM06 / Network-Exposure

+ Logged JSONL -> /home/dev/.local/state/straycat/events.jsonl

$ straycat verify-logs
- ✗ Alerts TAMPERED: Hash chain mismatch at line 2 (expected 866745ebbfc9..., got 15a0b30f8411...)
```

## Install

> [!NOTE]
> Ubuntu and WSL only for now.

```bash
curl -fsSL https://raw.githubusercontent.com/simon-im-security/straycat/main/install.sh | bash
```

Then run the interactive menu:

```bash
straycat
```

Or run subcommands directly:

| Command | Purpose |
|---|---|
| `straycat demo` | Run a safe local simulation of process, MCP, and Markdown alerts |
| `straycat init` | Capture a clean baseline of processes, MCP configs, and rule files |
| `straycat check` | Run a one-shot drift and `/proc` check against the baseline |
| `straycat watch` | Run continuous live monitoring in the foreground |
| `straycat install` | Install the hardened `systemd` background service (`sudo`) |
| `straycat diff` | Show current drift details against baseline |
| `straycat verify-logs` | Verify SHA-256 hash-chain integrity of alert and activity logs |
| `straycat export` | Export alert/activity logs for review or archiving |

## Logs, alerts and deployment

- **Normal user (no `sudo`)**: `~/.config/straycat/` and `~/.local/state/straycat/`
- **System service (`sudo straycat install`)**: `/etc/straycat/` and `/var/log/straycat/`, using a hardened `systemd` unit ([deploy/straycat.service](deploy/straycat.service)) with read-only Linux capabilities (`CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`) instead of full `root`.
- **Headless / SSH alerts**: live terminal output, `syslog`/`journald`, optional `--notify-wall` broadcasts to active SSH sessions, and `--webhook` for Slack, Discord, or any HTTP endpoint.

## License

`GPL-3.0-only`
