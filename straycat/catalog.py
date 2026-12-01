"""Catalog of major AI agents, IDEs, self-hosted LLM platforms, MCP configs, and rule files."""

from __future__ import annotations

# Top-level ("adult") AI processes & runtimes to track along with their full child trees.
# Each entry maps a canonical tool name to process-name / cmdline signatures.
AI_PROCESS_SIGNATURES: dict[str, list[str]] = {
    "claude-code": ["claude", "@anthropic-ai/claude-code", "claude-code"],
    "antigravity": ["agy", "antigravity", "language_server_linux", "antigravity-server"],
    "cursor": ["cursor", "cursor-server", "cursor-agent"],
    "bionic-gpt": ["bionic", "bionic-gpt", "bionic_gpt", "crates-bionic"],
    "codex": ["codex", "@openai/codex"],
    "windsurf": ["windsurf", "codeium", "windsurf-server"],
    "aider": ["aider"],
    "cline": ["cline", "roo-code"],
    "openclaw": ["openclaw"],
    "ollama": ["ollama"],
    "vllm": ["vllm", "vllm.entrypoints"],
    "llama-cpp": ["llama-server", "llama-cli"],
    "open-webui": ["open-webui", "open_webui"],
    "litellm": ["litellm"],
    "localai": ["local-ai", "localai"],
    "mcp-server": ["mcp-server", "fastmcp", "modelcontextprotocol", "@modelcontextprotocol/"],
}

# Standard user-home & workspace config paths for MCP and agent settings.
MCP_CONFIG_GLOBS: list[str] = [
    ".mcp.json",
    "mcp.json",
    ".claude.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".cursor/mcp.json",
    ".codeium/windsurf/mcp_config.json",
    ".gemini/antigravity/mcp_config.json",
    ".gemini/settings.json",
    ".config/claude/claude_desktop_config.json",
    ".config/Claude/claude_desktop_config.json",
    ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
    ".config/bionic/config.json",
    ".config/bionic-gpt/mcp.json",
    ".codex/config.toml",
    ".codex/mcp.json",
]

# Agent instruction / rules Markdown files ("the new ~/.bashrc" for AI agents).
RULE_FILE_NAMES: set[str] = {
    "CLAUDE.md",
    "AGENTS.md",
    "SKILL.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
}

# Local model manifest / weight locations.
MODEL_DIRS: list[str] = [
    ".ollama/models/manifests",
    ".cache/huggingface/hub",
    ".cache/lm-studio/models",
]

# Common local LLM serving ports (checked for unsafe 0.0.0.0 exposure).
LOCAL_LLM_PORTS: dict[int, str] = {
    11434: "ollama",
    8000: "vllm/litellm",
    8080: "llama-server/localai",
    3000: "open-webui/bionic",
    7900: "bionic-gpt",
    4000: "litellm",
}

# Suspicious child binaries when spawned underneath an AI agent or MCP server.
SUSPICIOUS_AGENT_CHILDREN: set[str] = {
    "nc",
    "ncat",
    "netcat",
    "socat",
    "curl",
    "wget",
    "scp",
    "sftp",
    "ssh",
    "base64",
    "openssl",
    "nmap",
    "chisel",
}

# Sensitive environment variable prefixes/names that shouldn't silently appear in MCP env blocks.
SENSITIVE_ENV_PATTERNS: tuple[str, ...] = (
    "AWS_SECRET",
    "AWS_SESSION_TOKEN",
    "AWS_ACCESS_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "AZURE_CLIENT_SECRET",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "SSH_AUTH_SOCK",
    "SLACK_TOKEN",
    "CROWDSTRIKE_",
    "FALCON_",
    "WIZ_",
    "PRIVATE_KEY",
    "DATABASE_URL",
)
