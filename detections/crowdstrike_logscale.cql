// ============================================================================
// straycat — CrowdStrike Falcon NG-SIEM (LogScale / CQL) Detection Queries
// Ingest /var/log/straycat/events.jsonl as OCSF Security Finding (class_uid=2001)
// ============================================================================

// 1. CRITICAL: MCP Rug-Pull or Correlated AI Runtime Compromise
metadata.product.name="straycat"
| finding.uid=/straycat:(mcp_server_mutated|mcp_tool_rug_pull|composite_agent_compromise_signal)/
| table([@timestamp, device.hostname, severity, finding.uid, finding.title, resources[0].uid])

// 2. Invisible Unicode / Rules File Backdoor in CLAUDE.md, SKILL.md, .cursorrules
metadata.product.name="straycat"
| finding.uid=/straycat:rule_(unicode_tag_smuggling|unicode_bidi_override|hidden_comment_.*)/
| table([@timestamp, device.hostname, severity, finding.title, resources[0].uid, unmapped.decoded_preview])

// 3. AI Runtime Executing as root (UID 0) or Exposed 0.0.0.0 LLM Port
metadata.product.name="straycat"
| finding.uid=/straycat:(ai_running_as_root|llm_port_exposed)/
| groupBy([device.hostname, finding.uid], function=[count(as=alerts), selectLast(finding.title)])

// 4. Sensitive Cloud/CI Credentials Injected into MCP Subprocess Env
metadata.product.name="straycat"
| finding.uid="straycat:mcp_sensitive_env_injected"
| table([@timestamp, device.hostname, resources[0].uid, unmapped.env_keys])
