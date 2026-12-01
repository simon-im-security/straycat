"""Persistent user/host configuration for straycat (saved to config.json)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass
class StraycatConfig:
    interval: float = 1.0
    max_log_gb: int = 1
    retain_days: int = 14
    heartbeat_mins: int = 5
    probe_mcp: bool = False
    notify_wall: bool = False
    webhook: str = ""
    bedrock_judge: bool = False

    def clamp(self) -> "StraycatConfig":
        self.interval = max(0.1, min(3600.0, float(self.interval)))
        self.max_log_gb = max(1, min(10, int(self.max_log_gb)))
        self.retain_days = max(1, min(3650, int(self.retain_days)))
        self.heartbeat_mins = max(1, min(1440, int(self.heartbeat_mins)))
        return self

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_config(path: Path) -> StraycatConfig:
    if not path.exists():
        return StraycatConfig()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return StraycatConfig()
        cfg = StraycatConfig(
            interval=raw.get("interval", 1.0),
            max_log_gb=raw.get("max_log_gb", 1),
            retain_days=raw.get("retain_days", 14),
            heartbeat_mins=raw.get("heartbeat_mins", 5),
            probe_mcp=bool(raw.get("probe_mcp", False)),
            notify_wall=bool(raw.get("notify_wall", False)),
            webhook=str(raw.get("webhook", "") or ""),
            bedrock_judge=bool(raw.get("bedrock_judge", False)),
        )
        return cfg.clamp()
    except Exception:
        return StraycatConfig()


def save_config(cfg: StraycatConfig, path: Path) -> None:
    cfg.clamp()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cfg.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
