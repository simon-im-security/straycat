"""Standard Linux XDG / FHS path resolution for straycat state, config, and logs."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class StraycatPaths:
    config_dir: Path
    state_dir: Path
    log_dir: Path

    @property
    def baseline_file(self) -> Path:
        return self.config_dir / "baseline.json"

    @property
    def policy_file(self) -> Path:
        return self.config_dir / "policy.yaml"

    @property
    def config_file(self) -> Path:
        return self.config_dir / "config.json"

    @property
    def events_log(self) -> Path:
        return self.log_dir / "events.jsonl"

    @property
    def activity_log(self) -> Path:
        return self.log_dir / "activity.jsonl"

    def ensure_dirs(self) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)


def resolve_paths(override_dir: str | Path | None = None) -> StraycatPaths:
    """Use /etc + /var/log when running as root/service, or XDG user dirs otherwise."""
    if override_dir is not None:
        base = Path(override_dir).expanduser().resolve()
        return StraycatPaths(config_dir=base, state_dir=base, log_dir=base)

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if is_root:
        return StraycatPaths(
            config_dir=Path("/etc/straycat"),
            state_dir=Path("/var/lib/straycat"),
            log_dir=Path("/var/log/straycat"),
        )

    xdg_config = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    xdg_state = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state"))
    return StraycatPaths(
        config_dir=xdg_config / "straycat",
        state_dir=xdg_state / "straycat",
        log_dir=xdg_state / "straycat",
    )
