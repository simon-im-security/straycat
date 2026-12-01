"""One-command systemd service installer/uninstaller for reboot persistence (user or system-wide)."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

from straycat.paths import StraycatPaths


def render_unit_file(
    paths: StraycatPaths,
    system_wide: bool,
    interval: float = 1.0,
    max_log_gb: int = 1,
    retain_days: int = 14,
    notify_wall: bool = False,
    webhook: str | None = None,
    bedrock_judge: bool = False,
) -> str:
    """Render a systemd unit file with least-privilege sandboxing and configurable log retention (1-10 GB)."""
    max_log_gb = max(1, min(10, int(max_log_gb)))
    straycat_bin = shutil.which("straycat") or f"{sys.executable} -m straycat"
    cmd_parts = [
        straycat_bin,
        "--no-banner",
        "--state-dir",
        str(paths.config_dir),
        "--max-log-gb",
        str(max_log_gb),
        "--retain-days",
        str(retain_days),
    ]
    if notify_wall:
        cmd_parts.append("--notify-wall")
    if webhook:
        cmd_parts.extend(["--webhook", webhook])
    if bedrock_judge:
        cmd_parts.append("--bedrock-judge")
    cmd_parts.extend(["watch", "--interval", str(interval)])
    exec_start = " ".join(cmd_parts)

    if system_wide:
        return f"""[Unit]
Description=straycat — Linux AI & MCP Runtime Drift Monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
ExecStart={exec_start}
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths={paths.config_dir} {paths.log_dir}
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
"""

    return f"""[Unit]
Description=straycat — Linux AI & MCP Runtime Drift Monitor (User)
After=default.target

[Service]
Type=simple
ExecStart={exec_start}
Restart=on-failure
RestartSec=5
NoNewPrivileges=true

[Install]
WantedBy=default.target
"""


def render_logrotate_conf(log_dir: Path, max_log_gb: int = 1, retain_days: int = 14) -> str:
    max_log_gb = max(1, min(10, int(max_log_gb)))
    return f"""{log_dir}/*.jsonl {{
    daily
    rotate {retain_days}
    maxsize {max_log_gb}G
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}}
"""


def install_systemd_service(
    paths: StraycatPaths,
    interval: float = 1.0,
    max_log_gb: int = 1,
    retain_days: int = 14,
    notify_wall: bool = False,
    webhook: str | None = None,
    bedrock_judge: bool = False,
) -> tuple[bool, str]:
    """Install and enable straycat systemd service (system-wide if root, else user-level)."""
    if platform.system().lower() != "linux":
        return False, "systemd installation is only supported on Linux."

    paths.ensure_dirs()
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0

    if is_root:
        unit_path = Path("/etc/systemd/system/straycat.service")
        logrotate_path = Path("/etc/logrotate.d/straycat")
    else:
        unit_path = Path.home() / ".config" / "systemd" / "user" / "straycat.service"
        logrotate_path = None

    unit_path.parent.mkdir(parents=True, exist_ok=True)
    unit_content = render_unit_file(
        paths=paths,
        system_wide=is_root,
        interval=interval,
        max_log_gb=max_log_gb,
        retain_days=retain_days,
        notify_wall=notify_wall,
        webhook=webhook,
        bedrock_judge=bedrock_judge,
    )
    unit_path.write_text(unit_content, encoding="utf-8")

    if logrotate_path and logrotate_path.parent.exists():
        logrotate_path.write_text(
            render_logrotate_conf(paths.log_dir, max_log_gb=max_log_gb, retain_days=retain_days),
            encoding="utf-8",
        )

    systemctl = shutil.which("systemctl")
    if not systemctl:
        return True, f"Unit written to {unit_path} (systemctl not found; enable manually on a systemd host)."

    base_cmd = [systemctl] if is_root else [systemctl, "--user"]
    try:
        subprocess.run([*base_cmd, "daemon-reload"], check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        res = subprocess.run(
            [*base_cmd, "enable", "--now", "straycat.service"],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if not is_root and shutil.which("loginctl"):
            # Enable user linger so user-level service starts on boot even before SSH login
            subprocess.run(["loginctl", "enable-linger", os.environ.get("USER", "")], check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        if res.returncode == 0:
            mode = "system-wide" if is_root else "user"
            return True, f"Installed & started {mode} systemd service ({unit_path}). Persists on reboot."
        err = res.stderr.decode("utf-8", errors="replace").strip()
        return True, f"Unit written to {unit_path}, but systemctl returned: {err or 'not running under systemd'}."
    except Exception as exc:
        return False, f"Failed to enable systemd service: {exc}"


def get_service_status() -> tuple[bool, bool, Path]:
    """Return (is_installed, is_active, unit_path) for the straycat systemd service."""
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    unit_path = (
        Path("/etc/systemd/system/straycat.service")
        if is_root
        else Path.home() / ".config" / "systemd" / "user" / "straycat.service"
    )
    installed = unit_path.exists()
    active = False
    if installed and platform.system().lower() == "linux":
        systemctl = shutil.which("systemctl")
        if systemctl:
            base_cmd = [systemctl] if is_root else [systemctl, "--user"]
            res = subprocess.run(
                [*base_cmd, "is-active", "straycat.service"],
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            active = res.returncode == 0
    return installed, active, unit_path


def uninstall_systemd_service() -> tuple[bool, str]:
    if platform.system().lower() != "linux":
        return False, "systemd uninstallation is only supported on Linux."

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    unit_path = (
        Path("/etc/systemd/system/straycat.service")
        if is_root
        else Path.home() / ".config" / "systemd" / "user" / "straycat.service"
    )
    systemctl = shutil.which("systemctl")
    if systemctl:
        base_cmd = [systemctl] if is_root else [systemctl, "--user"]
        subprocess.run([*base_cmd, "disable", "--now", "straycat.service"], check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if unit_path.exists():
        unit_path.unlink()
    if is_root:
        lr = Path("/etc/logrotate.d/straycat")
        if lr.exists():
            lr.unlink()
    if systemctl:
        base_cmd = [systemctl] if is_root else [systemctl, "--user"]
        subprocess.run([*base_cmd, "daemon-reload"], check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return True, f"Removed straycat systemd service ({unit_path})."
