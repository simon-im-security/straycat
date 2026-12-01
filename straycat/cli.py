"""straycat CLI — simple 1-step interactive mode + init, check, watch, status, install, uninstall, demo."""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from pathlib import Path

from straycat import __version__
from straycat.banner import BOLD, CYAN, DIM, GINGER, GREEN, RED, RESET, TEAL, YELLOW, c, print_banner
from straycat.config import StraycatConfig, load_config, save_config
from straycat.detector import build_baseline, evaluate_drift, load_baseline, save_baseline
from straycat.discovery import discover_host
from straycat.forensics import diff_baseline_files, export_forensic_bundle, verify_jsonl_chain
from straycat.ocsf import (
    judge_diff_with_bedrock,
    notify_syslog,
    notify_wall,
    print_events_terminal,
    send_webhook,
    write_activity_snapshot,
    write_heartbeat,
    write_ocsf_jsonl,
)
from straycat.paths import StraycatPaths, resolve_paths
from straycat.service import get_service_status, install_systemd_service, uninstall_systemd_service


def _print_inventory(baseline: dict) -> None:
    cfgs = baseline.get("mcp_configs", {})
    rules = baseline.get("rule_files", {})
    models = baseline.get("model_manifests", {})
    procs = baseline.get("process_trees", [])

    total_servers = sum(len(v.get("servers", {})) for v in cfgs.values())
    print(c("  Host AI Inventory:", CYAN))
    print(f"    • MCP / Agent configs : {len(cfgs)} ({total_servers} MCP servers)")
    print(f"    • Markdown rule files : {len(rules)}")
    print(f"    • Local model files   : {len(models)}")
    print(f"    • Running AI trees    : {len(procs)}")
    for p in procs:
        print(
            f"        - {p['tool_name']} (PID {p['root_pid']}, UID {p['uid']}, "
            f"{len(p.get('children', []))} children, {len(p.get('listening_ports', []))} listeners)"
        )
    print()


def _max_log_gb(args: argparse.Namespace) -> int:
    return max(1, min(10, int(getattr(args, "max_log_gb", 1))))


def _max_bytes(args: argparse.Namespace) -> int:
    return _max_log_gb(args) * 1024 * 1024 * 1024


def _retain_days(args: argparse.Namespace) -> int:
    return max(1, int(getattr(args, "retain_days", 14)))


def _dispatch_alerts(
    events: list,
    paths: StraycatPaths,
    args: argparse.Namespace,
) -> None:
    if not events:
        return
    if getattr(args, "bedrock_judge", False):
        for ev in events:
            p = Path(ev.target)
            snippet = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else json.dumps(ev.details)
            verdict = judge_diff_with_bedrock(ev, snippet)
            if verdict:
                ev.details["bedrock_judge"] = verdict

    print_events_terminal(events)
    write_ocsf_jsonl(events, paths.events_log, max_bytes=_max_bytes(args), retain_days=_retain_days(args))
    notify_syslog(events)
    if getattr(args, "notify_wall", False):
        notify_wall(events)
    if getattr(args, "webhook", None):
        send_webhook(events, args.webhook)


def cmd_init(args: argparse.Namespace, paths: StraycatPaths) -> int:
    paths.ensure_dirs()
    baseline = build_baseline(extra_paths=args.path or [], probe_mcp=args.probe_mcp)
    save_baseline(baseline, paths.baseline_file)
    write_activity_snapshot(
        baseline.get("process_trees", []),
        paths.activity_log,
        event_kind="baseline_init",
        max_bytes=_max_bytes(args),
        retain_days=_retain_days(args),
    )
    _print_inventory(baseline)
    print(c(f"  ✓ Baseline saved to {paths.baseline_file}", GREEN))
    print(c(f"  ✓ OCSF alert log   : {paths.events_log}", DIM))
    print(c(f"  ✓ Activity audit   : {paths.activity_log}\n", DIM))
    return 0


def cmd_check(args: argparse.Namespace, paths: StraycatPaths) -> int:
    if not paths.baseline_file.exists():
        print(c(f"  No baseline found at {paths.baseline_file}. Run `straycat init` first.", YELLOW))
        return 1

    baseline = load_baseline(paths.baseline_file)
    snap = discover_host(extra_paths=baseline.get("extra_paths", []))
    write_activity_snapshot(
        snap.process_trees,
        paths.activity_log,
        event_kind="check_snapshot",
        max_bytes=_max_bytes(args),
        retain_days=_retain_days(args),
    )
    events = evaluate_drift(baseline, current=snap, probe_mcp=args.probe_mcp)
    if not events:
        print(c("  ✓ No AI or MCP drift detected. Everything matches baseline.\n", GREEN))
        return 0

    print(c(f"  ! Detected {len(events)} drift alert(s):\n", YELLOW))
    _dispatch_alerts(events, paths, args)
    print(c(f"\n  Logged OCSF JSONL -> {paths.events_log}", DIM))
    return 2


def cmd_watch(args: argparse.Namespace, paths: StraycatPaths) -> int:
    if not paths.baseline_file.exists():
        print(c("  No baseline found — creating one automatically...", YELLOW))
        baseline = build_baseline(extra_paths=args.path or [], probe_mcp=args.probe_mcp)
        save_baseline(baseline, paths.baseline_file)
        _print_inventory(baseline)
    else:
        baseline = load_baseline(paths.baseline_file)

    interval = max(0.1, float(getattr(args, "interval", 1.0)))
    hb_secs = max(60.0, float(getattr(args, "heartbeat_mins", 5)) * 60.0)
    max_b = _max_bytes(args)
    ret_d = _retain_days(args)

    print(c(f"  Watching your AI tools every {interval:g}s (press Esc to stop)...", CYAN))
    print(c(f"  Alerts log   -> {paths.events_log} (rotate @ {_max_log_gb(args)}GB, keep {args.retain_days}d)", DIM))
    print(c(f"  Activity log -> {paths.activity_log}\n", DIM))

    stop_event = threading.Event()
    seen_keys: set[str] = set()

    def _watch_worker() -> None:
        last_activity_sig = ""
        last_hb = 0.0
        while not stop_event.is_set():
            now = time.time()
            snap = discover_host(extra_paths=baseline.get("extra_paths", []))
            if stop_event.is_set():
                return

            act_sig = json.dumps(snap.process_trees, sort_keys=True)
            if act_sig != last_activity_sig:
                last_activity_sig = act_sig
                write_activity_snapshot(snap.process_trees, paths.activity_log, max_bytes=max_b, retain_days=ret_d)

            if now - last_hb >= hb_secs:
                last_hb = now
                write_heartbeat(paths.activity_log, max_bytes=max_b, retain_days=ret_d)

            events = evaluate_drift(baseline, current=snap, probe_mcp=args.probe_mcp)
            if stop_event.is_set():
                return
            fresh = []
            for ev in events:
                dedup_key = f"{ev.event_type}|{ev.target}|{ev.summary}"
                if dedup_key not in seen_keys:
                    seen_keys.add(dedup_key)
                    fresh.append(ev)
            if fresh:
                _dispatch_alerts(fresh, paths, args)
            stop_event.wait(interval)

    worker = threading.Thread(target=_watch_worker, daemon=True)
    worker.start()

    use_esc_watch = sys.stdin.isatty() and sys.stdout.isatty()
    old_tty = None
    fd = None
    if use_esc_watch:
        try:
            import termios

            fd = sys.stdin.fileno()
            old_tty = termios.tcgetattr(fd)
            new_tty = termios.tcgetattr(fd)
            new_tty[3] &= ~(termios.ICANON | termios.ECHO)
            new_tty[6][termios.VMIN] = 1
            new_tty[6][termios.VTIME] = 0
            termios.tcsetattr(fd, termios.TCSANOW, new_tty)
        except Exception:
            use_esc_watch = False

    try:
        while worker.is_alive():
            if use_esc_watch and fd is not None:
                import select

                if select.select([fd], [], [], 0.05)[0]:
                    b = os.read(fd, 1)
                    if b == b"\x03":
                        stop_event.set()
                        print(c("\n  straycat stopped.", DIM))
                        return 0
                    if b == b"\x1b":
                        if select.select([fd], [], [], 0.05)[0]:
                            os.read(fd, 8)
                            continue
                        stop_event.set()
                        print(c("\n  Cancelled (Esc).", DIM))
                        return 0
            else:
                time.sleep(0.1)
        return 0
    except KeyboardInterrupt:
        stop_event.set()
        print(c("\n  straycat stopped.", DIM))
        return 0
    finally:
        stop_event.set()
        if old_tty is not None and fd is not None:
            import termios

            termios.tcsetattr(fd, termios.TCSADRAIN, old_tty)


def cmd_status(_args: argparse.Namespace, paths: StraycatPaths) -> int:
    installed, active, unit_path = get_service_status()
    svc_label = (
        "ACTIVE (running in background)"
        if active
        else ("INSTALLED (not running)" if installed else "Not installed")
    )
    print(c(f"  Background Service : {svc_label}", CYAN if active else DIM))
    if installed:
        print(c(f"  Service Unit       : {unit_path}", DIM))

    if not paths.baseline_file.exists():
        print(c(f"\n  No baseline yet ({paths.baseline_file}). Run Option 1 or 2 to create one.", YELLOW))
    else:
        baseline = load_baseline(paths.baseline_file)
        print(c(f"  Baseline           : {paths.baseline_file} (created {baseline.get('created_at', 'unknown')})\n", DIM))
        _print_inventory(baseline)

    if paths.events_log.exists():
        lines = [l for l in paths.events_log.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
        print(c(f"  Recent Alerts ({len(lines)} total) [{paths.events_log}]:", CYAN))
        for raw in lines[-15:]:
            try:
                rec = json.loads(raw)
                ts = str(rec.get("time", ""))[:19].replace("T", " ")
                print(f"    [{rec.get('severity')}] {ts} — {rec.get('message')}")
            except Exception:
                continue
    else:
        print(c("  Recent Alerts      : none recorded yet.", GREEN))

    if paths.activity_log.exists():
        alines = [l for l in paths.activity_log.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
        print(c(f"\n  Recent AI Activity ({len(alines)} total) [{paths.activity_log}]:", DIM))
        for raw in alines[-8:]:
            try:
                rec = json.loads(raw)
                ts = str(rec.get("time", ""))[:19].replace("T", " ")
                kind = rec.get("event_kind", "snapshot")
                if kind == "straycat_heartbeat":
                    print(f"    {ts} — heartbeat (PID {rec.get('pid')}, alive)")
                else:
                    tools = [t.get("tool_name", "?") for t in rec.get("process_trees", [])]
                    summary = ", ".join(tools) if tools else "no running AI processes"
                    print(f"    {ts} — {kind}: {summary}")
            except Exception:
                continue
    print()
    return 0


def cmd_install(args: argparse.Namespace, paths: StraycatPaths) -> int:
    if not paths.baseline_file.exists():
        baseline = build_baseline(extra_paths=args.path or [], probe_mcp=args.probe_mcp)
        save_baseline(baseline, paths.baseline_file)
    ok, msg = install_systemd_service(
        paths=paths,
        interval=getattr(args, "interval", 1.0),
        max_log_gb=_max_log_gb(args),
        retain_days=args.retain_days,
        notify_wall=args.notify_wall,
        webhook=args.webhook,
        bedrock_judge=args.bedrock_judge,
    )
    print(c(f"  {'✓' if ok else '!'} {msg}\n", GREEN if ok else YELLOW))
    return 0 if ok else 1


def cmd_uninstall(_args: argparse.Namespace, _paths: StraycatPaths) -> int:
    ok, msg = uninstall_systemd_service()
    print(c(f"  {'✓' if ok else '!'} {msg}\n", GREEN if ok else YELLOW))
    return 0 if ok else 1


def _read_menu_choice(options: list[tuple[str, str, str]]) -> str | None:
    """
    Interactive B&W terminal selector supporting Up/Down arrows, j/k, number keys 1-8, Enter, and Esc to cancel/quit.
    Shows a live-updating plain-English description below the menu for the highlighted option.
    """
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return None

    try:
        import select
        import termios
        import tty
    except ImportError:
        for idx, (_, label, desc) in enumerate(options, start=1):
            print(f"  [{idx}] {label} — {desc}")
        raw = input("\n  Select an option (1-8, or Enter to quit): ").strip().lower()
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return options[int(raw) - 1][0]
        return None

    selected = 0
    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    total_lines = len(options) + 5  # header(2) + options + divider(1) + desc(2)

    def _render(first: bool = False) -> None:
        if not first:
            sys.stdout.write(f"\r\033[{total_lines}A")
        sys.stdout.write(c(f"  Use ↑/↓ or 1-{len(options)} to select, Enter to run, Esc to quit:\033[K\r\n\033[K\r\n", DIM))
        for idx, (_, label, _) in enumerate(options):
            num = f"{idx + 1}."
            if idx == selected:
                sys.stdout.write(f"  {GINGER}{BOLD}❯ {num:<3} {label}{RESET}\033[K\r\n")
            else:
                sys.stdout.write(f"    {DIM}{num:<3}{RESET} {label}\033[K\r\n")
        desc = options[selected][2]
        sys.stdout.write(f"  {GINGER}{'─' * 64}{RESET}\033[K\r\n")
        sys.stdout.write(f"  {TEAL}About:{RESET} {desc}\033[K\r\n")
        sys.stdout.write("\033[K\r\n")
        sys.stdout.flush()

    try:
        tty.setraw(fd)
        # Flush any buffered keypresses before drawing (using unbuffered os.read)
        while select.select([fd], [], [], 0.01)[0]:
            os.read(fd, 16)
        _render(first=True)
        while True:
            b = os.read(fd, 1)
            if not b:
                return None
            if b in (b"\r", b"\n"):
                return options[selected][0]
            if b == b"\x03":  # Ctrl+C
                return None
            if b == b"\x1b":
                # Unbuffered select works accurately because os.read never pre-buffers!
                if select.select([fd], [], [], 0.06)[0]:
                    seq = os.read(fd, 2)
                    if seq in (b"[A", b"OA"):  # Up arrow
                        selected = (selected - 1) % len(options)
                    elif seq in (b"[B", b"OB"):  # Down arrow
                        selected = (selected + 1) % len(options)
                    else:
                        while select.select([fd], [], [], 0.01)[0]:
                            os.read(fd, 8)
                else:
                    return None
            elif b in (b"k", b"K"):
                selected = (selected - 1) % len(options)
            elif b in (b"j", b"J"):
                selected = (selected + 1) % len(options)
            elif b"1" <= b <= b"9" and int(b.decode("ascii")) <= len(options):
                selected = int(b.decode("ascii")) - 1
                _render(first=False)
                return options[selected][0]
            elif b == b"0" and len(options) >= 10:
                selected = 9
                _render(first=False)
                return options[selected][0]
            _render(first=False)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        sys.stdout.write("\n")
        sys.stdout.flush()


def _prompt_text(prompt: str) -> str | None:
    """Clean line input: supports Backspace, Enter, bare Esc to cancel (None), and ignores arrow keys."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        try:
            return input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            return None
    try:
        import select
        import termios
        import tty
    except ImportError:
        try:
            return input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            return None

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    buf: list[str] = []
    sys.stdout.write(prompt)
    sys.stdout.flush()
    try:
        tty.setraw(fd)
        while True:
            b = os.read(fd, 1)
            if not b or b == b"\x03":
                sys.stdout.write("\r\n")
                sys.stdout.flush()
                return None
            if b in (b"\r", b"\n"):
                sys.stdout.write("\r\n")
                sys.stdout.flush()
                return "".join(buf).strip()
            if b == b"\x1b":
                if select.select([fd], [], [], 0.06)[0]:
                    os.read(fd, 8)
                    continue
                sys.stdout.write("\r\n")
                sys.stdout.flush()
                return None
            if b in (b"\x7f", b"\x08"):
                if buf:
                    buf.pop()
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()
                continue
            try:
                ch = b.decode("utf-8")
                if ch.isprintable():
                    buf.append(ch)
                    sys.stdout.write(ch)
                    sys.stdout.flush()
            except UnicodeDecodeError:
                continue
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def _wait_return_to_menu() -> bool:
    """Wait for Esc (back to menu) or Enter (back to menu); returns False only on Ctrl+C."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return False
    print(c("  [Esc / Enter] Return to menu", DIM))
    try:
        import select
        import termios
        import tty

        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            while True:
                b = os.read(fd, 1)
                if not b or b == b"\x03":
                    return False
                if b in (b"\r", b"\n"):
                    return True
                if b == b"\x1b":
                    if select.select([fd], [], [], 0.06)[0]:
                        os.read(fd, 8)
                        continue
                    return True
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
            sys.stdout.write("\n")
            sys.stdout.flush()
    except Exception:
        return False


def _run_cancellable(fn) -> bool:
    """
    Run `fn()` in a background thread while listening for bare Esc (no echo) in the main thread.
    Returns True if completed normally, False if cancelled by Esc/Ctrl+C.
    """
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        fn()
        return True

    try:
        import select
        import termios
    except ImportError:
        fn()
        return True

    done = threading.Event()
    err: list[BaseException] = []

    def _worker() -> None:
        try:
            fn()
        except BaseException as exc:
            err.append(exc)
        finally:
            done.set()

    fd = sys.stdin.fileno()
    old_tty = termios.tcgetattr(fd)
    new_tty = termios.tcgetattr(fd)
    new_tty[3] &= ~(termios.ICANON | termios.ECHO)
    new_tty[6][termios.VMIN] = 1
    new_tty[6][termios.VTIME] = 0

    t = threading.Thread(target=_worker, daemon=True)
    try:
        termios.tcsetattr(fd, termios.TCSANOW, new_tty)
        t.start()
        while not done.is_set():
            if select.select([fd], [], [], 0.05)[0]:
                b = os.read(fd, 1)
                if b == b"\x03":
                    print(c("\n  Cancelled.", DIM))
                    return False
                if b == b"\x1b":
                    if select.select([fd], [], [], 0.05)[0]:
                        os.read(fd, 8)  # ignore arrow keys while running
                        continue
                    print(c("\n  Cancelled (Esc).", DIM))
                    return False
        if err:
            raise err[0]
        return True
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_tty)
        # Drain any extra keypresses buffered right as worker finished
        while select.select([fd], [], [], 0.01)[0]:
            os.read(fd, 16)


def _cmd_toggle_service(args: argparse.Namespace, paths: StraycatPaths) -> int:
    """Install the background service if not installed, or uninstall/remove it if already installed."""
    installed, active, unit_path = get_service_status()
    if installed:
        state = "running" if active else "installed"
        print(c(f"  Background service is currently {state} ({unit_path}).", CYAN))
        return cmd_uninstall(args, paths)
    return cmd_install(args, paths)


def _cmd_rebaseline(args: argparse.Namespace, paths: StraycatPaths) -> int:
    """Refresh baseline.json after legitimate AI/MCP changes (optional extra folder path)."""
    extra = list(args.path or [])
    if sys.stdin.isatty():
        raw = _prompt_text("  Extra folder or MCP config to include? (Enter to skip, Esc to cancel): ")
        if raw is None:
            print(c("  Cancelled.\n", DIM))
            return 0
        if raw:
            extra.append(raw)
    args.path = extra
    return cmd_init(args, paths)


def _apply_config_to_args(args: argparse.Namespace, cfg: StraycatConfig) -> None:
    """Apply saved config.json values onto args (when not explicitly overridden via CLI)."""
    if getattr(args, "interval", None) is None:
        args.interval = cfg.interval
    if getattr(args, "max_log_gb", None) is None:
        args.max_log_gb = cfg.max_log_gb
    if getattr(args, "retain_days", None) is None:
        args.retain_days = cfg.retain_days
    if getattr(args, "heartbeat_mins", None) is None:
        args.heartbeat_mins = cfg.heartbeat_mins
    if not getattr(args, "probe_mcp", False):
        args.probe_mcp = cfg.probe_mcp
    if not getattr(args, "notify_wall", False):
        args.notify_wall = cfg.notify_wall
    if not getattr(args, "webhook", None) and cfg.webhook:
        args.webhook = cfg.webhook
    if not getattr(args, "bedrock_judge", False):
        args.bedrock_judge = cfg.bedrock_judge


def cmd_config(args: argparse.Namespace, paths: StraycatPaths) -> int:
    """Interactive arrow-key settings menu saved to config.json (no confusing brackets)."""
    paths.ensure_dirs()
    cfg = load_config(paths.config_file)

    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(json.dumps(cfg.to_dict(), indent=2))
        return 0

    while True:
        wh_label = cfg.webhook if cfg.webhook else "Not set"
        items = [
            (
                "interval",
                f"How often to check AI tools:  {cfg.interval:g}s",
                "Seconds between checks in Live Watch (0.1 to 60). Lower = faster, higher = less CPU.",
            ),
            (
                "max_log_gb",
                f"Max log size before zipping:  {cfg.max_log_gb} GB",
                "When a log file hits this size (1 to 10 GB), straycat compresses it into a .gz archive.",
            ),
            (
                "retain_days",
                f"Delete old logs after:        {cfg.retain_days} days",
                "Automatically deletes compressed log archives older than this many days.",
            ),
            (
                "notify_wall",
                f"Pop-up alerts in SSH shells:  {'ON' if cfg.notify_wall else 'OFF'}",
                "Press Enter to toggle. Sends CRITICAL warnings straight to all open Linux terminals.",
            ),
            (
                "probe_mcp",
                f"Deep-check MCP tool schemas:  {'ON' if cfg.probe_mcp else 'OFF'}",
                "Press Enter to toggle. Connects to MCP servers to catch silent tool rug-pulls.",
            ),
            (
                "bedrock_judge",
                f"AWS Bedrock AI double-check:  {'ON' if cfg.bedrock_judge else 'OFF'}",
                "Press Enter to toggle. Sends drifted snippets off-host to AWS Bedrock to score risk.",
            ),
            (
                "webhook",
                f"Alert webhook URL:            {wh_label}",
                "Optional Slack, Discord, Splunk, or CrowdStrike URL (must start with https:// or http://).",
            ),
        ]

        choice = _read_menu_choice(items)
        if choice is None:
            break

        try:
            if choice == "notify_wall":
                cfg.notify_wall = not cfg.notify_wall
            elif choice == "probe_mcp":
                cfg.probe_mcp = not cfg.probe_mcp
            elif choice == "bedrock_judge":
                cfg.bedrock_judge = not cfg.bedrock_judge
            elif choice == "interval":
                v = _prompt_text("  Enter check interval in seconds (0.1 to 60, Esc to cancel): ")
                if v:
                    cfg.interval = float(v)
            elif choice == "max_log_gb":
                v = _prompt_text("  Enter max log size in GB (1 to 10, Esc to cancel): ")
                if v:
                    cfg.max_log_gb = int(v)
            elif choice == "retain_days":
                v = _prompt_text("  Enter how many days to keep old logs (e.g. 14, Esc to cancel): ")
                if v:
                    cfg.retain_days = int(v)
            elif choice == "webhook":
                v = _prompt_text("  Paste full https:// webhook URL ('clear' to remove, Esc to cancel): ")
                if v is not None:
                    if v.lower() == "clear":
                        cfg.webhook = ""
                    elif v:
                        if v.startswith(("http://", "https://")):
                            cfg.webhook = v
                        else:
                            print(c("  ! Invalid URL — must start with https:// or http:// (kept previous value).\n", YELLOW))
        except (ValueError, EOFError, KeyboardInterrupt):
            print(c("  ! Invalid value — kept previous setting.\n", YELLOW))

        save_config(cfg, paths.config_file)
        args.interval = cfg.interval
        args.max_log_gb = cfg.max_log_gb
        args.retain_days = cfg.retain_days
        args.notify_wall = cfg.notify_wall
        args.probe_mcp = cfg.probe_mcp
        args.bedrock_judge = cfg.bedrock_judge
        args.webhook = cfg.webhook or None

    print(c(f"  ✓ Settings saved to {paths.config_file}\n", GREEN))
    return 0


def cmd_interactive(args: argparse.Namespace, paths: StraycatPaths) -> int:
    """Interactive arrow-key / number menu with universal Esc cancel/back navigation."""
    paths.ensure_dirs()

    while True:
        installed, active, _ = get_service_status()
        svc_status = c("ACTIVE (running on boot)", GREEN) if active else (c("INSTALLED (stopped)", YELLOW) if installed else c("Not installed", DIM))
        if paths.baseline_file.exists():
            bl = load_baseline(paths.baseline_file)
            bl_status = c(f"Ready ({len(bl.get('mcp_configs', {}))} configs, {len(bl.get('rule_files', {}))} rules)", GREEN)
        else:
            bl_status = c("Not created yet → start with 1", GINGER)
        print(f"  {c('Service  :', BOLD)} {svc_status}")
        print(f"  {c('Baseline :', BOLD)} {bl_status}  {c(f'(logs: {_max_log_gb(args)}GB / {args.retain_days}d)', DIM)}\n")

        svc_title = (
            "Remove Background Service (Currently ON)"
            if installed
            else "Auto-Start on Reboot (Background)"
        )
        svc_desc = (
            "Stops and removes the straycat systemd service so it no longer runs on boot."
            if installed
            else "Installs straycat so it runs automatically in the background every time Linux starts."
        )

        menu_options = [
            (
                "watch",
                "Watch My AI Live",
                "Keeps an eye on your AI tools in real time and warns you if anything changes or acts weird.",
            ),
            (
                "check",
                "Quick Scan Now",
                "Checks your AI tools and settings once right now to see if anything was changed.",
            ),
            (
                "status",
                "View Alerts & Activity History",
                "Shows background service status, recent drift alerts, and AI activity logged across reboots.",
            ),
            (
                "diff",
                "Show Exact File Changes",
                "Shows line-by-line what was added or removed in your AI config or instruction files.",
            ),
            (
                "verify-logs",
                "Check If Logs Were Tampered With",
                "Verifies no one (or a rogue AI) edited or deleted lines in your log files.",
            ),
            (
                "service",
                svc_title,
                svc_desc,
            ),
            (
                "rebaseline",
                "Update / Reset Baseline",
                "Accepts your current AI setup as the new trusted baseline (plus optional extra folder).",
            ),
            (
                "config",
                "Settings & Log Limits (config.json)",
                "Configure watch speed (0.1-60s), log size (1-10 GB), retention days, webhooks & Bedrock.",
            ),
            (
                "export",
                "Save Logs & Snapshot to Zip File",
                "Packs all logs, alerts, and current AI activity into one .tar.gz file to share.",
            ),
            (
                "demo",
                "Try a Safe Fake Attack (Demo)",
                "Runs a harmless test in /tmp to show how straycat catches a hijacked AI tool & hidden prompt.",
            ),
        ]

        choice = _read_menu_choice(menu_options)
        if choice is None:
            print(c("  Exited straycat.", DIM))
            return 0

        if choice == "watch":
            cmd_watch(args, paths)
            continue

        if choice == "rebaseline":
            _cmd_rebaseline(args, paths)
            if not _wait_return_to_menu():
                return 0
            continue

        if choice == "config":
            cmd_config(args, paths)
            if not _wait_return_to_menu():
                return 0
            continue

        print(c("  Running... (press Esc to cancel)\n", DIM))
        actions = {
            "check": lambda: cmd_check(args, paths),
            "status": lambda: cmd_status(args, paths),
            "diff": lambda: cmd_diff(args, paths),
            "verify-logs": lambda: cmd_verify_logs(args, paths),
            "service": lambda: _cmd_toggle_service(args, paths),
            "export": lambda: cmd_export(args, paths),
            "demo": lambda: cmd_demo(args, paths),
        }
        completed = _run_cancellable(actions[choice])
        if completed:
            if not _wait_return_to_menu():
                return 0


def cmd_demo(_args: argparse.Namespace, _paths: StraycatPaths) -> int:
    from straycat.demo import run_demo

    return run_demo()


def cmd_verify_logs(_args: argparse.Namespace, paths: StraycatPaths) -> int:
    all_ok = True
    for label, log_path in [("OCSF Alerts", paths.events_log), ("Activity Log", paths.activity_log)]:
        res = verify_jsonl_chain(log_path)
        if res.valid:
            print(c(f"  ✓ {label} ({res.total_lines} records): {res.reason} [{log_path}]", GREEN))
        else:
            all_ok = False
            print(c(f"  ✗ {label} TAMPERED: {res.reason} [{log_path}]", RED))
    print()
    return 0 if all_ok else 2


def cmd_diff(_args: argparse.Namespace, paths: StraycatPaths) -> int:
    if not paths.baseline_file.exists():
        print(c(f"  No baseline found at {paths.baseline_file}. Run `straycat init` first.", YELLOW))
        return 1
    baseline = load_baseline(paths.baseline_file)
    diffs = diff_baseline_files(baseline)
    if not diffs:
        print(c("  ✓ No file diffs detected against baseline.\n", GREEN))
        return 0
    for target, text in diffs:
        print(c(f"  === DIFF: {target} ===", CYAN))
        for line in text.splitlines():
            if line.startswith("+") and not line.startswith("+++"):
                print(c(line, GREEN))
            elif line.startswith("-") and not line.startswith("---"):
                print(c(line, RED))
            else:
                print(line)
        print()
    return 2


def cmd_export(args: argparse.Namespace, paths: StraycatPaths) -> int:
    bundle = export_forensic_bundle(paths, output_path=getattr(args, "out", None))
    print(c(f"  ✓ Forensic triage bundle exported -> {bundle}\n", GREEN))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="straycat",
        description="Linux AI & MCP runtime drift monitor with OCSF SIEM telemetry & reboot persistence.",
    )
    parser.add_argument("--version", action="version", version=f"straycat {__version__}")
    parser.add_argument("--no-banner", action="store_true", help="Suppress ASCII banner (for scripts/cron)")
    parser.add_argument("--state-dir", help="Override config/state/log directory")
    parser.add_argument("--path", action="append", help="Additional file or folder to monitor")
    parser.add_argument("--probe-mcp", action="store_true", help="Actively probe MCP servers via JSON-RPC tools/list")
    parser.add_argument("--notify-wall", action="store_true", help="Broadcast CRITICAL alerts via Linux `wall`")
    parser.add_argument("--webhook", help="Send OCSF alerts to Slack/Discord/Splunk/CrowdStrike webhook URL")
    parser.add_argument("--bedrock-judge", action="store_true", help="Send drifted snippets off-host to AWS Bedrock")
    parser.add_argument("--max-log-gb", type=int, default=None, choices=range(1, 11), metavar="1-10", help="Rotate JSONL logs at 1-10 GB (default: 1)")
    parser.add_argument("--retain-days", type=int, default=None, help="Prune rotated .jsonl.gz logs older than N days (default: 14)")
    parser.add_argument("--heartbeat-mins", type=int, default=None, help="Emit sensor heartbeat every N minutes (default: 5)")

    sub = parser.add_subparsers(dest="command")
    sub.add_parser("init", help="Auto-discover AI/MCP workloads and save baseline.json")
    sub.add_parser("check", help="One-shot drift check against baseline")

    p_watch = sub.add_parser("watch", help="Continuously monitor for AI & MCP drift")
    p_watch.add_argument("--interval", type=float, default=None, help="Polling interval in seconds, min 0.1 (default: 1.0)")

    p_install = sub.add_parser("install", help="Install & enable systemd service for persistence across reboots")
    p_install.add_argument("--interval", type=float, default=None, help="Polling interval in seconds, min 0.1 (default: 1.0)")

    sub.add_parser("uninstall", help="Stop and remove the straycat systemd service")
    sub.add_parser("status", help="Show current baseline inventory, OCSF alerts, and audit log count")
    sub.add_parser("config", help="Edit persistent settings in config.json (interval, 1-10 GB logs, alerts)")
    sub.add_parser("verify-logs", help="Verify tamper-evident SHA-256 hash chain on JSONL logs")
    sub.add_parser("diff", help="Show unified terminal diff of drifted MCP configs and Markdown rule files")

    p_export = sub.add_parser("export", help="Export a .tar.gz forensic triage bundle (baseline, logs, live snapshot)")
    p_export.add_argument("--out", help="Output .tar.gz file path")

    sub.add_parser("demo", help="Run a safe local simulation of an MCP rug-pull & invisible Unicode backdoor")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.no_banner:
        print_banner(__version__)

    paths = resolve_paths(args.state_dir)
    _apply_config_to_args(args, load_config(paths.config_file))

    if args.command == "init":
        return cmd_init(args, paths)
    if args.command == "check":
        return cmd_check(args, paths)
    if args.command == "watch":
        return cmd_watch(args, paths)
    if args.command == "install":
        return cmd_install(args, paths)
    if args.command == "uninstall":
        return cmd_uninstall(args, paths)
    if args.command == "status":
        return cmd_status(args, paths)
    if args.command == "config":
        return cmd_config(args, paths)
    if args.command == "verify-logs":
        return cmd_verify_logs(args, paths)
    if args.command == "diff":
        return cmd_diff(args, paths)
    if args.command == "export":
        return cmd_export(args, paths)
    if args.command == "demo":
        return cmd_demo(args, paths)
    return cmd_interactive(args, paths)
