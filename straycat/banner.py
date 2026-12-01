"""Compact pixel straycat logo, cute ginger patrol loaf cat, and adaptive terminal styling."""

from __future__ import annotations

import os
import sys

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
UNDERLINE = "\033[4m"
REVERSE = "\033[7m"

# Mid-tone colors with strong contrast on both dark and light terminals
GINGER = "\033[38;5;208m"
TEAL = "\033[38;5;37m"
GREEN = "\033[38;5;34m"
AMBER = "\033[38;5;172m"
RED = "\033[38;5;160m"
CRIT_BG = "\033[48;5;160m\033[97m\033[1m"

# Semantic aliases used across CLI
CYAN = TEAL + BOLD
YELLOW = AMBER + BOLD
MAGENTA = GINGER + BOLD


def supports_style() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def c(text: str, style: str) -> str:
    if not supports_style() or not style:
        return text
    return f"{style}{text}{RESET}"


def print_banner(version: str = "0.1.0") -> None:
    colored = supports_style()
    W = BOLD if colored else ""
    D = DIM if colored else ""
    T = f"{TEAL}{BOLD}" if colored else ""
    G = f"{GINGER}{BOLD}" if colored else ""
    Z = RESET if colored else ""

    print()
    print(f"  {W}▄▀▀ ▀█▀ █▀▄ ▄▀▄ █ █ ▄▀▀ ▄▀▄ ▀█▀{Z}   {T}v{version}{Z}")
    print(f"  {W}▀▀▄  █  █▀▄ █▀█  █  █   █▀█  █ {Z}   {D}Linux AI & MCP Runtime Drift Monitor{Z}")
    print(f"  {W}▀▀   ▀  ▀ ▀ ▀ ▀  ▀  ▀▀▀ ▀ ▀  ▀ {Z}   {D}Watchdog · OCSF SIEM · Tamper-Evident Logs{Z}")
    print()
    print(f"     {G}_     /\\_/\\{Z}")
    print(f"    {G}( \\___/  o.o){Z}  {D}~{Z}")
    print(f"    {G}(           ){Z}")
    print(f"     {G}\\__u___u__/{Z}")
    print()


def severity_badge(severity: str) -> str:
    sev = severity.upper()
    if sev == "CRITICAL":
        return c(f" {sev} ", CRIT_BG)
    if sev == "HIGH":
        return c(f"[{sev}]", RED + BOLD)
    if sev == "MEDIUM":
        return c(f"[{sev}]", GINGER + BOLD)
    return c(f"[{sev}]", TEAL)
