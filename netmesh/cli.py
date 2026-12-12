"""NetMesh — interactive CLI for the network lab harness."""

import sys
import os
import time
import threading
import itertools

# ---------------------------------------------------------------------------
# ANSI colour helpers (no third-party deps)
# ---------------------------------------------------------------------------

def _ansi(code: str) -> str:
    """Return ANSI escape sequence; empty string when output is not a TTY."""
    if not sys.stdout.isatty():
        return ""
    return f"\033[{code}m"

RESET   = _ansi("0")
BOLD    = _ansi("1")
DIM     = _ansi("2")
RED     = _ansi("31")
GREEN   = _ansi("32")
YELLOW  = _ansi("33")
CYAN    = _ansi("36")
WHITE   = _ansi("37")
B_RED   = _ansi("91")
B_GREEN = _ansi("92")
B_CYAN  = _ansi("96")
B_WHITE = _ansi("97")

def ok(msg: str)   -> str: return f"{B_GREEN}✔{RESET} {msg}"
def err(msg: str)  -> str: return f"{B_RED}✘{RESET} {msg}"
def info(msg: str) -> str: return f"{B_CYAN}→{RESET} {msg}"
def warn(msg: str) -> str: return f"{YELLOW}⚠{RESET}  {msg}"

# ---------------------------------------------------------------------------
# Spinner (shown while a module is running)
# ---------------------------------------------------------------------------

class Spinner:
    _FRAMES = ["⠋", "⠙", "⠸", "⠴", "⠦", "⠇"]

    def __init__(self, label: str = "Running"):
        self._label = label
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._spin, daemon=True)

    def _spin(self) -> None:
        for frame in itertools.cycle(self._FRAMES):
            if self._stop.is_set():
                break
            sys.stdout.write(f"\r{CYAN}{frame}{RESET} {self._label}...  ")
            sys.stdout.flush()
            time.sleep(0.1)
        sys.stdout.write("\r" + " " * 40 + "\r")
        sys.stdout.flush()

    def __enter__(self):
        if sys.stdout.isatty():
            self._thread.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=0.5)


# ---------------------------------------------------------------------------
# Module metadata (descriptions + argument specs)
# ---------------------------------------------------------------------------

MODULE_META = {
    "ping": {
        "desc": "Send ICMP echo requests to a host and show round-trip time.",
        "args": [
            ("host",  "Target hostname or IP address", True),
            ("count", "Number of pings to send (default: 4)", False),
        ],
        "examples": ["run ping host=1.1.1.1", "run ping host=google.com count=10"],
    },
    "sysinfo": {
        "desc": "Show information about this machine (OS, Python version, user, hostname).",
        "args": [],
        "examples": ["run sysinfo"],
    },
    "dns": {
        "desc": "Look up DNS records for a hostname (IPv4, IPv6, reverse PTR).",
        "args": [
            ("host", "Hostname or IP to resolve", True),
            ("type", "Record type: A / AAAA / PTR / all (default: all)", False),
        ],
        "examples": ["run dns host=google.com", "run dns host=8.8.8.8 type=PTR"],
    },
    "scan": {
        "desc": "TCP port scan -- finds open ports on a target host.",
        "args": [
            ("host",  "Target hostname or IP address", True),
            ("start", "First port to scan (default: 1)", False),
            ("end",   "Last port to scan (default: 1024, max: start+4095)", False),
        ],
        "examples": ["run scan host=192.168.1.1", "run scan host=192.168.1.1 start=1 end=65535"],
    },
    "banner": {
        "desc": "Connect to a host:port and read the service banner (SSH version, HTTP headers, etc.).",
        "args": [
            ("host",    "Target hostname or IP address", True),
            ("port",    "Port to connect to", True),
            ("timeout", "Connection timeout in seconds (default: 5)", False),
        ],
        "examples": ["run banner host=example.com port=22", "run banner host=192.168.1.1 port=80"],
    },
    "httpflood": {
        "desc": "Rate-limited HTTP GET load test. Use to test your WAF or rate limiter.",
        "args": [
            ("url",      "Target URL (must start with http:// or https://)", True),
            ("rate",     "Requests per second (default: 10)", False),
            ("duration", "How long to run in seconds (default: 30)", False),
            ("profile",  "Preset rate: slow (1/s) / normal (10/s) / aggressive (100/s)", False),
            ("jitter",   "Add random timing variation: 1=yes 0=no (default: 1)", False),
        ],
        "examples": ["run httpflood url=http://localhost:8080 rate=5 duration=20"],
    },
    "slowloris": {
        "desc": "Slow-client connection test. Opens many partial HTTP connections to test server timeouts.",
        "args": [
            ("host",     "Target hostname or IP address", True),
            ("port",     "Target port (default: 80)", False),
            ("sockets",  "Number of connections to open (default: 50)", False),
            ("duration", "How long to run in seconds (default: 60)", False),
            ("interval", "Seconds between keep-alive drips (default: 10)", False),
            ("jitter",   "Add random timing variation: 1=yes 0=no (default: 1)", False),
        ],
        "examples": ["run slowloris host=192.168.1.1 sockets=100 duration=30"],
    },
    "tcpflood": {
        "desc": "Paced TCP connection flood. Tests connection-rate limiting and SYN-cookie config.",
        "args": [
            ("host",     "Target hostname or IP address", True),
            ("port",     "Target port", True),
            ("rate",     "Connections per second (default: 10)", False),
            ("duration", "How long to run in seconds (default: 30)", False),
            ("size",     "Payload size in bytes (default: 512)", False),
            ("jitter",   "Add random timing variation: 1=yes 0=no (default: 1)", False),
        ],
        "examples": ["run tcpflood host=192.168.1.1 port=80 rate=20 duration=10"],
    },
    "udpflood": {
        "desc": "Paced UDP packet flood. Tests UDP rate limiting and stateless firewall rules.",
        "args": [
            ("host",     "Target hostname or IP address", True),
            ("port",     "Target port", True),
            ("rate",     "Packets per second (default: 10)", False),
            ("duration", "How long to run in seconds (default: 30)", False),
            ("size",     "Packet size in bytes (default: 512)", False),
            ("jitter",   "Add random timing variation: 1=yes 0=no (default: 1)", False),
        ],
        "examples": ["run udpflood host=192.168.1.1 port=53 rate=50 duration=10"],
    },
    "synflood": {
        "desc": "SYN flood test. Requires root/admin for raw sockets; falls back to TCP connect flood automatically.",
        "args": [
            ("host",     "Target hostname or IP address", True),
            ("port",     "Target port", True),
            ("rate",     "Packets per second (default: 100)", False),
            ("duration", "How long to run in seconds (default: 30)", False),
            ("spoof",    "Attempt source IP spoofing: 1=yes 0=no (default: 0)", False),
        ],
        "examples": ["run synflood host=192.168.1.1 port=80 rate=50 duration=15"],
    },
    "stop": {
        "desc": "Stop a background task that is currently running.",
        "args": [
            ("target_task", "Task ID to stop (shown when the task was started)", True),
        ],
        "examples": ["run stop target_task=42"],
    },
}

# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

BANNER = (
    f"\n{B_CYAN}{BOLD}"
    "  ███╗   ██╗███████╗████████╗███╗   ███╗███████╗███████╗██╗  ██╗\n"
    "  ████╗  ██║██╔════╝╚══██╔══╝████╗ ████║██╔════╝██╔════╝██║  ██║\n"
    "  ██╔██╗ ██║█████╗     ██║   ██╔████╔██║█████╗  ███████╗███████║\n"
    "  ██║╚██╗██║██╔══╝     ██║   ██║╚██╔╝██║██╔══╝  ╚════██║██╔══██║\n"
    "  ██║ ╚████║███████╗   ██║   ██║ ╚═╝ ██║███████╗███████║██║  ██║\n"
    "  ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝     ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝\n"
    f"{RESET}{DIM}  local network lab harness  ·  authorized use only{RESET}\n"
)

DISCLAIMER = (
    f"{YELLOW}{BOLD}  ⚠  AUTHORIZED USE ONLY{RESET}\n"
    f"{DIM}  Run this tool only against systems you own or have explicit\n"
    f"  written permission to test. Unauthorized network testing is\n"
    f"  illegal in most jurisdictions.{RESET}"
)

# ---------------------------------------------------------------------------
# Help rendering
# ---------------------------------------------------------------------------

def _fmt_help_all() -> str:
    lines = [f"\n{BOLD}Available modules:{RESET}\n"]
    for name, meta in MODULE_META.items():
        req = [a[0] for a in meta["args"] if a[2]]
        opt = [a[0] for a in meta["args"] if not a[2]]
        sig_parts = [f"{CYAN}{name}{RESET}"]
        if req:
            sig_parts.append(f"{B_WHITE}" + "  ".join(f"{a}=..." for a in req) + RESET)
        if opt:
            sig_parts.append(f"{DIM}" + "  ".join(f"[{a}=...]" for a in opt) + RESET)
        lines.append(f"  {'  '.join(sig_parts)}")
        lines.append(f"    {DIM}{meta['desc']}{RESET}\n")
    lines.append(f"{DIM}Type  {RESET}help <module>{DIM}  for detailed usage and examples.{RESET}\n")
    return "\n".join(lines)


def _fmt_help_module(name: str) -> str:
    meta = MODULE_META.get(name)
    if not meta:
        return err(f"Unknown module '{name}'. Type 'help' to list all modules.")
    lines = [
        f"\n{BOLD}{CYAN}{name}{RESET}",
        f"  {meta['desc']}\n",
    ]
    if meta["args"]:
        lines.append(f"  {BOLD}Arguments:{RESET}")
        for aname, adesc, req in meta["args"]:
            req_tag = f" {B_RED}(required){RESET}" if req else f" {DIM}(optional){RESET}"
            lines.append(f"    {CYAN}{aname:<14}{RESET} {adesc}{req_tag}")
        lines.append("")
    if meta["examples"]:
        lines.append(f"  {BOLD}Examples:{RESET}")
        for ex in meta["examples"]:
            lines.append(f"    {DIM}netmesh>{RESET} {GREEN}{ex}{RESET}")
    lines.append("")
    return "\n".join(lines)

# ---------------------------------------------------------------------------
# Module runner
# ---------------------------------------------------------------------------

_task_counter = itertools.count(1)


def run_module(name: str, args: dict, verbose: bool = True) -> dict:
    """Execute a module by name, return its result dict."""
    from netmesh.modules import MODULES

    if name not in MODULES:
        return {"status": "err", "out": f"Unknown module '{name}'. Type 'help' to list modules."}

    task_id = str(next(_task_counter))
    args["task_id"] = task_id

    if verbose:
        print(info(f"Starting {BOLD}{name}{RESET} (task #{task_id})"))

    with Spinner(name):
        try:
            result = MODULES[name](args)
        except Exception as exc:
            result = {"status": "err", "out": f"{type(exc).__name__}: {exc}"}

    return result


def _print_result(result: dict) -> None:
    status = result.get("status", "err")
    out = result.get("out", "")
    if status == "ok":
        print(f"\n{B_GREEN}●{RESET} {BOLD}Result:{RESET}")
    else:
        print(f"\n{B_RED}●{RESET} {BOLD}Error:{RESET}")
    for line in out.splitlines():
        print(f"  {line}")
    print()


# ---------------------------------------------------------------------------
# Command parser (used by both REPL and one-shot CLI)
# ---------------------------------------------------------------------------

def _parse_run(tokens: list) -> tuple:
    """Parse ['scan', 'host=1.1.1.1', 'start=1'] into (module_name, args_dict)."""
    if not tokens:
        return "", {}
    name = tokens[0]
    args = {}
    for token in tokens[1:]:
        k, _, v = token.partition("=")
        args[k.strip()] = v.strip()
    return name, args


# ---------------------------------------------------------------------------
# REPL
# ---------------------------------------------------------------------------

def _repl() -> None:
    print(BANNER)
    print(DISCLAIMER)
    print(
        f"\n{DIM}Type  {RESET}help{DIM}  to list modules  "
        f"·  {RESET}help <module>{DIM}  for usage  "
        f"·  {RESET}exit{DIM}  to quit{RESET}\n"
    )

    while True:
        try:
            raw = input(f"{B_CYAN}netmesh{RESET}{DIM}>{RESET} ").strip()
        except (EOFError, KeyboardInterrupt):
            print(f"\n{DIM}Bye.{RESET}")
            break

        if not raw:
            continue

        tokens = raw.split()
        cmd = tokens[0].lower()

        if cmd in ("exit", "quit", "q"):
            print(f"{DIM}Bye.{RESET}")
            break

        elif cmd in ("help", "modules", "?"):
            if len(tokens) > 1:
                print(_fmt_help_module(tokens[1]))
            else:
                print(_fmt_help_all())

        elif cmd == "clear":
            os.system("cls" if sys.platform == "win32" else "clear")

        elif cmd == "run":
            if len(tokens) < 2:
                print(err("Usage: run <module> [key=value ...]"))
                continue
            name, args = _parse_run(tokens[1:])
            result = run_module(name, args)
            _print_result(result)

        else:
            # Shorthand: user types 'scan host=1.1.1.1' instead of 'run scan host=…'
            name, args = _parse_run(tokens)
            from netmesh.modules import MODULES
            if name in MODULES:
                result = run_module(name, args)
                _print_result(result)
            else:
                print(err(f"Unknown command '{cmd}'. Type 'help' to list available modules."))


# ---------------------------------------------------------------------------
# One-shot CLI entry point
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    from netmesh import __version__

    if argv is None:
        argv = sys.argv[1:]

    # No arguments → interactive REPL
    if not argv:
        _repl()
        return 0

    if argv[0] in ("-h", "--help", "help") and len(argv) == 1:
        print(BANNER)
        print(_fmt_help_all())
        return 0

    if argv[0] in ("-V", "--version"):
        print(f"NetMesh {__version__}")
        return 0

    # 'run <module> [key=value …]'
    if argv[0] == "run" and len(argv) >= 2:
        name, args = _parse_run(argv[1:])
        result = run_module(name, args)
        _print_result(result)
        return 0 if result.get("status") == "ok" else 1

    # Shorthand without 'run' prefix
    name, args = _parse_run(argv)
    from netmesh.modules import MODULES
    if name in MODULES:
        result = run_module(name, args)
        _print_result(result)
        return 0 if result.get("status") == "ok" else 1

    print(err(f"Unknown command '{argv[0]}'. Run with --help for usage."))
    return 1
