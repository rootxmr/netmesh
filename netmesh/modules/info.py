import os, sys, socket, subprocess, json, threading
from . import module
from ..core.tasks import signal_stop


@module("ping")
def mod_ping(args: dict) -> dict:
    """Send ICMP echo requests to a host using the system ping command."""
    host = args.get("host", "")
    if not host:
        return {"status": "err", "out": "ping: 'host' argument required (e.g. host=1.1.1.1)"}
    count = str(int(args.get("count", 4)))
    try:
        if sys.platform == "win32":
            cmd = ["ping", "-n", count, host]
        else:
            cmd = ["ping", "-c", count, host]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        output = result.stdout or result.stderr or "(no output)"
        status = "ok" if result.returncode == 0 else "err"
        return {"status": status, "out": output.strip()}
    except FileNotFoundError:
        return {"status": "err", "out": "ping: system 'ping' command not found"}
    except subprocess.TimeoutExpired:
        return {"status": "err", "out": f"ping: timed out waiting for response from {host}"}
    except Exception as e:
        return {"status": "err", "out": f"ping: {e}"}


@module("sysinfo")
def mod_sysinfo(args: dict) -> dict:
    """Collect basic system information: OS, Python version, user, hostname, cwd."""
    info = {
        "platform": sys.platform,
        "python": sys.version.split()[0],
        "user": os.environ.get("USER") or os.environ.get("USERNAME", "?"),
        "cwd": os.getcwd(),
        "host": socket.gethostname(),
    }
    return {"status": "ok", "out": json.dumps(info, indent=2)}


@module("stop")
def mod_stop(args: dict) -> dict:
    """Stop a running background task by its task ID."""
    target = args.get("target_task", "")
    if not target:
        return {"status": "err", "out": "stop: 'target_task' argument required"}
    if signal_stop(target):
        return {"status": "ok", "out": f"Stop signal sent to task {target}"}
    return {"status": "err", "out": f"No running task found with ID {target}"}
