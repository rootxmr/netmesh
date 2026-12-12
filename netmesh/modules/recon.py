import socket, threading, json
from concurrent.futures import ThreadPoolExecutor, as_completed
from . import module


@module("scan")
def mod_scan(args: dict) -> dict:
    """
    Concurrent TCP connect scan over a port range.
    Uses a bounded thread pool (max 256 workers) to avoid OS thread limits.
    """
    host = args.get("host", "")
    if not host:
        return {"status": "err", "out": "scan: 'host' argument required"}
    try:
        start = int(args.get("start", 1))
        end = int(args.get("end", 1024))
    except ValueError:
        return {"status": "err", "out": "scan: 'start' and 'end' must be integers"}
    if start < 1 or end > 65535 or start > end:
        return {"status": "err", "out": "scan: port range must be 1–65535 with start ≤ end"}
    end = min(end, start + 4095)   # hard cap: max 4096 ports per scan

    open_ports = []
    lock = threading.Lock()

    def probe(port: int):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.0)
                if s.connect_ex((host, port)) == 0:
                    with lock:
                        open_ports.append(port)
        except OSError:
            pass

    with ThreadPoolExecutor(max_workers=256) as pool:
        list(pool.map(probe, range(start, end + 1)))

    open_ports.sort()
    body = ", ".join(map(str, open_ports)) if open_ports else "none"
    return {"status": "ok", "out": f"Open ports on {host} ({start}–{end}): {body}"}


@module("dns")
def mod_dns(args: dict) -> dict:
    """
    DNS resolution for a hostname.
    Resolves IPv4 (A), IPv6 (AAAA), and reverse PTR records.
    Args: host (required), type (optional: A / AAAA / PTR / all, default: all)
    """
    host = args.get("host", "")
    if not host:
        return {"status": "err", "out": "dns: 'host' argument required"}
    qtype = args.get("type", "all").upper()
    results = {}

    def resolve_forward(family, label):
        try:
            addrs = socket.getaddrinfo(host, None, family)
            return list({a[4][0] for a in addrs})
        except socket.gaierror as e:
            return f"error: {e}"

    def resolve_ptr(addr):
        try:
            return socket.gethostbyaddr(addr)[0]
        except socket.herror as e:
            return f"error: {e}"

    if qtype in ("A", "ALL"):
        results["A (IPv4)"] = resolve_forward(socket.AF_INET, "A")
    if qtype in ("AAAA", "ALL"):
        results["AAAA (IPv6)"] = resolve_forward(socket.AF_INET6, "AAAA")
    if qtype == "PTR":
        results["PTR"] = resolve_ptr(host)
    elif qtype == "ALL":
        # Attempt reverse lookup on the first IPv4 result if available
        a_results = results.get("A (IPv4)", [])
        if isinstance(a_results, list) and a_results:
            results["PTR"] = resolve_ptr(a_results[0])

    out = json.dumps(results, indent=2)
    return {"status": "ok", "out": f"DNS results for {host}:\n{out}"}


@module("banner")
def mod_banner(args: dict) -> dict:
    """
    Grab the service banner from host:port by connecting and reading the first response.
    Useful for identifying running services (HTTP, FTP, SSH, SMTP, etc.).
    Args: host (required), port (required), timeout (optional, default 5)
    """
    host = args.get("host", "")
    port_str = args.get("port", "")
    if not host or not port_str:
        return {"status": "err", "out": "banner: 'host' and 'port' arguments required"}
    try:
        port = int(port_str)
        timeout = float(args.get("timeout", 5))
    except ValueError:
        return {"status": "err", "out": "banner: 'port' must be an integer"}

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
            # For HTTP, send a minimal GET to trigger a response
            if port in (80, 8080, 8000, 443, 8443):
                s.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            try:
                data = s.recv(1024)
            except socket.timeout:
                data = b""
        banner = data.decode(errors="replace").strip()
        if not banner:
            return {"status": "ok", "out": f"{host}:{port} — connected but no banner received"}
        return {"status": "ok", "out": f"{host}:{port} banner:\n{banner}"}
    except ConnectionRefusedError:
        return {"status": "err", "out": f"{host}:{port} — connection refused (port closed)"}
    except socket.timeout:
        return {"status": "err", "out": f"{host}:{port} — timed out"}
    except OSError as e:
        return {"status": "err", "out": f"{host}:{port} — {e}"}
