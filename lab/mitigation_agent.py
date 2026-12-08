"""Private lab control plane for temporary, tightly allowlisted Nginx IP blocks."""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import signal
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


STATE = Path(os.getenv("MITIGATION_STATE_FILE", "/state/blocks.json"))
RULES = Path(os.getenv("MITIGATION_RULES_FILE", "/state/blocks.conf"))
TOKEN = os.getenv("NETSENTINEL_MITIGATION_TOKEN", "")
TEST_IPS = {item.strip() for item in os.getenv("MITIGATION_ALLOWED_TEST_IPS", "172.18.254.10").split(",") if item.strip()}
PROTECTED_IPS = {item.strip() for item in os.getenv("MITIGATION_PROTECTED_IPS", "172.18.0.1,172.18.254.1,127.0.0.1").split(",") if item.strip()}
MAX_SECONDS = 1800
NGINX_RELOAD_SIGNAL = getattr(signal, "SIGHUP", signal.SIGTERM)
_lock = threading.RLock()


def canonical_ipv4(value: object) -> str:
    if not isinstance(value, str) or value.strip() != value:
        raise ValueError("Provide a canonical IPv4 address")
    address = ipaddress.ip_address(value)
    if not isinstance(address, ipaddress.IPv4Address) or str(address) != value:
        raise ValueError("Only canonical IPv4 addresses are accepted")
    return value


def eligible_ip(value: object) -> str:
    value = canonical_ipv4(value)
    if value in PROTECTED_IPS:
        raise ValueError("Protected Docker infrastructure address")
    if value not in TEST_IPS:
        raise ValueError("Only the verified lab test-container IP 172.18.254.10 can be blocked")
    return value


def _read() -> dict[str, float]:
    try:
        raw = json.loads(STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}
    now = time.time()
    result: dict[str, float] = {}
    for ip, expiry in raw.items() if isinstance(raw, dict) else ():
        try:
            result[eligible_ip(ip)] = float(expiry)
        except (ValueError, TypeError):
            continue
    return {ip: exp for ip, exp in result.items() if exp > now}


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix="netsentinel-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass


def _render(blocks: dict[str, float]) -> str:
    # eligible_ip is deliberately called again before formatting Nginx syntax.
    return "".join(f"deny {eligible_ip(ip)};\n" for ip in sorted(blocks))


def _apply(blocks: dict[str, float]) -> None:
    """Validate the generated include, reload only Nginx, and roll back on failure."""
    previous_rules = RULES.read_text(encoding="utf-8") if RULES.exists() else ""
    previous_state = STATE.read_text(encoding="utf-8") if STATE.exists() else "{}"
    _atomic_write(RULES, _render(blocks))
    _atomic_write(STATE, json.dumps(blocks, sort_keys=True))
    try:
        subprocess.run(["nginx", "-t"], check=True, capture_output=True, timeout=8)
        # The sidecar shares only the target-proxy PID namespace; no Docker socket or shell.
        os.kill(1, NGINX_RELOAD_SIGNAL)
    except Exception:
        _atomic_write(RULES, previous_rules)
        _atomic_write(STATE, previous_state)
        raise


class Handler(BaseHTTPRequestHandler):
    server_version = "NetSentinelLabControl/1"

    def log_message(self, fmt, *args):
        print("mitigation-control:", fmt % args, flush=True)

    def respond(self, status: int, body: dict):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def authorized(self) -> bool:
        return bool(TOKEN) and hmac.compare_digest(self.headers.get("X-NetSentinel-Control-Token", ""), TOKEN)

    def do_GET(self):
        if urlsplit(self.path).path == "/healthz":
            return self.respond(200, {"status": "ok"})
        if urlsplit(self.path).path == "/blocks" and self.authorized():
            with _lock:
                blocks = _read()
                if blocks != _read_unfiltered():
                    _apply(blocks)
                return self.respond(200, {"blocks": blocks})
        return self.respond(404 if urlsplit(self.path).path != "/blocks" else 401, {"detail": "not found or unauthorized"})

    def do_POST(self):
        if urlsplit(self.path).path != "/blocks":
            return self.respond(404, {"detail": "not found"})
        if not self.authorized():
            return self.respond(401, {"detail": "unauthorized"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 1 <= length <= 4096:
                raise ValueError("Invalid request size")
            body = json.loads(self.rfile.read(length))
            ip = eligible_ip(body.get("ip"))
            duration = int(body.get("duration_seconds", 0))
            if not 1 <= duration <= MAX_SECONDS:
                raise ValueError(f"Duration must be between 1 and {MAX_SECONDS} seconds")
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            return self.respond(422, {"detail": str(exc) or "Invalid source IP or duration"})
        with _lock:
            blocks = _read()
            blocks[ip] = time.time() + duration
            try:
                _apply(blocks)
            except Exception:
                return self.respond(503, {"detail": "Nginx rejected the rule or could not reload it; no success was recorded"})
        return self.respond(200, {"status": "blocked", "ip": ip, "expires_at": blocks[ip]})

    def do_DELETE(self):
        if urlsplit(self.path).path != "/blocks/172.18.254.10":
            return self.respond(404, {"detail": "unknown block"})
        if not self.authorized():
            return self.respond(401, {"detail": "unauthorized"})
        with _lock:
            blocks = _read()
            if "172.18.254.10" not in blocks:
                return self.respond(404, {"detail": "not blocked"})
            blocks.pop("172.18.254.10")
            try:
                _apply(blocks)
            except Exception:
                return self.respond(503, {"detail": "Nginx could not reload the removal; block state is unchanged"})
        return self.respond(200, {"status": "removed", "ip": "172.18.254.10"})


def _read_unfiltered() -> dict[str, float]:
    try:
        data = json.loads(STATE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def _expire_loop():
    while True:
        time.sleep(2)
        with _lock:
            existing = _read_unfiltered()
            current = _read()
            if existing != current:
                try:
                    _apply(current)
                except Exception as exc:
                    print(f"mitigation-control: expiry reload failed: {exc}", flush=True)


if __name__ == "__main__":
    if not TOKEN or len(TOKEN) < 32:
        raise SystemExit("NETSENTINEL_MITIGATION_TOKEN must be at least 32 characters")
    with _lock:
        _apply(_read())
    threading.Thread(target=_expire_loop, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8090), Handler).serve_forever()
