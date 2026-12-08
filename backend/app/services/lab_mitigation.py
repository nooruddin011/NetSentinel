"""Guardrails and private HTTP client for the Docker-lab Nginx enforcement target."""
from __future__ import annotations

import ipaddress
import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from app.services.connectors.webevent import is_pseudonymised


class EnforcementError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


def enforcement_readiness(alert: dict, settings) -> dict:
    """Explain whether this alert has a verified source eligible for the isolated lab target."""
    if settings.mitigation_mode != "lab":
        return dict(enabled=False, eligible=False, mode="simulation", target="Docker lab Nginx (DVWA)",
                    duration_seconds=settings.mitigation_duration_seconds,
                    reason="Real Nginx blocking is disabled. Set MITIGATION_MODE=lab to enable guarded lab blocks.")
    if alert.get("origin") != "connector" or alert.get("source_kind") != "web_access_log":
        return dict(enabled=True, eligible=False, mode="lab", target="Docker lab Nginx (DVWA)",
                    duration_seconds=settings.mitigation_duration_seconds,
                    reason="Only alerts from the live Nginx access-log collector can be enforced.")
    if alert.get("source_name") != settings.bootstrap_source_name:
        return dict(enabled=True, eligible=False, mode="lab", target="Docker lab Nginx (DVWA)",
                    duration_seconds=settings.mitigation_duration_seconds,
                    reason="This alert is not from the configured DVWA lab source.")
    event = alert.get("event") or {}
    if event.get("origin") != "connector" or not alert.get("source_id") or event.get("source_id") != alert.get("source_id"):
        return dict(enabled=True, eligible=False, mode="lab", target="Docker lab Nginx (DVWA)",
                    duration_seconds=settings.mitigation_duration_seconds,
                    reason="The alert's collector source could not be verified.")
    ip = alert.get("src_ip")
    if not isinstance(ip, str) or event.get("src_ip") != ip:
        return dict(enabled=True, eligible=False, mode="lab", target="Docker lab Nginx (DVWA)",
                    duration_seconds=settings.mitigation_duration_seconds,
                    reason="The alert source address does not match the original Nginx-observed event.")
    if is_pseudonymised(ip):
        return dict(enabled=True, eligible=False, mode="lab", target="Docker lab Nginx (DVWA)",
                    duration_seconds=settings.mitigation_duration_seconds,
                    reason="This is a pseudonymized address; its real source cannot be enforced safely.")
    try:
        canonical = str(ipaddress.ip_address(ip))
    except ValueError:
        canonical = ""
    if not canonical or canonical != ip or not isinstance(ipaddress.ip_address(canonical), ipaddress.IPv4Address):
        return dict(enabled=True, eligible=False, mode="lab", target="Docker lab Nginx (DVWA)",
                    duration_seconds=settings.mitigation_duration_seconds,
                    reason="The source address is invalid or not a canonical IPv4 address.")
    if ip in settings.mitigation_protected_ips:
        return dict(enabled=True, eligible=False, mode="lab", target="Docker lab Nginx (DVWA)",
                    duration_seconds=settings.mitigation_duration_seconds,
                    reason=f"{ip} is protected Docker infrastructure and can never be blocked.")
    if ip not in settings.mitigation_allowed_test_ips:
        return dict(enabled=True, eligible=False, mode="lab", target="Docker lab Nginx (DVWA)",
                    duration_seconds=settings.mitigation_duration_seconds,
                    reason="Only the distinct, verified lab test-container IP is eligible for blocking.")
    return dict(enabled=True, eligible=True, mode="lab", target="Docker lab Nginx (DVWA)",
                duration_seconds=settings.mitigation_duration_seconds,
                reason="Nginx observed this exact address from the configured lab collector.")


def _call(settings, method: str, path: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = Request(f"{settings.mitigation_agent_url}{path}", data=data, method=method,
                      headers={"X-NetSentinel-Control-Token": settings.mitigation_agent_token,
                               "Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=4) as response:
            raw = response.read(8192)
            return json.loads(raw or b"{}")
    except HTTPError as exc:
        try:
            detail = json.loads(exc.read(8192) or b"{}").get("detail", "")
        except Exception:
            detail = ""
        if method == "DELETE" and exc.code == 404:
            return {"status": "not_found"}
        raise EnforcementError(detail or f"Nginx enforcement service returned HTTP {exc.code}", exc.code) from exc
    except (URLError, TimeoutError, OSError, ValueError) as exc:
        raise EnforcementError("Private Nginx enforcement service is unavailable; the alert was not marked mitigated") from exc


def add_temporary_block(settings, ip: str, duration_seconds: int) -> dict:
    return _call(settings, "POST", "/blocks", {"ip": ip, "duration_seconds": duration_seconds})


def remove_temporary_block(settings, ip: str) -> dict:
    return _call(settings, "DELETE", f"/blocks/{ip}")
