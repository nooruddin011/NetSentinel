from __future__ import annotations

import ipaddress
import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.api.deps import client_ip, get_ctx, require
from app.models.attacks import ATTACKS, SEVERITY_ORDER
from app.schemas.api import MitigateRequest, StatusUpdate
from app.services.recommendation import PLAYBOOKS, apply_mitigation
from app.services.lab_mitigation import EnforcementError, add_temporary_block, enforcement_readiness, remove_temporary_block

LAB_SOURCE_BLOCK_SOLUTIONS = {"ddos_block", "sqli_block", "bf_block", "scan_block", "trav_block"}

router = APIRouter(prefix="/api", tags=["alerts"])


@router.get("/alerts")
def list_alerts(status: Optional[str] = None, severity: Optional[str] = Query(default=None), attack_type: Optional[str] = None,
                q: Optional[str] = Query(default=None, max_length=64), hours: Optional[int] = Query(default=None, ge=1, le=24 * 90),
                sort: str = Query(default="time", pattern="^(time|risk|count)$"), scope: str = Query(default="all", pattern="^(all|live|demo|upload)$"),
                limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
                user=Depends(require("viewer")), ctx=Depends(get_ctx)):
    if severity and severity not in SEVERITY_ORDER:
        raise HTTPException(422, "invalid severity")
    if attack_type and attack_type not in ATTACKS:
        raise HTTPException(422, "invalid attack_type")
    since = time.time() - hours * 3600 if hours else None
    rows, total = ctx.repo.list_alerts(status, severity, attack_type, q, since, sort, limit, offset, scope)
    return dict(alerts=rows, total=total, limit=limit, offset=offset)


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int, user=Depends(require("viewer")), ctx=Depends(get_ctx)):
    a = ctx.repo.get_alert(alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    if a["explanation"] is None and a.get("origin") != "connector" and a.get("event") and a["event"].get("features"):
        a["explanation"] = ctx.pipeline.explain(a["event"]["features"], a["attack_type"])  # computed on demand
        ctx.repo.set_alert_explanation(alert_id, a["explanation"])
    return a


@router.patch("/alerts/{alert_id}")
def update_status(alert_id: int, body: StatusUpdate, request: Request, user=Depends(require("analyst")), ctx=Depends(get_ctx)):
    if not ctx.repo.update_alert_status(alert_id, body.status, user["username"]):
        raise HTTPException(404, "Alert not found")
    ctx.repo.audit(user["username"], "alert.status", str(alert_id), body.status, client_ip(request))
    return dict(status="ok", alert_status=body.status)


@router.get("/alerts/{alert_id}/recommendations")
def alert_recommendations(alert_id: int, user=Depends(require("viewer")), ctx=Depends(get_ctx)):
    a = ctx.repo.get_alert(alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    result = ctx.recommender.for_attack(a["attack_type"])
    result["enforcement"] = enforcement_readiness(a, ctx.settings)
    for option in result.get("mitigation_options", []):
        option["lab_supported"] = option["id"] in LAB_SOURCE_BLOCK_SOLUTIONS
    return result


@router.get("/recommendations/{attack_type}")
def recommendations(attack_type: str, user=Depends(require("viewer")), ctx=Depends(get_ctx)):
    if attack_type not in ATTACKS:
        raise HTTPException(404, "Unknown attack type")
    return ctx.recommender.for_attack(attack_type)


@router.post("/alerts/{alert_id}/mitigate")
def mitigate(alert_id: int, body: MitigateRequest, request: Request, user=Depends(require("analyst")), ctx=Depends(get_ctx)):
    a = ctx.repo.get_alert(alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    options = PLAYBOOKS.get(a["attack_type"], PLAYBOOKS["Zero-Day"])
    option = next((item for item in options if item["id"] == body.solution_id), None)
    if option is None:
        raise HTTPException(422, "Unknown solution for this attack type")
    if ctx.settings.mitigation_mode == "lab" and body.solution_id in LAB_SOURCE_BLOCK_SOLUTIONS:
        readiness = enforcement_readiness(a, ctx.settings)
        if not readiness["eligible"]:
            raise HTTPException(409, readiness["reason"])
        ip = a["src_ip"]
        duration = body.duration_seconds or ctx.settings.mitigation_duration_seconds
        expiry = time.time() + duration
        details = dict(kind=option["kind"], mode="lab", target=readiness["target"], source_ip=ip,
                       duration_seconds=duration, expires_at=expiry)
        rule = f"deny {ip};"
        mid = ctx.repo.add_mitigation(alert_id, body.solution_id, option["title"], rule, user["username"],
                                      {**details, "state": "applying"}, status="applying")
        try:
            applied = add_temporary_block(ctx.settings, ip, duration)
        except EnforcementError as exc:
            ctx.repo.update_mitigation_status(mid, "failed", {**details, "state": "failed", "failure_reason": str(exc)[:300]})
            ctx.repo.audit(user["username"], "mitigation.failed", str(alert_id), str(exc), client_ip(request))
            raise HTTPException(503, f"Real block was not applied: {exc}")
        details["expires_at"] = applied.get("expires_at", expiry)
        ctx.repo.update_mitigation_status(mid, "enforced", {**details, "state": "active"})
        ctx.repo.block_ip(ip, f"{option['title']} via lab Nginx (expires {int(details['expires_at'])})", alert_id, user["username"])
        ctx.repo.update_alert_status(alert_id, "mitigated", user["username"])
        ctx.repo.audit(user["username"], "mitigation.enforced", str(alert_id),
                       f"{ip} blocked at {readiness['target']} for {duration}s", client_ip(request))
        return dict(mitigation_id=mid, solution_id=body.solution_id, title=option["title"], rule_text=rule,
                    simulated=False, enforced=True, enforcement_mode="lab", blocked_ip=ip,
                    duration_seconds=duration, expires_at=details["expires_at"],
                    message=f"Nginx at {readiness['target']} is blocking {ip} until the temporary rule expires.")
    try:
        res = apply_mitigation(ctx.repo, a, body.solution_id, user["username"])
    except KeyError:
        raise HTTPException(422, "Unknown solution for this attack type")
    ctx.repo.audit(user["username"], "mitigation.simulate", str(alert_id), body.solution_id, client_ip(request))
    return res


@router.get("/mitigations")
def mitigations(user=Depends(require("viewer")), ctx=Depends(get_ctx)):
    mitigation_rows = ctx.repo.list_mitigations()
    now = time.time()
    active_by_ip = {}
    expired_ips = set()
    for item in mitigation_rows:
        details = item.get("details") or {}
        if item["status"] == "enforced" and details.get("mode") == "lab" and details.get("expires_at"):
            ip = details.get("source_ip")
            if details["expires_at"] <= now:
                ctx.repo.update_mitigation_status(item["id"], "expired", {**details, "state": "expired"})
                if ip:
                    expired_ips.add(ip)
                item["status"] = "expired"
            elif ip:
                active_by_ip[ip] = details
    for ip in expired_ips - set(active_by_ip):
        ctx.repo.unblock_ip(ip)
    blocklist_rows = ctx.repo.list_blocklist()
    for item in blocklist_rows:
        details = active_by_ip.get(item["ip"])
        item["enforced"] = bool(details)
        item["expires_at"] = details.get("expires_at") if details else None
    return dict(mode=ctx.settings.mitigation_mode, target="Docker lab Nginx (DVWA)",
                mitigations=mitigation_rows, blocklist=blocklist_rows)


@router.delete("/blocklist/{ip}")
def unblock(ip: str, request: Request, user=Depends(require("admin")), ctx=Depends(get_ctx)):
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        raise HTTPException(422, "Invalid IP")
    if ctx.settings.mitigation_mode == "lab" and ip in ctx.settings.mitigation_allowed_test_ips:
        try:
            remove_temporary_block(ctx.settings, ip)
        except EnforcementError as exc:
            raise HTTPException(503, f"Nginx could not remove the block: {exc}")
    if not ctx.repo.unblock_ip(ip):
        raise HTTPException(404, "IP not on blocklist")
    ctx.repo.audit(user["username"], "blocklist.remove", ip, "Removed from lab Nginx where applicable", client_ip(request))
    return dict(status="ok")
