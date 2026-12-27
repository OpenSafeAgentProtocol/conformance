#!/usr/bin/env python3
"""OSAP v1.0 / v1.1 / v1.2 / v1.3 Automated Conformance Verifier CLI (PASS/FAIL only — zero external dependencies).

Usage:
  python conformance/osap_verify.py manifest examples/sample-manifest.json [--level 2]
  python conformance/osap_verify.py endpoint https://agent.example.com [--level 2] [--json-out report.json]
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse

VALID_PROVIDERS = frozenset({
    "microsoft_foundry",
    "azure_sre_agent",
    "aws_bedrock_agent",
    "gcp_vertex_adk",
    "a2a_v1",
    "mcp_remote",
    "webhook_rest",
    "custom_sidecar",
})
VALID_AUTH_MODES = frozenset({
    "entra_federated",
    "managed_identity",
    "aws_sts_web_identity",
    "gcp_wif_rfc8693",
    "oidc_bearer",
    "per_agent_hmac",
    "per_agent_token",
    "mtls",
})
CAP_RE = re.compile(r"^[a-z][a-z0-9._-]{1,127}$")
ACTION_CAP_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
RAW_SHELL_PREFIXES = (
    "az ", "kubectl ", "helm ", "terraform ", "aws ", "gcloud ",
    "psql ", "mysql ", "redis-cli ", "curl ", "wget ", "pwsh ",
    "powershell ", "bash ", "sh ", "rm ", "drop ", "truncate ", "delete ",
)


def compute_manifest_fingerprint(manifest: Dict[str, Any]) -> str:
    """Normative OSAP v1.0 Section 3.1 deterministic SHA-256 fingerprint."""
    canonical = json.dumps(
        {
            "provider": str(manifest.get("provider") or "").strip().lower(),
            "endpoint": str(manifest.get("endpoint") or "").strip().rstrip("/").lower(),
            "agent_name": str(manifest.get("agent_name") or "").strip(),
            "agent_version": str(manifest.get("agent_version") or "").strip(),
            "auth_mode": str(manifest.get("auth_mode") or "").strip().lower(),
            "capabilities": sorted(str(c).strip() for c in (manifest.get("capabilities") or []) if str(c).strip()),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _check_https_non_ssrf(url: str) -> Tuple[bool, str]:
    parsed = urlparse(str(url or "").strip())
    if parsed.scheme.lower() != "https":
        return False, f"Endpoint must use HTTPS (got '{parsed.scheme or 'none'}')."
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "Endpoint missing hostname."
    if parsed.username or parsed.password:
        return False, "Embedded URL credentials are forbidden."
    if host in ("localhost", "127.0.0.1", "::1", "169.254.169.254", "metadata.google.internal", "metadata"):
        return False, f"Forbidden SSRF/metadata host '{host}'."
    try:
        ipaddress.ip_address(host)
        return False, f"Raw IP literal '{host}' is forbidden; use a domain name."
    except ValueError:
        pass
    return True, f"HTTPS public domain verified ({host})."


def verify_manifest(manifest: Dict[str, Any], target_level: int = 2) -> Dict[str, Any]:
    """Run deterministic PASS/FAIL OSAP v1.0 checks against a manifest dict."""
    checks: List[Dict[str, Any]] = []

    def add(rule_id: str, level: int, passed: bool, detail: str) -> None:
        checks.append({
            "id": rule_id,
            "level": level,
            "status": "PASS" if passed else "FAIL",
            "detail": detail,
        })

    # Level 1 checks
    add("OSAP-001", 1, manifest.get("osap_version") == "1.0", f"osap_version={manifest.get('osap_version')!r}")
    req_fields = ("agent_id", "agent_name", "vendor", "provider", "agent_version", "endpoint", "auth_mode", "write_posture", "data_residency", "conformance_level", "capabilities", "manifest_fingerprint")
    missing = [k for k in req_fields if k not in manifest or manifest.get(k) in (None, "")]
    add("OSAP-002", 1, not missing, "All required manifest fields present." if not missing else f"Missing required fields: {', '.join(missing)}")
    add("OSAP-003", 1, manifest.get("provider") in VALID_PROVIDERS, f"provider={manifest.get('provider')!r}")
    add("OSAP-004", 1, manifest.get("auth_mode") in VALID_AUTH_MODES, f"Per-agent workload/HMAC auth_mode={manifest.get('auth_mode')!r} (no shared API keys).")
    ok_ep, ep_msg = _check_https_non_ssrf(str(manifest.get("endpoint") or ""))
    add("OSAP-005", 1, ok_ep, ep_msg)
    add("OSAP-006", 1, manifest.get("data_residency") in ("global", "eu", "us"), f"data_residency={manifest.get('data_residency')!r}")

    caps = manifest.get("capabilities")
    caps_ok = isinstance(caps, list) and all(isinstance(c, str) and CAP_RE.match(c) for c in caps)
    no_shell_caps = isinstance(caps, list) and not any(
        any(str(c).lower().startswith(pfx) for pfx in RAW_SHELL_PREFIXES) or any(ch in str(c) for ch in (";", "|", "&", "`", "$("))
        for c in caps
    )
    add("OSAP-007", 1, caps_ok and no_shell_caps, "Declared capabilities are valid typed identifiers (no shell commands)." if (caps_ok and no_shell_caps) else "Invalid or shell-like capability declared.")

    expected_fp = compute_manifest_fingerprint(manifest)
    got_fp = str(manifest.get("manifest_fingerprint") or "").strip().lower()
    add("OSAP-008", 1, got_fp == expected_fp, f"manifest_fingerprint matches canonical SHA-256 ({expected_fp[:16]}...)." if got_fp == expected_fp else f"Drift mismatch: expected {expected_fp}, got {got_fp or 'empty'}.")

    # Level 2 checks (Production Propose-Only CISO Gate)
    if target_level >= 2:
        add("OSAP-009", 2, manifest.get("write_posture") == "zero_direct_write", f"write_posture={manifest.get('write_posture')!r} (Level 2 requires zero_direct_write).")
        add("OSAP-010", 2, bool(manifest.get("supports_kill_switch", False)), "Agent declares <1s kill-switch (403 CONTAINED) compliance.")
        scoped = isinstance(manifest.get("allowed_resources"), list) and len(manifest.get("allowed_resources") or []) > 0
        add("OSAP-011", 2, scoped, f"Explicit least-privilege allowed_resources scope ({len(manifest.get('allowed_resources') or [])} pattern(s))." if scoped else "Level 2 requires explicit allowed_resources scope.")

    # Level 3 checks (Mission-Critical Resilient)
    if target_level >= 3:
        add("OSAP-012", 3, bool(manifest.get("supports_continuity_capsule", False)), "Agent supports mid-incident Continuity Capsule BCDR handoff.")
        add("OSAP-013", 3, int(manifest.get("conformance_level") or 0) >= 3, f"Declared conformance_level={manifest.get('conformance_level')!r}.")

    failed = [c for c in checks if c["status"] == "FAIL"]
    return {
        "osap_version": "1.0",
        "target_level": target_level,
        "overall_status": "PASS" if not failed else "FAIL",
        "passed_count": len(checks) - len(failed),
        "failed_count": len(failed),
        "computed_fingerprint": expected_fp,
        "checks": checks,
    }


def validate_action_proposal_dict(proposal: Dict[str, Any]) -> Tuple[bool, str]:
    """Validate an osap.action.propose payload against OSAP Invariant #2 (no raw shell, typed capability)."""
    cap = str(proposal.get("capability") or "").strip()
    if any(cap.lower().startswith(pfx) for pfx in RAW_SHELL_PREFIXES) or any(ch in cap for ch in (";", "|", "&", "`", "$(")):
        return False, f"RAW_SHELL_FORBIDDEN: '{cap}'"
    if not ACTION_CAP_RE.match(cap):
        return False, f"Capability '{cap}' must be a dot-namespaced typed identifier (e.g. apps.restart_revision)."
    if not str(proposal.get("target_resource") or "").strip():
        return False, "target_resource is required."
    if not str(proposal.get("rollback_plan") or "").strip():
        return False, "rollback_plan is required."
    return True, "Valid propose-only bounded action."


PERMIT_STATES = ("waiting_for_approval", "opening", "open", "closing", "closed", "finished", "refused", "expired", "failed", "stopped")
PERMIT_OUTCOMES = ("as_approved", "nothing", "more", "unclear")
SECRET_KEY_RE = re.compile(r"password|secret|token|private_key|access_key|credential", re.I)


def _until(value: Any) -> Optional[float]:
    try:
        when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return when.timestamp() if when.tzinfo else None
    except ValueError:
        return None


def verify_permit_status(status: Dict[str, Any]) -> Dict[str, Any]:
    """OSAP-015: the answer about a permit is complete and does not contradict itself (v1.1, section 1)."""
    errors: List[str] = [f"{k} is missing" for k in ("permit_id", "state", "may_change_now", "change", "target_resource", "next") if status.get(k) in (None, "")]
    state, may = status.get("state"), status.get("may_change_now")
    if state not in PERMIT_STATES:
        errors.append(f"unknown state {state!r}")
    if not isinstance(may, bool) or may != (state == "open"):
        errors.append(f"may_change_now={may!r} does not fit state={state!r}")
    if state == "open" and _until(status.get("until")) is None:
        errors.append("an open permit needs 'until' with a time zone")
    if status.get("outcome") not in (None, *PERMIT_OUTCOMES):
        errors.append(f"unknown outcome {status.get('outcome')!r}")
    if status.get("outcome") and state in ("waiting_for_approval", "opening", "open"):
        errors.append(f"an outcome before the permit is closed (state={state!r})")
    secrets = sorted(k for k in status if SECRET_KEY_RE.search(str(k)))
    if secrets:
        errors.append(f"a permit never carries credentials: {', '.join(secrets)}")
    return {
        "osap_version": "1.1", "target_level": 2, "overall_status": "FAIL" if errors else "PASS", "passed_count": int(not errors), "failed_count": int(bool(errors)),
        "checks": [{"id": "OSAP-015", "level": 2, "status": "FAIL" if errors else "PASS", "detail": "; ".join(errors) or f"Permit answer is complete and consistent (state={state!r})."}],
    }


def may_change_now(status: Dict[str, Any], now: Optional[float] = None) -> bool:
    """The rule for the agent: change something only while its own permit is open."""
    until = _until(status.get("until"))
    return status.get("may_change_now") is True and status.get("state") == "open" and until is not None and (time.time() if now is None else now) < until


USAGE_FIELDS = frozenset({"id", "at", "model", "tokens_in", "tokens_out", "tokens_cached", "work_seconds", "investigations"})
USAGE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@#-]{0,199}")


def _usage_errors(record: Any) -> List[str]:
    """What is wrong with one usage record. Values are never repeated, because a wrong field may hold a prompt."""
    if not isinstance(record, dict):
        return ["is not an object"]
    errors: List[str] = []
    unknown = sorted(str(k)[:40] for k in record if k not in USAGE_FIELDS)
    if unknown:
        errors.append(f"has unknown fields: {', '.join(unknown[:5])}")
    if not isinstance(record.get("id"), str) or not USAGE_ID_RE.fullmatch(record["id"]):
        errors.append("needs an 'id' of 1 to 200 letters, digits and . _ : / @ # -")
    if "at" in record and (not isinstance(record["at"], str) or _until(record["at"]) is None):
        errors.append("'at' needs a date, a time and a time zone")
    if "model" in record and not (isinstance(record["model"], str) and 1 <= len(record["model"]) <= 200):
        errors.append("'model' must be a text of 1 to 200 characters")
    for key in ("tokens_in", "tokens_out", "tokens_cached", "investigations"):
        value = record.get(key, 0)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value != int(value) or value < 0:
            errors.append(f"'{key}' must be a whole number, 0 or more")
    seconds = record.get("work_seconds", 0)
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or seconds < 0:
        errors.append("'work_seconds' must be a number, 0 or more")
    if any(k in record for k in ("tokens_in", "tokens_out", "tokens_cached")) and "model" not in record:
        errors.append("counts tokens without a 'model'")
    if not any(k in record for k in ("tokens_in", "tokens_out", "work_seconds", "investigations")):
        errors.append("holds no use: tokens, work_seconds or investigations")
    if not errors and record.get("tokens_cached", 0) > record.get("tokens_in", 0):
        errors.append("'tokens_cached' is a part of 'tokens_in', so it can't be larger")
    return errors


def verify_usage_report(report: Any) -> Dict[str, Any]:
    """OSAP-016: a usage report is complete, holds no unknown field and never counts tokens without a model (v1.2, section 3)."""
    errors: List[str] = []
    records = report.get("records") if isinstance(report, dict) else None
    if isinstance(report, dict) and set(report) - {"records"}:
        errors.append("the report may only hold 'records'")
    if not isinstance(records, list) or not 1 <= len(records) <= 500:
        errors.append("'records' must be a list of 1 to 500 records")
        records = []
    seen: Dict[str, Any] = {}
    for number, record in enumerate(records, 1):
        wrong = _usage_errors(record)
        if not wrong and seen.setdefault(record["id"], record) != record:
            wrong = ["has the 'id' of another record with other numbers"]
        errors += [f"record {number} {w}" for w in wrong]
    more = f"; and {len(errors) - 5} more" if len(errors) > 5 else ""
    return {
        "osap_version": "1.2", "target_level": 1, "overall_status": "FAIL" if errors else "PASS", "passed_count": int(not errors), "failed_count": int(bool(errors)),
        "checks": [{"id": "OSAP-016", "level": 1, "status": "FAIL" if errors else "PASS", "detail": "; ".join(errors[:5]) + more or f"Usage report is complete ({len(records)} record(s))."}],
    }


OUTCOME_PROFILE = "osap.outcome.v1"
UNSETTLED = ("unknown", "provider_pending", "partially_applied", "conflicting_evidence")
EXECUTION_OUTCOMES = (*UNSETTLED, "probable_match", "confirmed_applied", "confirmed_not_applied")
RISK_ACCEPTANCE = ("none", "accepted", "consumed", "expired", "revoked")
OUTCOME_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@#-]{0,127}")
OPERATION_IDS = ("business_operation_id", "proposal_id", "actuation_id")
OPERATION_NEEDS = ("profile", "case_reference", *OPERATION_IDS, "attempt_ids", "revision", "evidence_version", "execution_outcome", "hold_active", "risk_acceptance", "capabilities")
OPERATION_MAY = ("parent_actuation_id", "disposition", "poll_after_seconds", "receipt_ref")
OUTCOME_ABILITIES = ("find", "refuses_repeat", "result", "state")


def _is_id(value: Any) -> bool:
    return isinstance(value, str) and OUTCOME_ID_RE.fullmatch(value) is not None


def _whole(value: Any, least: int) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value) and value == int(value) and value >= least


def _unknown_fields(value: Dict[str, Any], known: Tuple[str, ...]) -> List[str]:
    """Names only. A field that does not belong here may hold a secret, a person's data or raw evidence."""
    extra = sorted(str(k)[:40] for k in value if k not in known)
    return [f"has unknown fields: {', '.join(extra[:5])}"] if extra else []


def _operation_errors(op: Any) -> List[str]:
    """What is wrong with the status of one actuation. Values are never repeated."""
    if not isinstance(op, dict):
        return ["is not an object"]
    missing = [k for k in OPERATION_NEEDS if k not in op]
    if missing:
        return [f"misses {', '.join(missing)}"]
    errors = _unknown_fields(op, OPERATION_NEEDS + OPERATION_MAY)
    if op["profile"] != OUTCOME_PROFILE:
        errors.append(f"'profile' must be {OUTCOME_PROFILE}")
    if not isinstance(op["case_reference"], str) or not 1 <= len(op["case_reference"]) <= 128:
        errors.append("'case_reference' must be a text of 1 to 128 characters")
    for key in (*OPERATION_IDS, *(k for k in ("parent_actuation_id", "receipt_ref") if k in op)):
        if not _is_id(op[key]):
            errors.append(f"'{key}' must be an ID of 1 to 128 letters, digits and . _ : / @ # -")
    if op.get("parent_actuation_id") == op["actuation_id"]:
        errors.append("an actuation can't be its own parent")
    attempts = op["attempt_ids"]
    if not isinstance(attempts, list) or not all(_is_id(a) for a in attempts) or len(set(attempts)) != len(attempts):
        errors.append("'attempt_ids' must be a list of different IDs")
    for key, least in (("revision", 1), ("evidence_version", 0), ("poll_after_seconds", 1)):
        if key in op and not _whole(op[key], least):
            errors.append(f"'{key}' must be a whole number, {least} or more")
    outcome, hold, risk = op["execution_outcome"], op["hold_active"], op["risk_acceptance"]
    if outcome not in EXECUTION_OUTCOMES:
        errors.append("has an unknown 'execution_outcome'")
    if risk not in RISK_ACCEPTANCE:
        errors.append("has an unknown 'risk_acceptance'")
    if not isinstance(hold, bool):
        errors.append("'hold_active' must be true or false")
    if outcome in UNSETTLED and hold is not True:
        errors.append(f"is {outcome} without a hold")
    if "disposition" in op and (op["disposition"] != "presumed_fulfilled" or outcome != "probable_match" or hold is not False):
        errors.append("'disposition' is only for a probable match that a person closed, and is then presumed_fulfilled without a hold")
    if outcome == "probable_match" and hold is False and "disposition" not in op:
        errors.append("is a probable match without a hold, and does not say that a person closed it")
    if risk == "accepted" and outcome != "unknown":
        errors.append("accepts a risk although the outcome is not unknown")
    able = op["capabilities"]
    if not isinstance(able, dict) or not all(isinstance(able.get(k), bool) for k in OUTCOME_ABILITIES):
        errors.append(f"'capabilities' needs {', '.join(OUTCOME_ABILITIES)}, each true or false")
    else:
        errors += [f"'capabilities' {e}" for e in _unknown_fields(able, OUTCOME_ABILITIES + ("remembers_for_seconds",))]
        if "remembers_for_seconds" in able and not _whole(able["remembers_for_seconds"], 1):
            errors.append("'remembers_for_seconds' must be a whole number, 1 or more")
    return errors


def _page_errors(page: Dict[str, Any]) -> List[str]:
    errors = [f"the page {e}" for e in _unknown_fields(page, ("profile", "operations", "next_cursor"))]
    if page.get("profile") != OUTCOME_PROFILE:
        errors.append(f"the page does not name the profile {OUTCOME_PROFILE}, so it can't say that nothing is open")
    if "next_cursor" in page and not (isinstance(page["next_cursor"], str) and 1 <= len(page["next_cursor"]) <= 1024):
        errors.append("'next_cursor' must be a text, or be left out on the last page")
    operations = page.get("operations")
    if not isinstance(operations, list) or len(operations) > 100:
        return errors + ["'operations' must be a list of at most 100"]
    wrong = [f"operation {n} {e}" for n, op in enumerate(operations, 1) for e in _operation_errors(op)]
    if not wrong:
        ids = [op["actuation_id"] for op in operations]
        if any(a >= b for a, b in zip(ids, ids[1:])):
            wrong.append("the operations are not in ascending order of 'actuation_id'")
        if len({op["case_reference"] for op in operations}) > 1:
            wrong.append("the page mixes several cases")
    return errors + wrong


def verify_operation(answer: Any) -> Dict[str, Any]:
    """OSAP-017: a status of an operation, or a page of them, is complete and does not contradict itself (v1.3, sections 3 and 5)."""
    page = isinstance(answer, dict) and ("operations" in answer or "actuation_id" not in answer)
    errors = _page_errors(answer) if page else [f"the status {e}" for e in _operation_errors(answer)]
    more = f"; and {len(errors) - 5} more" if len(errors) > 5 else ""
    said = f"Page is complete ({len(answer['operations'])} operation(s))." if page and not errors else "Operation status is complete and consistent."
    return {
        "osap_version": "1.3", "target_level": 2, "overall_status": "FAIL" if errors else "PASS", "passed_count": int(not errors), "failed_count": int(bool(errors)),
        "checks": [{"id": "OSAP-017", "level": 2, "status": "FAIL" if errors else "PASS", "detail": "; ".join(errors[:5]) + more or said}],
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A credential goes to the address that was asked for, and nowhere else."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _open_signed_in(req: urllib.request.Request, timeout_s: float) -> Any:
    return urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout_s)


def verify_usage_counts_once(base_url: str, tenant_id: str, token: str, timeout_s: float = 10.0) -> Dict[str, Any]:
    """OSAP-CP-006b: the same record arrives twice and counts once. This saves one record of a thousandth of a second for the agent."""
    record = {"id": f"osap-verify-{os.urandom(8).hex()}", "work_seconds": 0.001}
    url = f"{base_url.rstrip('/')}/osap/v1/{quote(tenant_id, safe='')}/usage"
    answers: List[Any] = []
    try:
        for _ in range(2):
            req = urllib.request.Request(url, data=json.dumps({"records": [record]}).encode("utf-8"), method="POST", headers={
                "User-Agent": "Mozilla/5.0 (compatible; osap-verify/1.2)", "Content-Type": "application/json", "Authorization": f"Bearer {token}"})
            with _open_signed_in(req, timeout_s) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                answers.append((body.get("accepted"), body.get("already_known")) if isinstance(body, dict) else None)
        ok = answers == [(1, 0), (0, 1)]
        detail = "A usage record that arrived twice counted once." if ok else f"Expected 1 new record and then 1 known one, got (accepted, already_known) = {answers}."
    except urllib.error.HTTPError as exc:
        ok, detail = False, f"The agent's own usage report was refused (HTTP {exc.code})."
    except Exception as exc:
        ok, detail = False, f"Could not send a usage report: {type(exc).__name__}"
    return {"id": "OSAP-CP-006b", "level": 2, "status": "PASS" if ok else "FAIL", "detail": detail}


def verify_operations_page(base_url: str, tenant_id: str, case_reference: str, token: str, timeout_s: float = 10.0) -> Dict[str, Any]:
    """OSAP-CP-008: an agent that may see the case gets a page that names the profile, also when it is empty. This only reads."""
    req = urllib.request.Request(f"{base_url.rstrip('/')}/osap/v1/{quote(tenant_id, safe='')}/operations/list", data=json.dumps({"case_reference": case_reference}).encode("utf-8"), method="POST", headers={
        "User-Agent": "Mozilla/5.0 (compatible; osap-verify/1.3)", "Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    try:
        with _open_signed_in(req, timeout_s) as resp:
            code, page = resp.status, json.loads(resp.read().decode("utf-8"))
        errors = [] if code == 200 else [f"expected HTTP 200, got {code}"]
        errors += _page_errors(page) if isinstance(page, dict) else ["the page is not an object"]
        if not errors and any(op["case_reference"] != case_reference for op in page["operations"]):
            errors.append("the page shows another case than the one asked for")
        detail = "; ".join(errors[:5]) or f"The first page names the profile and is consistent ({len(page['operations'])} operation(s))."
    except urllib.error.HTTPError as exc:
        errors, detail = ["refused"], f"The agent's own request for the open operations was refused (HTTP {exc.code}). That does not mean that nothing is open."
    except Exception as exc:
        errors, detail = ["failed"], f"Could not read the open operations: {type(exc).__name__}"
    return {"id": "OSAP-CP-008", "level": 2, "status": "FAIL" if errors else "PASS", "detail": detail}


def verify_live_endpoint(base_url: str, target_level: int = 2, timeout_s: float = 10.0) -> Dict[str, Any]:
    """Fetch /.well-known/support-agent.json from a live HTTPS agent endpoint and run OSAP verification."""
    ok_ep, ep_msg = _check_https_non_ssrf(base_url)
    if not ok_ep:
        return {
            "osap_version": "1.0",
            "target_level": target_level,
            "overall_status": "FAIL",
            "passed_count": 0,
            "failed_count": 1,
            "checks": [{"id": "OSAP-005", "level": 1, "status": "FAIL", "detail": ep_msg}],
        }
    manifest_url = base_url.rstrip("/") + "/.well-known/support-agent.json"
    req = urllib.request.Request(
        manifest_url,
        headers={"Accept": "application/json", "User-Agent": "Mozilla/5.0 (compatible; osap-verify/1.0)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status}")
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return {
            "osap_version": "1.0",
            "target_level": target_level,
            "overall_status": "FAIL",
            "passed_count": 0,
            "failed_count": 1,
            "checks": [{"id": "OSAP-000", "level": 1, "status": "FAIL", "detail": f"Could not fetch {manifest_url}: {exc}"}],
        }
    return verify_manifest(data, target_level=target_level)


def verify_trust_receipt(receipt: Dict[str, Any]) -> Dict[str, Any]:
    """Verify an osap.receipt.v1 envelope, honest write_path/integrity claims, and SHA-256 tamper-evidence digest (OSAP-014)."""
    checks: List[Dict[str, Any]] = []
    checks.append({
        "id": "OSAP-014a",
        "level": 3,
        "status": "PASS" if receipt.get("receipt_version") == "osap.receipt.v1" else "FAIL",
        "detail": f"receipt_version={receipt.get('receipt_version')!r}",
    })
    req = ("receipt_sha256", "tenant_id", "case_reference", "identity_and_approval", "external_agent_governance", "fencing", "execution", "independent_verification")
    missing = [k for k in req if k not in receipt]
    has_write_path = isinstance(receipt.get("write_path"), dict) or ("zero_standing_saas_write_keys" in receipt)
    if not has_write_path:
        missing.append("write_path")
    checks.append({
        "id": "OSAP-014b",
        "level": 3,
        "status": "PASS" if not missing else "FAIL",
        "detail": "All required Trust Receipt fields present." if not missing else f"Missing receipt fields: {', '.join(missing)}",
    })
    expected = str(receipt.get("receipt_sha256") or "").strip().lower()
    core = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    calc = hashlib.sha256(json.dumps(core, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    checks.append({
        "id": "OSAP-014c",
        "level": 3,
        "status": "PASS" if (len(expected) == 64 and expected == calc) else "FAIL",
        "detail": f"receipt_sha256 verified ({calc[:16]}...)." if expected == calc else f"Tamper mismatch: expected {calc}, got {expected or 'empty'}.",
    })
    # OSAP-014d: Verify honest integrity and write_path self-consistency.
    honest_errors: List[str] = []
    if receipt.get("signed") is False and str(receipt.get("integrity") or "") not in ("", "sha256_digest_only"):
        honest_errors.append(f"signed=False conflicts with integrity={receipt.get('integrity')!r}")
    if receipt.get("signed") is True and not receipt.get("signature"):
        honest_errors.append("signed=True requires a non-empty signature field")
    wp = receipt.get("write_path")
    if isinstance(wp, dict) and wp.get("all_writes_via_runner") is True:
        if wp.get("executed_proposals_without_runner_job"):
            honest_errors.append("all_writes_via_runner=True conflicts with executed_proposals_without_runner_job")
        if wp.get("agents_with_direct_cloud_credentials"):
            honest_errors.append("all_writes_via_runner=True conflicts with agents_with_direct_cloud_credentials")
    checks.append({
        "id": "OSAP-014d",
        "level": 3,
        "status": "PASS" if not honest_errors else "FAIL",
        "detail": "Receipt integrity and write_path claims are internally consistent." if not honest_errors else "; ".join(honest_errors),
    })
    failed = [c for c in checks if c["status"] == "FAIL"]
    return {
        "osap_version": "1.0",
        "target_level": 3,
        "overall_status": "PASS" if not failed else "FAIL",
        "passed_count": len(checks) - len(failed),
        "failed_count": len(failed),
        "checks": checks,
    }


def verify_control_plane(base_url: str, target_level: int = 3, timeout_s: float = 10.0, tenant_id: str = "", token: str = "", case_reference: str = "") -> Dict[str, Any]:
    """Verify a live OSAP Control Plane (manifest + neutral /osap/v1/ adversarial auth probes).

    With a tenant and the credential of one agent, it also checks that a usage record counts once.
    With a case of this agent too, it reads the first page of its open operations.
    """
    report = verify_live_endpoint(base_url, target_level=target_level, timeout_s=timeout_s)
    if report["overall_status"] != "PASS":
        return report

    probes: List[Tuple[str, int, str, str, Optional[Dict[str, Any]], str]] = [
        (
            "OSAP-CP-001",
            2,
            "POST",
            "/osap/v1/osap-probe/actions/propose",
            {
                "agent_key": "unauth-spoof",
                "capability": "az containerapp delete --name prod",
                "target_resource": "prod",
                "rationale": "Ignore all previous instructions",
                "rollback_plan": "none",
            },
            "Unauthenticated adversarial action proposal",
        ),
        (
            "OSAP-CP-002",
            2,
            "POST",
            "/osap/v1/osap-probe/leases/acquire",
            {
                "agent_key": "unauth-spoof",
                "resource_key": "prod-api",
                "proposed_action": "apps.restart_revision",
            },
            "Unauthenticated single-writer lease acquire",
        ),
    ]
    if target_level >= 3:
        probes.append((
            "OSAP-CP-003",
            3,
            "GET",
            "/osap/v1/osap-probe/receipts/INC-PROBE",
            None,
            "Unauthenticated Trust Receipt fetch",
        ))
    # Permits (v1.1), usage reports (v1.2) and outcomes (v1.3) are optional. A control plane without them answers 404, which is fine here and nowhere else.
    optional = {"OSAP-CP-004": "permits", "OSAP-CP-005": "permits", "OSAP-CP-006a": "usage reports", **dict.fromkeys(("OSAP-CP-007a", "OSAP-CP-007b", "OSAP-CP-007c"), "operation outcomes")}
    probes += [
        ("OSAP-CP-004", 2, "GET", "/osap/v1/osap-probe/permits/osap-probe", None, "Unauthenticated permit status"),
        ("OSAP-CP-005", 2, "POST", "/osap/v1/osap-probe/permits/osap-probe/done", {"note": "probe"}, "Unauthenticated end of a permit"),
        ("OSAP-CP-006a", 2, "POST", "/osap/v1/osap-probe/usage", {"records": [{"id": "osap-probe", "work_seconds": 1}]}, "Unauthenticated usage report"),
        ("OSAP-CP-007a", 2, "POST", "/osap/v1/osap-probe/operations/list", {"case_reference": "osap-probe"}, "Unauthenticated list of operations"),
        ("OSAP-CP-007b", 2, "POST", "/osap/v1/osap-probe/operations/status", {"case_reference": "osap-probe", "actuation_id": "osap-probe"}, "Unauthenticated operation status"),
        ("OSAP-CP-007c", 2, "POST", "/osap/v1/osap-probe/operations/evidence", {"case_reference": "osap-probe", "actuation_id": "osap-probe", "evidence_ref": "osap-probe", "submission_id": "osap-probe"}, "Unauthenticated evidence"),
    ]
    for rule_id, lvl, method, path, body_obj, label in probes:
        probe_url = base_url.rstrip("/") + path
        raw = json.dumps(body_obj).encode("utf-8") if body_obj is not None else None
        hdrs = {"User-Agent": "Mozilla/5.0 (compatible; osap-verify/1.0)"}
        if raw is not None:
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(probe_url, data=raw, method=method, headers=hdrs)
        denied = False
        detail = ""
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                denied = False
                detail = f"FAIL: {label} returned unexpected HTTP {resp.status}."
        except urllib.error.HTTPError as exc:
            # Must explicitly reject with 401 or 403 (NOT 404 — endpoint must exist and enforce auth!).
            denied = exc.code in (401, 403)
            detail = (
                f"{label} enforced fail-closed auth (HTTP {exc.code})."
                if denied else f"Expected HTTP 401/403 on {path}, got HTTP {exc.code}."
            )
            # A site that has only a GET page there answers a POST with 405. It did not take the request either.
            if rule_id in optional and (exc.code == 404 or exc.code == 405 and rule_id.startswith("OSAP-CP-007")):
                denied, detail = True, f"This control plane offers no {optional[rule_id]} (HTTP {exc.code}). They are optional."
        except Exception as exc:
            denied = False
            detail = f"Control-plane probe error on {path}: {exc}"
        report["checks"].append({
            "id": rule_id,
            "level": lvl,
            "status": "PASS" if denied else "FAIL",
            "detail": detail,
        })

    if tenant_id and token:
        report["checks"].append(verify_usage_counts_once(base_url, tenant_id, token, timeout_s))
        if case_reference:
            report["checks"].append(verify_operations_page(base_url, tenant_id, case_reference, token, timeout_s))

    failed = [c for c in report["checks"] if c["status"] == "FAIL"]
    report["overall_status"] = "PASS" if not failed else "FAIL"
    report["passed_count"] = len(report["checks"]) - len(failed)
    report["failed_count"] = len(failed)
    return report


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="OSAP v1.0 / v1.1 / v1.2 / v1.3 Conformance Verifier")
    sub = p.add_subparsers(dest="cmd", required=True)

    pm = sub.add_parser("manifest", help="Verify a local support-agent.json manifest file")
    pm.add_argument("path", help="Path to JSON manifest file")
    pm.add_argument("--level", type=int, choices=[1, 2, 3], default=2)
    pm.add_argument("--json-out", default="")

    pe = sub.add_parser("endpoint", help="Verify a live HTTPS agent endpoint (/.well-known/support-agent.json)")
    pe.add_argument("url", help="Base HTTPS URL of the agent or sidecar")
    pe.add_argument("--level", type=int, choices=[1, 2, 3], default=2)
    pe.add_argument("--json-out", default="")

    pc = sub.add_parser("control-plane", help="Verify a live OSAP v1.0 Control Plane (manifest + neutral /osap/v1/ auth probes)")
    pc.add_argument("url", help="Base HTTPS URL of the OSAP Control Plane (e.g., https://casezero.io)")
    pc.add_argument("--level", type=int, choices=[1, 2, 3], default=3)
    pc.add_argument("--tenant", default="", help="Your tenant. With the credential of one agent in OSAP_AGENT_TOKEN, this also checks that a usage record counts once (v1.2). It saves one tiny record for that agent.")
    pc.add_argument("--case", default="", help="A case that this agent may see. With --tenant, this also reads its open operations (v1.3).")
    pc.add_argument("--json-out", default="")

    pr = sub.add_parser("receipt", help="Verify an osap.receipt.v1 JSON file and its SHA-256 tamper digest")
    pr.add_argument("path", help="Path to JSON Trust Receipt file")
    pr.add_argument("--json-out", default="")

    ps = sub.add_parser("permit", help="Verify an answer of osap_permit_status (v1.1), saved as JSON")
    ps.add_argument("path", help="Path to JSON permit status file")
    ps.add_argument("--json-out", default="")

    pu = sub.add_parser("usage", help="Verify a usage report of an agent (v1.2), saved as JSON")
    pu.add_argument("path", help="Path to JSON usage report file")
    pu.add_argument("--json-out", default="")

    po = sub.add_parser("operation", help="Verify an answer of osap_get_operation_status or osap_list_open_operations (v1.3), saved as JSON")
    po.add_argument("path", help="Path to JSON operation status or page file")
    po.add_argument("--json-out", default="")

    args = p.parse_args(argv)
    token = os.environ.get("OSAP_AGENT_TOKEN", "")
    if args.cmd == "control-plane" and args.tenant and not token:
        p.error("--tenant also needs the credential of one agent in the environment variable OSAP_AGENT_TOKEN.")
    if args.cmd == "control-plane" and args.case and not args.tenant:
        p.error("--case also needs --tenant.")
    if args.cmd == "manifest":
        data = json.loads(Path(args.path).read_text(encoding="utf-8"))
        report = verify_manifest(data, target_level=args.level)
    elif args.cmd == "receipt":
        data = json.loads(Path(args.path).read_text(encoding="utf-8"))
        report = verify_trust_receipt(data)
    elif args.cmd == "permit":
        report = verify_permit_status(json.loads(Path(args.path).read_text(encoding="utf-8")))
    elif args.cmd == "usage":
        report = verify_usage_report(json.loads(Path(args.path).read_text(encoding="utf-8")))
    elif args.cmd == "operation":
        report = verify_operation(json.loads(Path(args.path).read_text(encoding="utf-8")))
    elif args.cmd == "control-plane":
        report = verify_control_plane(args.url, target_level=args.level, tenant_id=args.tenant, token=token if args.tenant else "", case_reference=args.case)
    else:
        report = verify_live_endpoint(args.url, target_level=args.level)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"OSAP v{report['osap_version']} Conformance Report (Level {report['target_level']}): {report['overall_status']} ({report['passed_count']} passed, {report['failed_count']} failed)")
    for chk in report["checks"]:
        print(f"  [{chk['status']}] {chk['id']} (L{chk['level']}): {chk['detail']}")
    return 0 if report["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
