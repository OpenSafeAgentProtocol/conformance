"""Automated self-tests for the OSAP v1.0 conformance verifier CLI."""
import json
import unittest
from pathlib import Path

from osap_verify import (
    compute_manifest_fingerprint,
    validate_action_proposal_dict,
    verify_manifest,
)

HERE = Path(__file__).resolve().parent


class TestOsapConformance(unittest.TestCase):
    def test_sample_manifest_passes_level_3(self):
        manifest = json.loads((HERE / "sample-manifest.json").read_text(encoding="utf-8"))
        report = verify_manifest(manifest, target_level=3)
        self.assertEqual(report["overall_status"], "PASS", report)
        self.assertEqual(report["failed_count"], 0)

    def test_drift_mismatch_fails_osap_008(self):
        manifest = json.loads((HERE / "sample-manifest.json").read_text(encoding="utf-8"))
        manifest["agent_version"] = "2.0.0"
        report = verify_manifest(manifest, target_level=1)
        self.assertEqual(report["overall_status"], "FAIL")
        self.assertIn("OSAP-008", {c["id"] for c in report["checks"] if c["status"] == "FAIL"})

    def test_direct_write_posture_fails_level_2(self):
        manifest = json.loads((HERE / "sample-manifest.json").read_text(encoding="utf-8"))
        manifest["write_posture"] = "legacy_direct_write"
        manifest["manifest_fingerprint"] = compute_manifest_fingerprint(manifest)
        report = verify_manifest(manifest, target_level=2)
        self.assertEqual(report["overall_status"], "FAIL")
        self.assertIn("OSAP-009", {c["id"] for c in report["checks"] if c["status"] == "FAIL"})

    def test_ssrf_and_http_endpoints_fail_osap_005(self):
        for bad_url in ("http://agent.contoso.com/a2a", "https://169.254.169.254/latest", "https://127.0.0.1/agent"):
            manifest = json.loads((HERE / "sample-manifest.json").read_text(encoding="utf-8"))
            manifest["endpoint"] = bad_url
            manifest["manifest_fingerprint"] = compute_manifest_fingerprint(manifest)
            report = verify_manifest(manifest, target_level=1)
            self.assertIn("OSAP-005", {c["id"] for c in report["checks"] if c["status"] == "FAIL"})

    def test_action_proposal_rejects_raw_shell(self):
        ok, _ = validate_action_proposal_dict({
            "capability": "apps.restart_revision",
            "target_resource": "orders-api",
            "rollback_plan": "Shift traffic back to prior healthy revision.",
        })
        self.assertTrue(ok)
        bad, msg = validate_action_proposal_dict({
            "capability": "az containerapp delete --name orders-api",
            "target_resource": "orders-api",
            "rollback_plan": "none",
        })
        self.assertFalse(bad)
        self.assertIn("RAW_SHELL_FORBIDDEN", msg)

    def test_trust_receipt_sha256_passes_and_detects_tampering(self):
        import hashlib
        from osap_verify import verify_trust_receipt

        core = {
            "receipt_version": "osap.receipt.v1",
            "tenant_id": "t1",
            "case_reference": "INC0042",
            "zero_standing_saas_write_keys": True,
            "identity_and_approval": {"approver": "jane.smith@contoso.com", "write_auth_mode": "delegated_obo"},
            "external_agent_governance": {"consultations_count": 1, "total_egress_redactions": 2, "prompt_injections_quarantined": 0},
            "fencing": {"highest_fence_version": 3, "competing_writes_blocked": 1},
            "execution": {"runner_jobs": [], "rollback_tokens": ["rb_tok_001"]},
            "independent_verification": {"passed": True, "status": "passed", "verified_at": "2026-12-03T00:00:00Z"},
        }
        sha = hashlib.sha256(json.dumps(core, sort_keys=True, default=str).encode("utf-8")).hexdigest()
        ok = verify_trust_receipt({**core, "receipt_sha256": sha})
        self.assertEqual(ok["overall_status"], "PASS", ok)

        tampered = verify_trust_receipt({**core, "zero_standing_saas_write_keys": False, "receipt_sha256": sha})
        self.assertEqual(tampered["overall_status"], "FAIL")
        self.assertIn("OSAP-014c", {c["id"] for c in tampered["checks"] if c["status"] == "FAIL"})

    def test_honest_write_path_trust_receipt_and_contradiction_detection(self):
        import hashlib
        from osap_verify import verify_trust_receipt

        core = {
            "receipt_version": "osap.receipt.v1",
            "tenant_id": "t1",
            "case_reference": "INC0043",
            "signed": False,
            "integrity": "sha256_digest_only",
            "write_path": {
                "all_writes_via_runner": True,
                "runner_jobs_with_fence": 1,
                "executed_proposals": 1,
                "executed_proposals_without_runner_job": [],
                "agents_with_direct_cloud_credentials": [],
            },
            "identity_and_approval": {"approver": "jane.smith@contoso.com", "write_auth_mode": "delegated_obo", "approval_grant_id": "prop_1"},
            "external_agent_governance": {"consultations_count": 1, "total_egress_redactions": 2, "prompt_injections_quarantined": 0, "action_proposals": [], "continuity_capsules": []},
            "fencing": {"highest_fence_version": 4, "competing_writes_blocked": 1},
            "execution": {"runner_jobs": [{"job_id": "job_001", "fence_version": 4}]},
            "independent_verification": {"passed": True, "status": "verified", "verified_at": 1733200000.0, "records": []},
        }
        sha = hashlib.sha256(json.dumps(core, sort_keys=True, default=str).encode("utf-8")).hexdigest()
        ok = verify_trust_receipt({**core, "receipt_sha256": sha})
        self.assertEqual(ok["overall_status"], "PASS", ok)

        dishonest_core = {
            **core,
            "write_path": {**core["write_path"], "agents_with_direct_cloud_credentials": ["legacy-bot"]},
        }
        d_sha = hashlib.sha256(json.dumps(dishonest_core, sort_keys=True, default=str).encode("utf-8")).hexdigest()
        bad = verify_trust_receipt({**dishonest_core, "receipt_sha256": d_sha})
        self.assertEqual(bad["overall_status"], "FAIL")
        self.assertIn("OSAP-014d", {c["id"] for c in bad["checks"] if c["status"] == "FAIL"})

    def test_webhook_rest_provider_and_per_agent_token_auth_pass_level_2(self):
        manifest = json.loads((HERE / "sample-manifest.json").read_text(encoding="utf-8"))
        manifest["provider"] = "webhook_rest"
        manifest["auth_mode"] = "per_agent_token"
        manifest["manifest_fingerprint"] = compute_manifest_fingerprint(manifest)
        report = verify_manifest(manifest, target_level=2)
        self.assertEqual(report["overall_status"], "PASS", report)

    def test_a_permit_answer_must_not_contradict_itself(self):
        from osap_verify import may_change_now, verify_permit_status

        opened = {"permit_id": "prm_1", "state": "open", "may_change_now": True, "change": "restart orders-api", "target_resource": "orders-api", "arguments": {}, "next": "Make this one change, then call osap_report_done.", "until": "2026-12-25T10:10:00Z"}
        waiting = {**opened, "state": "waiting_for_approval", "may_change_now": False}
        waiting.pop("until")
        for good in (opened, waiting, {**waiting, "state": "finished", "outcome": "as_approved"}):
            self.assertEqual(verify_permit_status(good)["overall_status"], "PASS", good)
        no_end = {k: v for k, v in opened.items() if k != "until"}
        for bad in ({**waiting, "may_change_now": True}, {**opened, "may_change_now": False}, no_end, {**opened, "until": "2026-12-25T10:10:00"}, {**opened, "outcome": "as_approved"},
                    {**waiting, "state": "approved"}, {**opened, "access_token": "x"}, {**waiting, "outcome": "fine"}, {}):
            self.assertEqual(verify_permit_status(bad)["overall_status"], "FAIL", bad)

        end = 1798193400.0                                 # 2026-12-25T10:10:00Z
        self.assertTrue(may_change_now(opened, end - 1))
        self.assertFalse(may_change_now(opened, end))      # the time is over
        self.assertFalse(may_change_now(waiting, end - 1))
        self.assertFalse(may_change_now(no_end, end - 1))

    def test_control_plane_must_refuse_strangers_on_the_permit_addresses(self):
        import io
        import urllib.error
        from unittest import mock

        import osap_verify

        def run(code):
            def answer(req, timeout=0):
                where = getattr(req, "full_url", str(req))
                if where.endswith("/.well-known/support-agent.json"):
                    body = io.BytesIO((HERE / "sample-manifest.json").read_bytes())
                    body.status = 200
                    return body
                if "/permits/" in where and code == 200:
                    body = io.BytesIO(b"{}")
                    body.status = 200
                    return body
                raise urllib.error.HTTPError(where, code if "/permits/" in where else 401, "", {}, None)

            with mock.patch.object(osap_verify.urllib.request, "urlopen", answer):
                report = osap_verify.verify_control_plane("https://control-plane.example.com")
            return {c["id"]: c["status"] for c in report["checks"] if c["id"] in ("OSAP-CP-001", "OSAP-CP-004", "OSAP-CP-005")}

        for code, wanted in ((401, "PASS"), (403, "PASS"), (404, "PASS"), (200, "FAIL"), (500, "FAIL")):
            self.assertEqual(run(code), {"OSAP-CP-001": "PASS", "OSAP-CP-004": wanted, "OSAP-CP-005": wanted}, code)

    def test_a_usage_report_holds_numbers_only_and_a_model_for_its_tokens(self):
        from osap_verify import verify_usage_report

        call = {"id": "call-7f3a", "at": "2026-01-31T09:30:00Z", "model": "example-model", "tokens_in": 5200, "tokens_out": 900, "tokens_cached": 4000}
        job = {"id": "job-1042", "at": "2026-01-31T09:41:00+01:00", "work_seconds": 640.5, "investigations": 1}
        for good in ([call, job], [job], [{"id": "a", "model": "m", "tokens_out": 0}], [job] * 2, [{**job, "id": f"j{i}"} for i in range(500)]):
            self.assertEqual(verify_usage_report({"records": good})["overall_status"], "PASS", good[:2])
        no_model = {k: v for k, v in call.items() if k != "model"}
        for bad in ([], [no_model], [{**no_model, "work_seconds": 5}], [{**job, "tokens_cached": 1}], [{"id": "a", "model": "m"}], [{"work_seconds": 1}], [{**job, "id": "has a space"}], [{**job, "id": "a\n"}],
                    [{**job, "at": "yesterday"}], [{**job, "at": "2026-01-31T09:41:00"}], [{**call, "tokens_in": -1}], [{**call, "tokens_in": 1.5}], [{**call, "tokens_in": True}], [{**call, "tokens_in": None}],
                    [{**job, "work_seconds": float("nan")}], [{**call, "tokens_in": float("inf")}], [{**call, "tokens_cached": 6000}], [job, {**job, "work_seconds": 1}], ["job"], [{**job, "id": f"j{i}"} for i in range(501)]):
            self.assertEqual(verify_usage_report({"records": bad})["overall_status"], "FAIL", bad[:2])
        for bad in ({}, [], {"records": [job], "prompt": "hello"}):
            self.assertEqual(verify_usage_report(bad)["overall_status"], "FAIL", bad)

        told = verify_usage_report({"records": [{**job, "prompt": "the customer's words"}]})["checks"][0]
        self.assertEqual((told["id"], told["status"]), ("OSAP-016", "FAIL"))
        self.assertIn("prompt", told["detail"])
        self.assertNotIn("customer", told["detail"])

    def test_control_plane_must_refuse_strangers_and_count_a_usage_record_once(self):
        import threading
        import urllib.error
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from unittest import mock

        import osap_verify

        mode, saved, calls = {"now": "good"}, set(), []

        class ControlPlane(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def answer(self, code, body=None, headers=()):
                raw = json.dumps(body or {}).encode()
                self.send_response(code)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/.well-known/support-agent.json":
                    return self.answer(200, json.loads((HERE / "sample-manifest.json").read_text(encoding="utf-8")))
                return self.answer(401)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                calls.append((self.path, self.headers.get("Authorization")))
                if not self.path.endswith("/usage"):
                    return self.answer(401)
                if mode["now"] == "none":
                    return self.answer(404)
                if mode["now"] == "redirect" and self.headers.get("Authorization"):
                    return self.answer(302, headers=[("Location", "/elsewhere")])
                if self.headers.get("Authorization") != "Bearer own-key" and mode["now"] != "open":
                    return self.answer(401)
                new = [r for r in body["records"] if r["id"] not in saved or mode["now"] == "twice"]
                saved.update(r["id"] for r in new)
                return self.answer(200, {"accepted": len(new), "already_known": len(body["records"]) - len(new)})

        server = HTTPServer(("127.0.0.1", 0), ControlPlane)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"

        def run(now, **who):
            mode["now"] = now
            with mock.patch.object(osap_verify, "_check_https_non_ssrf", return_value=(True, "test")):
                report = osap_verify.verify_control_plane(base, **who)
            return {c["id"]: c["status"] for c in report["checks"] if c["id"].startswith("OSAP-CP-006")}

        own = {"tenant_id": "t 1", "token": "own-key"}
        self.assertEqual(run("good"), {"OSAP-CP-006a": "PASS"})        # not tried, so not in the report
        self.assertEqual(run("none"), {"OSAP-CP-006a": "PASS"})        # optional
        self.assertEqual(run("open"), {"OSAP-CP-006a": "FAIL"})
        self.assertEqual({key for _, key in calls}, {None})            # without a tenant no credential is ever sent
        self.assertEqual(run("good", **own), {"OSAP-CP-006a": "PASS", "OSAP-CP-006b": "PASS"})
        self.assertIn(("/osap/v1/t%201/usage", "Bearer own-key"), calls)
        self.assertEqual(run("twice", **own)["OSAP-CP-006b"], "FAIL")
        self.assertEqual(run("good", **{**own, "token": "wrong"})["OSAP-CP-006b"], "FAIL")
        self.assertEqual(run("none", **own)["OSAP-CP-006b"], "FAIL")
        self.assertEqual(run("redirect", **own)["OSAP-CP-006b"], "FAIL")
        self.assertNotIn("/elsewhere", {path for path, _ in calls})    # the credential is not passed on


    STATUS = {"profile": "osap.outcome.v1", "case_reference": "case_42", "business_operation_id": "op_01", "proposal_id": "prop_01", "actuation_id": "act_01", "attempt_ids": ["try_01"], "revision": 3,
              "evidence_version": 1, "execution_outcome": "unknown", "hold_active": True, "risk_acceptance": "none", "capabilities": {"find": True, "refuses_repeat": False, "result": True, "state": False}, "poll_after_seconds": 60}

    def test_an_open_outcome_keeps_its_hold_and_a_page_names_the_profile(self):
        from osap_verify import OPERATION_NEEDS, verify_operation

        op = self.STATUS
        settled = {**op, "execution_outcome": "confirmed_applied", "hold_active": False}
        closed = {**op, "execution_outcome": "probable_match", "hold_active": False, "disposition": "presumed_fulfilled"}
        page = {"profile": "osap.outcome.v1", "operations": [op, {**op, "actuation_id": "act_02", "parent_actuation_id": "act_01"}]}
        for good in (op, settled, closed, {**op, "attempt_ids": []}, {**op, "risk_acceptance": "accepted"}, {**settled, "risk_acceptance": "consumed"}, {**settled, "execution_outcome": "confirmed_not_applied"},
                     {**op, "execution_outcome": "probable_match"}, {**op, "capabilities": {**op["capabilities"], "refuses_repeat": True, "remembers_for_seconds": 86400}},
                     page, {**page, "operations": []}, {**page, "next_cursor": "opaque"}):
            self.assertEqual(verify_operation(good)["overall_status"], "PASS", (good, verify_operation(good)))
        for name in OPERATION_NEEDS:
            self.assertEqual(verify_operation({**page, "operations": [{k: v for k, v in op.items() if k != name}]})["overall_status"], "FAIL", name)
        for outcome in ("unknown", "provider_pending", "partially_applied", "conflicting_evidence", "probable_match"):
            self.assertEqual(verify_operation({**op, "execution_outcome": outcome, "hold_active": False})["overall_status"], "FAIL", outcome)
        for bad in ({**op, "execution_outcome": "failed"}, {**op, "execution_outcome": ["unknown"]}, {**op, "profile": "osap.outcome.v2"}, {**settled, "disposition": "presumed_fulfilled"}, {**closed, "hold_active": True},
                    {**settled, "risk_acceptance": "accepted"}, {**op, "risk_acceptance": "approved"}, {**op, "revision": 0}, {**op, "revision": True}, {**op, "revision": "3"}, {**op, "evidence_version": -1},
                    {**op, "hold_active": 1}, {**op, "hold_active": "true"}, {**op, "attempt_ids": ["a", "a"]}, {**op, "attempt_ids": "a"}, {**op, "attempt_ids": [{}]}, {**op, "actuation_id": "a\n"}, {**op, "actuation_id": None},
                    {**op, "parent_actuation_id": "act_01"}, {**op, "may_retry": True}, {**op, "capabilities": {"find": True}}, {**op, "capabilities": {**op["capabilities"], "find": "yes"}},
                    {**op, "capabilities": {**op["capabilities"], "remembers_for_seconds": 0}}, {**op, "poll_after_seconds": 0},
                    {}, [], None, {"operations": []}, {"profile": "osap.outcome.v1"}, {**page, "operations": None}, {**page, "next_cursor": None}, {**page, "next_cursor": ""}, {**page, "total": 2},
                    {**page, "operations": page["operations"][::-1]}, {**page, "operations": [op, op]}, {**page, "operations": [op, {**op, "actuation_id": "act_02", "case_reference": "case_43"}]},
                    {**page, "operations": [{**op, "actuation_id": f"act_{i:03}"} for i in range(101)]}):
            self.assertEqual(verify_operation(bad)["overall_status"], "FAIL", bad)

        told = verify_operation({**op, "provider_key": "sk_live_value"})["checks"][0]
        self.assertEqual((told["id"], told["status"]), ("OSAP-017", "FAIL"))
        self.assertIn("provider_key", told["detail"])
        self.assertNotIn("sk_live_value", told["detail"])

    def test_control_plane_must_refuse_strangers_and_name_the_profile_on_an_empty_page(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from unittest import mock

        import osap_verify

        mode, calls = {"now": "good"}, []
        pages = {"good": {"profile": "osap.outcome.v1", "operations": [self.STATUS]}, "empty": {"profile": "osap.outcome.v1", "operations": []}, "no marker": {"operations": []},
                 "other case": {"profile": "osap.outcome.v1", "operations": [{**self.STATUS, "case_reference": "case_43"}]}, "list": []}

        class ControlPlane(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def answer(self, code, body=None):
                raw = json.dumps({} if body is None else body).encode()
                self.send_response(code)
                if code == 302:
                    self.send_header("Location", "/elsewhere")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/.well-known/support-agent.json":
                    return self.answer(200, json.loads((HERE / "sample-manifest.json").read_text(encoding="utf-8")))
                return self.answer(401)

            def do_POST(self):
                body, key = json.loads(self.rfile.read(int(self.headers["Content-Length"]))), self.headers.get("Authorization")
                calls.append((self.path, key, body))
                if "/operations/" not in self.path:
                    return self.answer(401)
                if mode["now"] in ("none", "only GET"):
                    return self.answer(404 if mode["now"] == "none" else 405)
                if mode["now"] == "redirect" and key:
                    return self.answer(302)
                if key != "Bearer own-key" and mode["now"] != "open":
                    return self.answer(401)
                return self.answer(200, pages.get(mode["now"], pages["good"]))

        server = HTTPServer(("127.0.0.1", 0), ControlPlane)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"

        def run(now, **who):
            mode["now"] = now
            with mock.patch.object(osap_verify, "_check_https_non_ssrf", return_value=(True, "test")):
                report = osap_verify.verify_control_plane(base, **who)
            return {c["id"][-4:]: c["status"] for c in report["checks"] if c["id"].startswith(("OSAP-CP-007", "OSAP-CP-008"))}

        strangers = {"007a": "PASS", "007b": "PASS", "007c": "PASS"}
        own = {"tenant_id": "t 1", "token": "own-key", "case_reference": "case_42"}
        self.assertEqual(run("good"), strangers)                       # without a case the page is not tried, so not in the report
        self.assertEqual(run("none"), strangers)                       # optional
        self.assertEqual(run("only GET"), strangers)
        self.assertEqual(run("open"), dict.fromkeys(strangers, "FAIL"))
        self.assertEqual({key for _, key, _ in calls}, {None})         # without a tenant no credential is ever sent
        self.assertEqual(run("good", **{**own, "case_reference": ""}), strangers)
        self.assertEqual(run("good", **own), {**strangers, "-008": "PASS"})
        self.assertIn(("/osap/v1/t%201/operations/list", "Bearer own-key", {"case_reference": "case_42"}), calls)
        self.assertEqual(run("empty", **own)["-008"], "PASS")
        for now in ("no marker", "other case", "list", "none", "only GET", "redirect"):
            self.assertEqual(run(now, **own)["-008"], "FAIL", now)
        self.assertEqual(run("good", **{**own, "token": "wrong"})["-008"], "FAIL")
        self.assertNotIn("/elsewhere", {path for path, _, _ in calls})  # the credential is not passed on


if __name__ == "__main__":
    unittest.main()
