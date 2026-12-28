# Open Safe Agent Protocol — Conformance Verifier (`osap-verify`)

Automated **PASS/FAIL** conformance CLI and reusable GitHub Action for **OSAP v1.0, v1.1, v1.2 and v1.3** (Levels 1, 2, and 3) with zero external runtime dependencies.

## Quickstart

```bash
# Verify a local manifest file for Level 2 (Production Propose-Only)
python osap_verify.py manifest sample-manifest.json --level 2

# Verify a live HTTPS agent or sidecar (/.well-known/support-agent.json)
python osap_verify.py endpoint https://agent.example.com --level 2 --json-out report.json

# Verify a live OSAP v1.0 Control Plane (manifest + neutral /osap/v1/ fail-closed auth probes)
python osap_verify.py control-plane https://casezero.io --level 3

# Verify an osap.receipt.v1 Trust Receipt and its SHA-256 tamper-evidence digest
python osap_verify.py receipt path/to/trust-receipt.json

# Verify an answer of osap_permit_status (v1.1)
python osap_verify.py permit path/to/permit-status.json

# Verify a usage report of an agent (v1.2)
python osap_verify.py usage path/to/usage-report.json

# Verify also that a control plane counts a usage record once (v1.2).
# It signs in as one of your agents, and saves one record of a thousandth of a second for it.
OSAP_AGENT_TOKEN=... python osap_verify.py control-plane https://casezero.io --tenant <your tenant>

# Verify an answer of osap_get_operation_status or osap_list_open_operations (v1.3)
python osap_verify.py operation path/to/operation-status.json

# Verify also that a signed-in agent can read the open operations of a case (v1.3).
# This check only reads, but --tenant also runs the usage check above, which saves its one tiny record.
OSAP_AGENT_TOKEN=... python osap_verify.py control-plane https://control-plane.example.com --tenant <your tenant> --case <a case of this agent>
```

## Use as a GitHub Action in Your Agent Repository

```yaml
- name: Verify OSAP Level 2 Compliance
  uses: OpenSafeAgentProtocol/conformance@main
  with:
    manifest: path/to/support-agent.json
    level: "2"
```

## Checks Enforced

* `OSAP-001..008` (Level 1): Spec version, required fields, approved provider (including `webhook_rest`), per-agent OIDC/HMAC/token auth (`per_agent_token`), HTTPS & SSRF/metadata protection, data residency, typed capabilities (zero raw shell), and canonical SHA-256 `manifest_fingerprint` drift check.
* `OSAP-009..011` (Level 2): `zero_direct_write` posture, `<1s` kill-switch compliance (`403 CONTAINED`), explicit least-privilege `allowed_resources` scope.
* `OSAP-012..013` (Level 3): Mid-incident Continuity Capsule BCDR support and Level 3 attestation.
* `OSAP-014a..014d` (`receipt` command): `osap.receipt.v1` schema completeness, SHA-256 tamper-evidence verification, and internal honesty checks across `signed`/`integrity` and `write_path`.
* `OSAP-015` (`permit` command, v1.1): the answer about a permit is complete, does not contradict itself and carries no credentials.
* `OSAP-CP-001..003` (`control-plane` command): Live adversarial unauthenticated probes verifying fail-closed `401`/`403` enforcement across `/actions/propose`, `/leases/acquire`, and `/receipts/{ref}`.
* `OSAP-CP-004..005` (`control-plane` command, v1.1): strangers are refused on both permit addresses. Permits are optional, so `404` passes here.
* `OSAP-016` (`usage` command, v1.2): a usage report is complete, holds no unknown field and never counts tokens without a model. Unknown fields fail, because they could carry a prompt or an answer.
* `OSAP-CP-006a` (`control-plane` command, v1.2): strangers are refused on the usage address. Usage reports are optional, so `404` passes here.
* `OSAP-CP-006b` (`control-plane` command with `--tenant`, v1.2): a usage record that arrives twice counts once. Without a credential this check does not run and is not in the report.
* `OSAP-017` (`operation` command, v1.3): the status of an operation, or a page of them, is complete, keeps its hold while the outcome is open, does not contradict itself and holds no unknown field. Unknown fields fail, because they could carry a secret or raw evidence.
* `OSAP-CP-007a..007c` (`control-plane` command, v1.3): strangers are refused on the three addresses for outcomes. The profile is optional, so `404` and `405` pass here.
* `OSAP-CP-008` (`control-plane` command with `--tenant` and `--case`, v1.3): a signed-in agent gets a page that names the profile, also when nothing is open. Without a case this check does not run and is not in the report.

**What these checks can't show.** From outside, nobody can see whether a control plane keeps a hold through a crash, or sends once when two agents ask at the same moment. Run the [behavior tests](https://github.com/OpenSafeAgentProtocol/specification/blob/main/tests/outcome-v1.3.md) for that. Passing `OSAP-017` and `OSAP-CP-007a` to `OSAP-CP-008` alone is no proof of conformance with `osap.outcome.v1`.

## License

[MITNC-1.0](LICENSE): MIT-style rights for everyone except Anthropic, PBC and its affiliates, as the license defines them. It is source-available and not an OSI-approved open source license. Copies that were released under Apache 2.0 before, such as version 1.3.0 of the SDKs, stay under Apache 2.0.
