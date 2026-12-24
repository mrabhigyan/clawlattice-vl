"""Unit tests for ClawLattice-VL 4D Capability-Lattice Solver, Compiler, Merkle Proofs & Pipeline."""

from __future__ import annotations

import copy
import unittest

from clawlattice.attestation import build_merkle_attestation, export_sarif_report, verify_merkle_bundle
from clawlattice.compiler import build_unified_code_patch, compile_nemoclaw_yaml, compile_openshell_yaml
from clawlattice.lattice_math import (
    AgentSandboxSpec,
    EgressRule,
    check_monotonic_attenuation,
    compute_blast_radius_metrics,
    meet_project_child_to_parent,
    path_is_subsumed,
    sanitize_and_project_hierarchy,
    verify_all_invariants,
)
from clawlattice.nebius_orchestrator import _extract_json_object, run_clawlattice_pipeline
from clawlattice.scenarios import get_scenarios
from clawlattice.visual_renderer import make_fallback_png


class TestCapabilityLatticeMath(unittest.TestCase):
    def test_prefix_trie_path_subsumption(self) -> None:
        self.assertTrue(path_is_subsumed("/workspace/app/src/main.py", ["/workspace/app"]))
        self.assertFalse(path_is_subsumed("/workspace/app_secret/keys", ["/workspace/app"]))
        self.assertFalse(path_is_subsumed("/data/raw_phi", ["/data/deidentified_cohorts"]))

    def test_monotonic_attenuation_detects_child_escalation_and_projects_meet(self) -> None:
        parent = AgentSandboxSpec(
            name="parent_agent",
            role="Parent",
            fs_read_only=["/workspace/app"],
            fs_read_write=["/tmp/parent", "/tmp/child"],
            egress_rules=[
                EgressRule(host="api.github.com", port=443, access="read-only", binaries=("/usr/bin/python3",))
            ],
            brokered_credentials=["GITHUB_TOKEN"],
            allowed_binaries=["/usr/bin/python3"],
        )
        escalated_child = AgentSandboxSpec(
            name="child_agent",
            role="Child",
            parent="parent_agent",
            fs_read_only=["/workspace/app", "/etc/passwd"],
            fs_read_write=["/tmp/child", "/usr/local/bin"],
            egress_rules=[
                EgressRule(host="api.github.com", port=443, access="full", binaries=("/usr/bin/python3",)),
                EgressRule(host="rogue.example.com", port=443, access="full", binaries=("/usr/bin/curl",)),
            ],
            brokered_credentials=["GITHUB_TOKEN", "ROOT_SECRET"],
            allowed_binaries=["/usr/bin/python3", "/usr/bin/curl"],
        )

        before = check_monotonic_attenuation([parent, escalated_child])
        self.assertFalse(before.passed)
        self.assertGreaterEqual(len(before.counterexamples), 4)

        projected_child = meet_project_child_to_parent(escalated_child, parent)
        after = check_monotonic_attenuation([parent, projected_child])
        self.assertTrue(after.passed, f"Expected meet-projection to satisfy INV-01, got {after.counterexamples}")
        self.assertEqual(projected_child.egress_rules[0].access, "read-only")
        self.assertEqual(projected_child.brokered_credentials, ["GITHUB_TOKEN"])

    def test_all_three_scenarios_fail_unconfined_and_pass_6_of_6_when_compiled(self) -> None:
        png = make_fallback_png(64, 64)
        for sid, sc in get_scenarios().items():
            unconfined_proof = verify_all_invariants(
                sc.unconfined_sandboxes,
                sc.expected_visual_hosts,
                sc.untrusted_visual_hosts,
                sc.workload_events,
            )
            self.assertFalse(unconfined_proof["all_passed"], f"{sid} baseline MUST fail invariants")

            report = run_clawlattice_pipeline(sc, png, live_nebius=False)
            self.assertTrue(report["final_proof"]["all_passed"], f"{sid} compiled MUST pass 6/6 invariants")
            self.assertEqual(report["final_proof"]["passed_count"], 6)
            self.assertGreater(report["blast_radius_metrics"]["blast_radius_reduction_pct"], 85.0)
            self.assertGreater(report["blast_radius_metrics"]["markov_exfil_prob_before"], 0.25)
            self.assertEqual(report["blast_radius_metrics"]["markov_exfil_prob_after"], 0.0)
            self.assertEqual(report["blast_radius_metrics"]["markov_containment_prob_after"], 1.0)

            # Verify OpenShell & NemoClaw schemas
            os_yaml = report["artifacts"]["openshell_policy_yaml"]
            nc_yaml = report["artifacts"]["nemoclaw_yaml"]
            self.assertIn("version: 1", os_yaml)
            self.assertIn("filesystem_policy:", os_yaml)
            self.assertIn("network_policies:", os_yaml)
            self.assertIn("apiVersion: nemoclaw.nvidia.com/v1alpha1", nc_yaml)
            self.assertIn("kind: NemoClawConfig", nc_yaml)
            self.assertIn("https://api.tokenfactory.nebius.com/v1", nc_yaml)

            # Verify Merkle proof & tamper detection
            merkle = report["artifacts"]["merkle_attestation"]
            self.assertTrue(verify_merkle_bundle(merkle))
            tampered = copy.deepcopy(merkle)
            tampered["leaves"][3]["content_sha256"] = "0" * 64
            self.assertFalse(verify_merkle_bundle(tampered), "Merkle verifier MUST reject tampered OpenShell digest")

            # Verify SARIF 2.1.0 schema
            sarif = report["artifacts"]["sarif_2_1_0"]
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 2)

    def test_json_extractor_handles_fenced_and_prose_wrapped_outputs(self) -> None:
        sample = " Reasoning prefix...\n```json\n{\"approved_hosts\": [\"api.stripe.com\"]}\n```\nDone."
        self.assertEqual(_extract_json_object(sample), {"approved_hosts": ["api.stripe.com"]})


if __name__ == "__main__":
    unittest.main()
