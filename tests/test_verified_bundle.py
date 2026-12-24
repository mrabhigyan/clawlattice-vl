"""Automated integrity test for the recorded live Nebius Token Factory bundle."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from clawlattice.attestation import verify_merkle_bundle

REPO_ROOT = Path(__file__).resolve().parent.parent
BUNDLE_PATH = REPO_ROOT / "docs" / "data" / "verified_runs.json"


class TestVerifiedNebiusBundle(unittest.TestCase):
    def test_bundle_has_live_dual_nemotron_telemetry_and_valid_merkle_proofs(self) -> None:
        self.assertTrue(BUNDLE_PATH.is_file(), f"Missing {BUNDLE_PATH}")
        raw = BUNDLE_PATH.read_text(encoding="utf-8")
        self.assertNotIn("v1.Cm", raw, "Live API key prefix MUST NEVER appear in verified_runs.json")

        data = json.loads(raw)
        self.assertEqual(data["nebius_endpoint"], "https://api.tokenfactory.nebius.com/v1")
        self.assertEqual(data["models"]["multimodal_architect"], "nvidia/Nemotron-3.5-Super-VL")
        self.assertEqual(data["models"]["fast_synthesizer"], "nvidia/Nemotron-3_5-Lightning")

        scenarios = data.get("scenarios", [])
        self.assertEqual(len(scenarios), 3)

        for sc in scenarios:
            self.assertEqual(sc["nebius_telemetry"]["mode"], "live_nebius_token_factory")
            calls = sc["nebius_telemetry"]["calls"]
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0]["model"], "nvidia/Nemotron-3.5-Super-VL")
            self.assertTrue(calls[0]["request_id"].startswith("chatcmpl-"))
            self.assertGreater(calls[0]["total_tokens"], 500)
            self.assertEqual(calls[1]["model"], "nvidia/Nemotron-3_5-Lightning")
            self.assertTrue(calls[1]["request_id"].startswith("chatcmpl-"))

            self.assertTrue(sc["final_proof"]["all_passed"])
            self.assertEqual(sc["final_proof"]["passed_count"], 6)
            self.assertEqual(sc["blast_radius_metrics"]["markov_exfil_prob_after"], 0.0)
            self.assertTrue(verify_merkle_bundle(sc["artifacts"]["merkle_attestation"]))


if __name__ == "__main__":
    unittest.main()
