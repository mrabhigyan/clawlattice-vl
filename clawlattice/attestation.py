"""Cryptographic SHA-256 Merkle Attestation & GitHub SARIF 2.1.0 Exporter.

Builds a verifiable 6-leaf SHA-256 Merkle proof binding:
  0. Visual Architecture / GUI PNG digest
  1. Unconfined Agent Source Code digest
  2. Live Nebius Token Factory inference telemetry digest
  3. Compiled `openshell-policy.yaml` digest
  4. Compiled `nemoclaw.yaml` digest
  5. Formal 6/6 Capability-Lattice Proof Transcript digest

Every inclusion path is deterministic and verifiable in both Python (`verify_merkle_bundle`)
and browser WebCrypto (`crypto.subtle.digest('SHA-256', ...)`).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _hash_pair(left_hex: str, right_hex: str) -> str:
    return sha256_hex(f"node:{left_hex}:{right_hex}")


def build_merkle_attestation(
    scenario_id: str,
    visual_png_bytes: bytes,
    source_code: str,
    nebius_telemetry: dict[str, Any],
    openshell_yaml: str,
    nemoclaw_yaml: str,
    proof_report: dict[str, Any],
) -> dict[str, Any]:
    """Construct an 8-slot balanced binary SHA-256 Merkle tree with inclusion proofs."""
    canonical_telemetry = json.dumps(nebius_telemetry, sort_keys=True, separators=(",", ":"))
    canonical_proof = json.dumps(
        {
            "all_passed": proof_report["all_passed"],
            "invariants": proof_report["invariants"],
        },
        sort_keys=True,
        separators=(",", ":"),
    )

    named_leaves = [
        ("visual_artifact_png", sha256_hex(visual_png_bytes)),
        ("agent_source_code", sha256_hex(source_code)),
        ("nebius_token_factory_telemetry", sha256_hex(canonical_telemetry)),
        ("openshell_policy_yaml", sha256_hex(openshell_yaml)),
        ("nemoclaw_v1alpha1_yaml", sha256_hex(nemoclaw_yaml)),
        ("formal_lattice_proof_6_of_6", sha256_hex(canonical_proof)),
    ]
    # Pad to power-of-2 (8 leaves) deterministically
    while len(named_leaves) < 8:
        idx = len(named_leaves)
        named_leaves.append((f"domain_pad_{idx}", sha256_hex(f"clawlattice-pad:{scenario_id}:{idx}")))

    level0 = [sha256_hex(f"leaf:{name}:{digest}") for name, digest in named_leaves]
    level1 = [_hash_pair(level0[i], level0[i + 1]) for i in range(0, 8, 2)]
    level2 = [_hash_pair(level1[i], level1[i + 1]) for i in range(0, 4, 2)]
    merkle_root = _hash_pair(level2[0], level2[1])

    leaves_with_proofs: list[dict[str, Any]] = []
    for idx, (name, content_sha256) in enumerate(named_leaves[:6]):
        sib0 = level0[idx ^ 1]
        pos0 = "right" if (idx % 2 == 0) else "left"
        idx1 = idx // 2
        sib1 = level1[idx1 ^ 1]
        pos1 = "right" if (idx1 % 2 == 0) else "left"
        idx2 = idx1 // 2
        sib2 = level2[idx2 ^ 1]
        pos2 = "right" if (idx2 % 2 == 0) else "left"
        leaves_with_proofs.append(
            {
                "index": idx,
                "artifact": name,
                "content_sha256": content_sha256,
                "leaf_hash": level0[idx],
                "proof": [
                    {"position": pos0, "hash": sib0},
                    {"position": pos1, "hash": sib1},
                    {"position": pos2, "hash": sib2},
                ],
            }
        )

    return {
        "schema": "clawlattice.merkle.attestation/v1",
        "scenario_id": scenario_id,
        "hash_algorithm": "SHA-256",
        "merkle_root": merkle_root,
        "leaves": leaves_with_proofs,
    }


def verify_merkle_bundle(bundle: dict[str, Any]) -> bool:
    """Verify every leaf's SHA-256 Merkle inclusion path back to `merkle_root`."""
    root = bundle.get("merkle_root", "")
    leaves = bundle.get("leaves", [])
    if not root or not leaves:
        return False
    for leaf in leaves:
        expected_leaf = sha256_hex(f"leaf:{leaf['artifact']}:{leaf['content_sha256']}")
        if expected_leaf != leaf.get("leaf_hash"):
            return False
        cur = expected_leaf
        for step in leaf.get("proof", []):
            if step["position"] == "right":
                cur = _hash_pair(cur, step["hash"])
            else:
                cur = _hash_pair(step["hash"], cur)
        if cur != root:
            return False
    return True


def export_sarif_report(
    scenario_id: str,
    source_filename: str,
    detected_drifts: list[dict[str, Any]],
    merkle_root: str,
) -> dict[str, Any]:
    """Export GitHub Code Scanning-compatible SARIF 2.1.0 report."""
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    seen_rules: set[str] = set()

    for idx, drift in enumerate(detected_drifts, start=1):
        rule_id = str(drift.get("rule_id", f"CLAW-DRIFT-{idx:02d}"))
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append(
                {
                    "id": rule_id,
                    "name": str(drift.get("title", rule_id)),
                    "shortDescription": {"text": str(drift.get("title", "Agent privilege drift"))},
                    "fullDescription": {"text": str(drift.get("description", "Detected visual-to-code privilege drift."))},
                    "properties": {
                        "security-severity": str(drift.get("cvss", "8.8")),
                        "tags": ["security", "ai-agent", "openshell", "nemoclaw"],
                    },
                }
            )
        results.append(
            {
                "ruleId": rule_id,
                "level": "error",
                "message": {
                    "text": (
                        f"{drift.get('description', 'Privilege drift')} "
                        f"[Remediated via ClawLattice-VL OpenShell policy; Merkle root {merkle_root[:16]}...]"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": source_filename},
                            "region": {"startLine": int(drift.get("line", 1))},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ClawLattice-VL (Nebius Token Factory + NVIDIA Nemotron 3.5 Super VL)",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/mrabhigyan/clawlattice-vl",
                        "rules": rules,
                    }
                },
                "properties": {
                    "scenario_id": scenario_id,
                    "merkle_root": merkle_root,
                },
                "results": results,
            }
        ],
    }
