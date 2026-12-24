"""ClawLattice-VL Command-Line Interface.

Usage:
  python -m clawlattice render-diagrams
  python -m clawlattice audit --all [--live]
  python -m clawlattice verify --bundle docs/data/verified_runs.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import NEBIUS_DEFAULT_BASE_URL, NEMOTRON_FAST_MODEL, NEMOTRON_VL_MODEL
from .attestation import verify_merkle_bundle
from .nebius_orchestrator import run_clawlattice_pipeline
from .scenarios import get_scenarios
from .visual_renderer import make_fallback_png, render_all_scenario_diagrams


REPO_ROOT = Path(__file__).resolve().parent.parent


def cmd_render_diagrams(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    rendered = render_all_scenario_diagrams(out_dir)
    for sid, path in rendered.items():
        print(f"[OK] Rendered {sid} -> {path} ({path.stat().st_size:,} bytes)")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    scenarios = get_scenarios()
    selected_ids = list(scenarios.keys()) if args.all else [args.scenario]
    assets_dir = Path(args.assets_dir)
    results = []

    for sid in selected_ids:
        if sid not in scenarios:
            print(f"[ERR] Unknown scenario {sid!r}. Choices: {list(scenarios)}", file=sys.stderr)
            return 1
        sc = scenarios[sid]
        png_path = assets_dir / f"{sid}.png"
        png_bytes = png_path.read_bytes() if png_path.is_file() else make_fallback_png()
        report = run_clawlattice_pipeline(
            sc,
            png_bytes,
            live_nebius=bool(args.live),
            base_url=args.base_url,
        )
        merkle_ok = verify_merkle_bundle(report["artifacts"]["merkle_attestation"])
        assert merkle_ok, f"Merkle self-verification failed for {sid}"
        results.append(report)

        mode_tag = "LIVE NEBIUS" if args.live else "OFFLINE DETERMINISTIC"
        print(
            f"[{mode_tag}] {sid}: "
            f"{report['final_proof']['passed_count']}/{report['final_proof']['total_count']} invariants Q.E.D. | "
            f"Blast-Radius -{report['blast_radius_metrics']['blast_radius_reduction_pct']}% | "
            f"Merkle Root {report['artifacts']['merkle_attestation']['merkle_root'][:16]}..."
        )
        for call in report["nebius_telemetry"]["calls"]:
            print(
                f"   ↳ {call['model']} ({call['request_id']}) "
                f"{call['latency_ms']} ms | tokens={call['total_tokens']} (reasoning={call['reasoning_tokens']})"
            )

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        bundle = {
            "generator": "ClawLattice-VL v1.0.0",
            "nebius_endpoint": args.base_url,
            "models": {
                "multimodal_architect": NEMOTRON_VL_MODEL,
                "fast_synthesizer": NEMOTRON_FAST_MODEL,
            },
            "scenarios": results,
        }
        out_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        print(f"[SAVED] Wrote {len(results)} verified scenario bundle(s) -> {out_path}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    bundle_path = Path(args.bundle)
    data = json.loads(bundle_path.read_text(encoding="utf-8"))
    for sc in data.get("scenarios", []):
        att = sc["artifacts"]["merkle_attestation"]
        ok = verify_merkle_bundle(att)
        if not ok or not sc["final_proof"]["all_passed"]:
            print(f"[FAIL] Verification failed for {sc['scenario_id']}", file=sys.stderr)
            return 1
        print(f"[VERIFIED] {sc['scenario_id']} -> 6/6 invariants & SHA-256 Merkle root {att['merkle_root']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="clawlattice",
        description="ClawLattice-VL: Multimodal Policy Compiler & Lattice Verifier for NVIDIA OpenShell & NemoClaw",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_render = sub.add_parser("render-diagrams", help="Render 1280x720 PNG diagrams for all scenarios")
    p_render.add_argument("--out-dir", default=str(REPO_ROOT / "docs" / "assets"))
    p_render.set_defaults(func=cmd_render_diagrams)

    p_audit = sub.add_parser("audit", help="Run ClawLattice-VL compilation and formal lattice verification")
    p_audit.add_argument("--scenario", default="claude_mcp_coding_swarm")
    p_audit.add_argument("--all", action="store_true", help="Audit all 3 built-in agent confinement scenarios")
    p_audit.add_argument("--live", action="store_true", help="Execute live runtime inference on Nebius Token Factory")
    p_audit.add_argument("--base-url", default=NEBIUS_DEFAULT_BASE_URL)
    p_audit.add_argument("--assets-dir", default=str(REPO_ROOT / "docs" / "assets"))
    p_audit.add_argument("--out", default="", help="Optional output JSON bundle path")
    p_audit.set_defaults(func=cmd_audit)

    p_verify = sub.add_parser("verify", help="Cryptographically verify a compiled ClawLattice-VL bundle")
    p_verify.add_argument("--bundle", default=str(REPO_ROOT / "docs" / "data" / "verified_runs.json"))
    p_verify.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
