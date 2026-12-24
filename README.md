# ClawLattice-VL

**Multimodal Zero-Trust Policy Compiler, Knaster–Tarski Capability-Lattice Verifier & Interactive Runtime Simulator for NVIDIA OpenShell & NemoClaw — Powered by NVIDIA Nemotron 3.5 Super VL on Nebius Token Factory**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-yellow.svg)](LICENSE)
[![Nebius Token Factory](https://img.shields.io/badge/Inference-Nebius_Token_Factory-38bdf8)](https://tokenfactory.nebius.com/)
[![NVIDIA Nemotron 3.5 Super VL](https://img.shields.io/badge/Model-NVIDIA_Nemotron_3.5_Super_VL-76b900)](https://api.tokenfactory.nebius.com/v1)

- **Live Interactive Control Plane (Zero Login, Hosted Free Through Judging):** https://mrabhigyan.github.io/clawlattice-vl/
- **Narrated 1080p Demo Video (`01:29`):** https://youtu.be/sjlZEtgbWiE
- **Author:** Abhigyan Singh (`@mrabhigyan`), Founder of **Indratos®** (https://indratos.com)
- **License:** Apache License 2.0 (`LICENSE` at repository root; Section 6 Trademarks reserved)

---

## 1. Problem Statement

Autonomous AI coding and computer-use agents (`/usr/local/bin/claude`, OpenClaw, Hermes, MCP tool swarms, and headless browser assistants) routinely run with **unconfined host filesystem mounts**, **raw `.env` API tokens in process memory**, **wildcard outbound egress**, and **unbounded sub-agent privilege inheritance**. Meanwhile, computer-use agents ingest live browser viewports where injected visual banners can trick an unconfined agent into POSTing credentials to shadow domains.

**NVIDIA OpenShell** (Landlock + `seccomp` + OCSF transparent proxy) and **NVIDIA NemoClaw** (`nemoclaw.nvidia.com/v1alpha1`) solve runtime enforcement below the model layer — yet authoring formally verified, hierarchical least-privilege policies that match visual system architecture diagrams remains manual and error-prone.

**ClawLattice-VL** closes that gap end-to-end.

---

## 2. How Nebius Token Factory & NVIDIA Nemotron 3.5 Super VL Power ClawLattice-VL

ClawLattice-VL makes **direct OpenAI-compatible runtime calls** to **Nebius Token Factory** (`https://api.tokenfactory.nebius.com/v1/chat/completions` — zero third-party routers) orchestrating a dual-model pipeline:

| Pipeline Stage | Model ID on Nebius Token Factory | Role in ClawLattice-VL |
| :--- | :--- | :--- |
| **Stage 1: Multimodal Pixel-to-Code Drift Forensics** | `nvidia/Nemotron-3.5-Super-VL` (`120B` MoE / `12B` active, C-RADIO Vision + 1M context) | Reads `1280×720` PNG architecture blueprints and computer-use browser viewports alongside unconfined Python/MCP agent harnesses; extracts approved TLS endpoints, untrusted visual-drift origins, and code privilege violations with native chain-of-thought `reasoning_content`. |
| **Stage 2: Speculative Policy & CEGIS Synthesis** | `nvidia/Nemotron-3_5-Lightning` | Synthesizes candidate least-privilege capability lattices from Stage-1 multimodal findings and formal counterexamples (`clawlattice/nebius_orchestrator.py`). |

---

## 3. Formal Mathematical Guarantees (`clawlattice/lattice_math.py`)

Every sandbox $S_i$ in an $N$-agent hierarchy is modeled over a **4-Dimensional Bounded Product Lattice**:

$$\mathcal{L} = \mathcal{P}_{\text{trie}}(\text{FS}_{\text{ro}}) \times \mathcal{P}_{\text{trie}}(\text{FS}_{\text{rw}}) \times \mathcal{P}(\text{Egress}) \times \mathcal{P}(\text{BrokeredCreds})$$

1. **Knaster–Tarski Greatest Fixed-Point Projection (`gfp`):** Multi-agent capability attenuation is formulated as the monotone operator $F_{\mathcal{L}}(X)_v = X_v \sqcap \bigsqcap_{u \in \text{Parents}(v)} X_u$, converging in $\le \text{depth}(G)$ passes to the unique greatest fixed point $X^* = \text{gfp}(F_{\mathcal{L}})$ that preserves maximum legitimate task utility while guaranteeing $\mathcal{C}(\text{child}) \sqsubseteq \mathcal{C}(\text{parent})$.
2. **6 Provable Security Theorems (`INV-01` .. `INV-06`):**
   - `INV-01`: Monotonic Sub-Agent Capability Attenuation ($\forall (P \to C): \mathcal{C}(C) \sqsubseteq \mathcal{C}(P)$)
   - `INV-02`: Zero-Token Brokered Credential Isolation ($\text{RawEnv}(S) \cap \mathcal{K}_{\text{secret}} = \emptyset$)
   - `INV-03`: Deny-by-Default Binary-Bound TLS-443 Egress Closure
   - `INV-04`: Non-Self-Modifying `W^X` Filesystem & Kernel Integrity
   - `INV-05`: Multimodal Visual-to-Policy Trust Equivalence
   - `INV-06`: Workload Liveness & OCSF v1.1 Drift Interception (`200 ALLOW` on benign workload, `403 OCSF BLOCK` on drift)
3. **Exact Absorbing Markov Chain Exfiltration Solver:** Solves the fundamental absorption system $(I - Q)B = R$ via exact Gaussian elimination to prove multi-hop secret exfiltration probability drops to $P_{\text{absorb}} = 0.0000$.
4. **6-Leaf Balanced Binary SHA-256 Merkle Attestation:** Cryptographically binds the visual PNG, unconfined source code, live Nebius Token Factory telemetry, `openshell-policy.yaml`, `nemoclaw.yaml`, and `6/6` lattice proof — verifiable in both Python CLI and browser WebCrypto (`crypto.subtle.digest('SHA-256', ...)`).

---

## 4. Quickstart (Zero External Dependencies — Pure Python 3.11+ Stdlib)

```bash
git clone https://github.com/mrabhigyan/clawlattice-vl.git
cd clawlattice-vl

# 1. Run automated unit tests + secret hygiene guard + Merkle verifier
python -m unittest discover -s tests -v
python -m clawlattice verify --bundle docs/data/verified_runs.json

# 2. Run deterministic offline compilation across all 3 agent confinement scenarios
python -m clawlattice audit --all

# 3. Run LIVE multimodal inference on Nebius Token Factory (requires NEBIUS_API_KEY in local .env)
cp .env.example .env
# Edit .env locally with your NEBIUS_API_KEY (never committed to git)
python -m clawlattice audit --all --live --out docs/data/verified_runs.json

# 4. Preview the interactive 60-FPS Web Control Plane locally
python -m http.server 8080 --directory docs
```

---

## 5. Production Artifacts Generated Per Scenario

- `openshell-policy.yaml` + copy-pasteable `openshell sandbox create` / `openshell policy update` CLI commands
- `nemoclaw.yaml` (`apiVersion: nemoclaw.nvidia.com/v1alpha1`, `kind: NemoClawConfig`) routing `inferenceProviders` directly to `https://api.tokenfactory.nebius.com/v1`
- `agent_hardening.patch` (`git apply`-ready unified diff)
- `clawlattice.sarif.json` (GitHub Code Scanning **SARIF 2.1.0**)
- `merkle-attestation.json` (6-leaf **SHA-256 Merkle inclusion tree**)
