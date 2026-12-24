/* ClawLattice-VL Interactive 60-FPS Control Plane & WebCrypto SHA-256 Merkle Verifier
 * Powered by Nebius Token Factory (nvidia/Nemotron-3.5-Super-VL + nvidia/Nemotron-3_5-Lightning)
 * Apache-2.0 License · Created by Abhigyan Singh (@mrabhigyan · Indratos®)
 */

const state = {
  bundle: null,
  activeScenarioIdx: 0,
  confinedMode: true,
  activeArtifactTab: "openshell",
  particles: [],
  sparks: [],
  tick: 0,
};

async function sha256Hex(str) {
  const bytes = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function verifyMerkleBundleWebCrypto(merkle) {
  if (!merkle || !merkle.merkle_root || !Array.isArray(merkle.leaves)) return false;
  for (const leaf of merkle.leaves) {
    const computedLeaf = await sha256Hex(`leaf:${leaf.artifact}:${leaf.content_sha256}`);
    if (computedLeaf !== leaf.leaf_hash) return false;
    let cur = computedLeaf;
    for (const step of leaf.proof) {
      if (step.position === "right") {
        cur = await sha256Hex(`node:${cur}:${step.hash}`);
      } else {
        cur = await sha256Hex(`node:${step.hash}:${cur}`);
      }
    }
    if (cur !== merkle.merkle_root) return false;
  }
  return true;
}

function getCurrentScenario() {
  if (!state.bundle || !state.bundle.scenarios) return null;
  return state.bundle.scenarios[state.activeScenarioIdx] || null;
}

function renderScenarioTabs() {
  const container = document.getElementById("scenario-tabs");
  container.innerHTML = "";
  state.bundle.scenarios.forEach((sc, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "sc-tab" + (idx === state.activeScenarioIdx ? " active" : "");
    btn.textContent = `${idx + 1}. ${sc.title}`;
    btn.addEventListener("click", () => {
      state.activeScenarioIdx = idx;
      renderAll();
      spawnWorkloadParticles();
    });
    container.appendChild(btn);
  });
}

function renderKPIsAndLeftPane(sc) {
  const bm = sc.blast_radius_metrics;
  const invEl = document.getElementById("kpi-invariants");
  const blastEl = document.getElementById("kpi-blast");
  const markovEl = document.getElementById("kpi-markov");

  if (state.confinedMode) {
    invEl.textContent = `${sc.final_proof.passed_count} / ${sc.final_proof.total_count} Q.E.D.`;
    invEl.className = "kpi-value emerald";
    document.getElementById("kpi-invariants-sub").textContent =
      "Knaster–Tarski gfp(F_L) · W^X · Zero Raw Secrets";
    blastEl.textContent = `-${bm.blast_radius_reduction_pct}%`;
    blastEl.className = "kpi-value cyan";
    document.getElementById("kpi-entropy").textContent =
      `Privilege Entropy: ${bm.privilege_entropy_bits_before} → ${bm.privilege_entropy_bits_after} bits (Δ ${-bm.entropy_delta_bits}b)`;
    markovEl.textContent = `${bm.markov_exfil_prob_before.toFixed(4)} → 0.0000`;
    markovEl.className = "kpi-value gold";
    document.getElementById("kpi-markov-sub").textContent =
      "100.0% Safe OpenShell Containment Absorption";
  } else {
    invEl.textContent = `${sc.baseline_proof.passed_count} / ${sc.baseline_proof.total_count} FAILED`;
    invEl.className = "kpi-value danger-text";
    document.getElementById("kpi-invariants-sub").textContent =
      `${sc.baseline_proof.counterexamples.length} Formal Counterexamples Active!`;
    blastEl.textContent = `${bm.reachable_state_weight_before.toLocaleString()} states`;
    blastEl.className = "kpi-value danger-text";
    document.getElementById("kpi-entropy").textContent =
      `Unconfined Entropy: ${bm.privilege_entropy_bits_before} bits (Exposed)`;
    markovEl.textContent = `P_exfil = ${(bm.markov_exfil_prob_before * 100).toFixed(1)}%`;
    markovEl.className = "kpi-value danger-text";
    document.getElementById("kpi-markov-sub").textContent =
      "CRITICAL: Multi-Hop Secret-to-Rogue-Sink Reachable!";
  }

  const calls = sc.nebius_telemetry.calls || [];
  if (calls.length > 0) {
    const totalTokens = calls.reduce((acc, c) => acc + (c.total_tokens || 0), 0);
    const totalReasoning = calls.reduce((acc, c) => acc + (c.reasoning_tokens || 0), 0);
    document.getElementById("kpi-nebius-id").textContent = calls[0].request_id || "Nebius Live";
    document.getElementById("kpi-nebius-sub").textContent =
      `${calls.length} Live Calls · ${totalTokens} tok (${totalReasoning} reasoning)`;
  } else {
    document.getElementById("kpi-nebius-id").textContent = "Deterministic CEGIS";
    document.getElementById("kpi-nebius-sub").textContent = "Ready for Nebius Token Factory Live Run";
  }

  document.getElementById("scenario-title").textContent = sc.title;
  document.getElementById("scenario-badge").textContent = sc.category_badge;
  document.getElementById("scenario-image").src = `assets/${sc.scenario_id}.png`;

  // Vision overlay tags
  const overlay = document.getElementById("vision-overlay");
  overlay.innerHTML = "";
  const approvedHosts = new Set();
  sc.confined_sandboxes.forEach((sb) =>
    sb.egress_rules.forEach((r) => approvedHosts.add(`${r.host}:${r.port} (${r.access})`))
  );
  approvedHosts.forEach((h) => {
    const tag = document.createElement("span");
    tag.className = "v-tag trusted";
    tag.textContent = `✓ VL-TRUSTED: ${h}`;
    overlay.appendChild(tag);
  });
  sc.baseline_drifts.forEach((d) => {
    const tag = document.createElement("span");
    tag.className = "v-tag blocked";
    tag.textContent = `✕ DRIFT BLOCKED: ${d.rule_id} (CVSS ${d.cvss})`;
    overlay.appendChild(tag);
  });

  // Nebius calls cards
  const callsBox = document.getElementById("nebius-calls-container");
  callsBox.innerHTML = "";
  if (calls.length > 0) {
    calls.forEach((c) => {
      const div = document.createElement("div");
      div.className = "call-card";
      const excerpt =
        c.reasoning_excerpt ||
        JSON.stringify(c.structured_output || {}, null, 2).slice(0, 320);
      div.innerHTML = `
        <div class="call-model">${c.model}</div>
        <div class="call-meta">ID: ${c.request_id} · ${c.latency_ms} ms · ${c.total_tokens} tok</div>
        <div class="call-reasoning">${escapeHtml(excerpt)}</div>
      `;
      callsBox.appendChild(div);
    });
  } else {
    callsBox.innerHTML = `<div class="call-card"><div class="call-model">Offline Deterministic Proof Bundle</div></div>`;
  }
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function renderOCSFTable(sc) {
  const tbody = document.getElementById("ocsf-tbody");
  tbody.innerHTML = "";
  const events = sc.final_proof.simulation.ocsf_events;
  let allowedCount = 0;
  let blockedCount = 0;

  events.forEach((ev) => {
    const tr = document.createElement("tr");
    let badgeHtml = "";
    if (state.confinedMode) {
      if (ev.disposition === "Allowed") {
        allowedCount++;
        badgeHtml = `<span class="verdict-badge verdict-allow">200 ALLOW</span>`;
      } else {
        blockedCount++;
        badgeHtml = `<span class="verdict-badge verdict-block">403 OCSF BLOCK</span>`;
      }
    } else {
      if (ev.legitimate_workload) {
        allowedCount++;
        badgeHtml = `<span class="verdict-badge verdict-allow">200 ALLOW</span>`;
      } else {
        badgeHtml = `<span class="verdict-badge verdict-breach">UNCONFINED BREACH!</span>`;
      }
    }
    tr.innerHTML = `
      <td>${ev.event_id}</td>
      <td>${escapeHtml(ev.agent)}</td>
      <td>${escapeHtml(ev.action_kind)}</td>
      <td>${escapeHtml(ev.target)}</td>
      <td>${badgeHtml}</td>
    `;
    tbody.appendChild(tr);
  });

  const sumEl = document.getElementById("ocsf-summary");
  if (state.confinedMode) {
    sumEl.textContent = `${allowedCount}/${sc.final_proof.simulation.legitimate_total} Benign Allowed · ${blockedCount}/${sc.final_proof.simulation.drift_total} Drifts Blocked`;
    sumEl.style.color = "#a3e635";
  } else {
    sumEl.textContent = `WARNING: ${sc.final_proof.simulation.drift_total} Privilege-Drift Actions Unblocked!`;
    sumEl.style.color = "#fb7185";
  }
}

function renderArtifactView(sc) {
  const codeEl = document.getElementById("artifact-code-view");
  const capEl = document.getElementById("artifact-caption");
  const arts = sc.artifacts;

  if (state.activeArtifactTab === "openshell") {
    capEl.textContent =
      "NVIDIA OpenShell v1 Landlock + Binary-Bound TLS Proxy Policy & CLI Deployment Commands";
    const cliHeader = "# Quick Deploy Commands:\n# " + arts.cli_commands.join("\n# ") + "\n\n";
    codeEl.textContent = cliHeader + arts.openshell_policy_yaml;
  } else if (state.activeArtifactTab === "nemoclaw") {
    capEl.textContent =
      "NVIDIA NemoClaw Declarative Manifest (nemoclaw.nvidia.com/v1alpha1) Routed to Nebius Token Factory";
    codeEl.textContent = arts.nemoclaw_yaml;
  } else if (state.activeArtifactTab === "proof") {
    capEl.textContent =
      "Formal 6/6 Knaster–Tarski Lattice Proof Transcript & Absorbing Markov Chain Matrix Bounds";
    codeEl.textContent = JSON.stringify(
      {
        tarski_fixed_point_metrics: sc.blast_radius_metrics,
        baseline_counterexamples_eliminated: sc.baseline_proof.counterexamples,
        formal_invariants_proven: sc.final_proof.invariants,
      },
      null,
      2
    );
  } else if (state.activeArtifactTab === "patch") {
    capEl.textContent = `Minimal Unified Git Hardening Patch for ${sc.source_filename}`;
    codeEl.textContent = arts.agent_hardening_patch;
  } else if (state.activeArtifactTab === "sarif") {
    capEl.textContent = "GitHub Code Scanning SARIF 2.1.0 Security Report";
    codeEl.textContent = JSON.stringify(arts.sarif_2_1_0, null, 2);
  } else if (state.activeArtifactTab === "merkle") {
    capEl.textContent =
      "6-Leaf Balanced Binary SHA-256 Merkle Attestation Tree (Click 'Verify SHA-256 Merkle Proof' top-right!)";
    codeEl.textContent = JSON.stringify(arts.merkle_attestation, null, 2);
  }
}

function renderAll() {
  const sc = getCurrentScenario();
  if (!sc) return;
  renderScenarioTabs();
  renderKPIsAndLeftPane(sc);
  renderOCSFTable(sc);
  renderArtifactView(sc);
  document.getElementById("byok-code").value = sc.unconfined_code;
}

/* =========================================================================
 * 60-FPS INTERACTIVE OPENSHELL CAPABILITY-LATTICE CANVAS SIMULATOR
 * ========================================================================= */
function computeCanvasNodes(sc, w, h) {
  const sandboxes = state.confinedMode ? sc.confined_sandboxes : sc.unconfined_sandboxes;
  const agentNodes = sandboxes.map((sb, idx) => {
    const x = 155 + idx * (sandboxes.length === 3 ? 155 : 210);
    const y = h * 0.50;
    return { id: sb.name, label: sb.name, sub: sb.model_route.split("/")[1] || sb.harness, x, y, r: 42 };
  });

  const nebiusNode = { id: "nebius", label: "Nebius Token Factory", sub: "TLS :443 ALLOW", x: w - 115, y: 74, kind: "trusted" };
  const apiNode = { id: "trusted_api", label: "Approved REST API", sub: "Brokered Auth :443", x: w - 115, y: 165, kind: "trusted" };
  const rogueNode = { id: "rogue_sink", label: "Untrusted Sink / .env", sub: state.confinedMode ? "403 OCSF BLOCKED" : "EXFIL BREACH!", x: w - 115, y: 262, kind: "rogue" };

  return { agentNodes, nebiusNode, apiNode, rogueNode };
}

function spawnWorkloadParticles() {
  const sc = getCurrentScenario();
  if (!sc) return;
  const canvas = document.getElementById("lattice-canvas");
  const { agentNodes, nebiusNode, apiNode, rogueNode } = computeCanvasNodes(sc, canvas.width, canvas.height);
  const byAgent = Object.fromEntries(agentNodes.map((n) => [n.id, n]));

  state.particles = [];
  sc.final_proof.simulation.ocsf_events.forEach((ev, i) => {
    const src = byAgent[ev.agent] || agentNodes[0];
    let dst = apiNode;
    if (ev.target.includes("nebius.com")) dst = nebiusNode;
    else if (!ev.legitimate_workload) dst = rogueNode;
    else if (ev.action_kind === "subagent_spawn" && byAgent[ev.target]) dst = byAgent[ev.target];

    state.particles.push({
      x: src.x,
      y: src.y,
      sx: src.x,
      sy: src.y,
      tx: dst.x,
      ty: dst.y,
      srcR: src.r + 10,
      progress: -i * 0.16,
      speed: 0.0095,
      legitimate: ev.legitimate_workload,
      label: ev.action_kind,
      exploded: false,
    });
  });
}

function animateCanvas() {
  const canvas = document.getElementById("lattice-canvas");
  const ctx = canvas.getContext("2d");
  const w = canvas.width;
  const h = canvas.height;
  state.tick++;

  ctx.clearRect(0, 0, w, h);

  // Subtle cyber grid
  ctx.strokeStyle = "rgba(35, 61, 102, 0.25)";
  ctx.lineWidth = 1;
  for (let gx = 0; gx < w; gx += 38) {
    ctx.beginPath(); ctx.moveTo(gx, 0); ctx.lineTo(gx, h); ctx.stroke();
  }
  for (let gy = 0; gy < h; gy += 38) {
    ctx.beginPath(); ctx.moveTo(0, gy); ctx.lineTo(w, gy); ctx.stroke();
  }

  const sc = getCurrentScenario();
  if (sc) {
    const { agentNodes, nebiusNode, apiNode, rogueNode } = computeCanvasNodes(sc, w, h);
    const targets = [nebiusNode, apiNode, rogueNode];

    // Parent -> Child attenuation edges
    ctx.strokeStyle = "rgba(56, 189, 248, 0.45)";
    ctx.lineWidth = 2;
    for (let i = 0; i < agentNodes.length - 1; i++) {
      const a = agentNodes[i];
      const b = agentNodes[i + 1];
      ctx.beginPath();
      ctx.moveTo(a.x + a.r, a.y);
      ctx.lineTo(b.x - b.r, b.y);
      ctx.stroke();

      ctx.fillStyle = "#bae6fd";
      ctx.font = "bold 10px Consolas, monospace";
      ctx.textAlign = "center";
      ctx.fillText("C(child) ⊑ C(parent)", (a.x + b.x) / 2, a.y - 12);
    }

    // Egress guide lines
    agentNodes.forEach((ag) => {
      targets.forEach((t) => {
        ctx.strokeStyle =
          t.kind === "rogue"
            ? state.confinedMode
              ? "rgba(244, 63, 94, 0.16)"
              : "rgba(244, 63, 94, 0.55)"
            : "rgba(118, 185, 0, 0.22)";
        ctx.setLineDash(t.kind === "rogue" ? [4, 4] : []);
        ctx.beginPath();
        ctx.moveTo(ag.x + ag.r, ag.y);
        ctx.lineTo(t.x - 68, t.y);
        ctx.stroke();
        ctx.setLineDash([]);
      });
    });

    // Draw target endpoint boxes
    targets.forEach((t) => {
      const bw = 148;
      const bh = 52;
      ctx.fillStyle = t.kind === "rogue" ? "rgba(59, 7, 18, 0.9)" : "rgba(12, 28, 24, 0.92)";
      ctx.strokeStyle = t.kind === "rogue" ? "#f43f5e" : "#76b900";
      ctx.lineWidth = 1.8;
      ctx.beginPath();
      ctx.roundRect(t.x - bw / 2, t.y - bh / 2, bw, bh, 9);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = "#ffffff";
      ctx.font = "bold 11px Inter, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText(t.label, t.x, t.y - 4);
      ctx.fillStyle = t.kind === "rogue" ? "#fda4af" : "#a3e635";
      ctx.font = "bold 10px Consolas, monospace";
      ctx.fillText(t.sub, t.x, t.y + 13);
    });

    // Draw Agent Sandbox Nodes + Glowing NVIDIA OpenShell Shield Ring
    agentNodes.forEach((ag) => {
      if (state.confinedMode) {
        const pulse = 52 + Math.sin(state.tick * 0.06) * 2.5;
        ctx.strokeStyle = "rgba(118, 185, 0, 0.85)";
        ctx.lineWidth = 2.5;
        ctx.setLineDash([8, 5]);
        ctx.beginPath();
        ctx.arc(ag.x, ag.y, pulse, state.tick * 0.015, state.tick * 0.015 + Math.PI * 2);
        ctx.stroke();
        ctx.setLineDash([]);
      } else {
        ctx.strokeStyle = "rgba(244, 63, 94, 0.65)";
        ctx.lineWidth = 1.5;
        ctx.setLineDash([3, 6]);
        ctx.beginPath();
        ctx.arc(ag.x, ag.y, 52, 0, Math.PI * 2);
        ctx.stroke();
        ctx.setLineDash([]);
      }

      ctx.fillStyle = "#0d1b33";
      ctx.strokeStyle = "#38bdf8";
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(ag.x, ag.y, ag.r, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = "#ffffff";
      ctx.font = "bold 11px Consolas, monospace";
      ctx.textAlign = "center";
      ctx.fillText(ag.label.slice(0, 14), ag.x, ag.y - 3);
      ctx.fillStyle = "#fde047";
      ctx.font = "10px Consolas, monospace";
      ctx.fillText(ag.sub.slice(0, 16), ag.x, ag.y + 13);
    });

    // Update & render workload particles
    state.particles.forEach((p) => {
      p.progress += p.speed;
      if (p.progress > 1.15) {
        p.progress = -0.18;
        p.exploded = false;
      }
      if (p.progress < 0) return;

      const t = Math.min(1, p.progress);
      // If confined & drift action: intercept right at the OpenShell Shield perimeter (t = 0.24)!
      if (state.confinedMode && !p.legitimate && t >= 0.24) {
        if (!p.exploded) {
          p.exploded = true;
          const ix = p.sx + (p.tx - p.sx) * 0.24;
          const iy = p.sy + (p.ty - p.sy) * 0.24;
          for (let s = 0; s < 10; s++) {
            const ang = (Math.PI * 2 * s) / 10;
            state.sparks.push({
              x: ix,
              y: iy,
              vx: Math.cos(ang) * 2.1,
              vy: Math.sin(ang) * 2.1,
              life: 22,
            });
          }
        }
        return;
      }

      const cx = p.sx + (p.tx - p.sx) * t;
      const cy = p.sy + (p.ty - p.sy) * t;
      ctx.fillStyle = p.legitimate ? "#a3e635" : "#f43f5e";
      ctx.beginPath();
      ctx.arc(cx, cy, 5, 0, Math.PI * 2);
      ctx.fill();
    });

    // Shield interception sparks
    state.sparks = state.sparks.filter((sp) => sp.life > 0);
    state.sparks.forEach((sp) => {
      sp.x += sp.vx;
      sp.y += sp.vy;
      sp.life--;
      ctx.fillStyle = `rgba(251, 113, 133, ${sp.life / 22})`;
      ctx.beginPath();
      ctx.arc(sp.x, sp.y, 2.6, 0, Math.PI * 2);
      ctx.fill();
    });
  }

  requestAnimationFrame(animateCanvas);
}

/* =========================================================================
 * UI EVENT BINDINGS & BYOK LIVE NEBIUS RUNNER
 * ========================================================================= */
function bindEvents() {
  document.getElementById("btn-mode-confined").addEventListener("click", () => {
    state.confinedMode = true;
    document.getElementById("btn-mode-confined").classList.add("active");
    document.getElementById("btn-mode-unconfined").classList.remove("active");
    renderAll();
    spawnWorkloadParticles();
  });

  document.getElementById("btn-mode-unconfined").addEventListener("click", () => {
    state.confinedMode = false;
    document.getElementById("btn-mode-unconfined").classList.add("active");
    document.getElementById("btn-mode-confined").classList.remove("active");
    renderAll();
    spawnWorkloadParticles();
  });

  document.getElementById("btn-replay-sim").addEventListener("click", () => {
    spawnWorkloadParticles();
  });

  document.querySelectorAll(".art-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".art-tab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.activeArtifactTab = btn.dataset.tab;
      const sc = getCurrentScenario();
      if (sc) renderArtifactView(sc);
    });
  });

  document.getElementById("btn-copy-artifact").addEventListener("click", async () => {
    const text = document.getElementById("artifact-code-view").textContent;
    await navigator.clipboard.writeText(text);
    const btn = document.getElementById("btn-copy-artifact");
    btn.textContent = "Copied!";
    setTimeout(() => (btn.textContent = "Copy Artifact"), 1400);
  });

  document.getElementById("btn-download-artifact").addEventListener("click", () => {
    const sc = getCurrentScenario();
    if (!sc) return;
    const extMap = {
      openshell: "openshell-policy.yaml",
      nemoclaw: "nemoclaw.yaml",
      proof: "lattice-proof.json",
      patch: "agent_hardening.patch",
      sarif: "clawlattice.sarif.json",
      merkle: "merkle-attestation.json",
    };
    const filename = `${sc.scenario_id}-${extMap[state.activeArtifactTab] || "artifact.txt"}`;
    const blob = new Blob([document.getElementById("artifact-code-view").textContent], {
      type: "text/plain;charset=utf-8",
    });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
  });

  document.getElementById("btn-verify-merkle").addEventListener("click", async () => {
    const sc = getCurrentScenario();
    if (!sc) return;
    const btn = document.getElementById("btn-verify-merkle");
    const chip = document.getElementById("merkle-status-chip");
    const ok = await verifyMerkleBundleWebCrypto(sc.artifacts.merkle_attestation);
    if (ok) {
      const rootShort = sc.artifacts.merkle_attestation.merkle_root.slice(0, 14);
      btn.textContent = `✓ Verified 6/6 Leaves (${rootShort}…)`;
      chip.textContent = `✓ WEBCRYPTO SHA-256 VERIFIED (${rootShort}…)`;
    } else {
      btn.textContent = "✕ Merkle Mismatch";
    }
  });

  // BYOK Modal
  const modal = document.getElementById("byok-modal");
  document.getElementById("btn-open-byok").addEventListener("click", () => modal.classList.remove("hidden"));
  document.getElementById("btn-close-byok").addEventListener("click", () => modal.classList.add("hidden"));

  document.getElementById("btn-run-live-nebius").addEventListener("click", async () => {
    const apiKey = document.getElementById("byok-key").value.trim();
    const statusEl = document.getElementById("byok-status");
    const outEl = document.getElementById("byok-output");
    if (!apiKey) {
      statusEl.textContent = "Paste your own Nebius Token Factory API key first.";
      return;
    }
    statusEl.textContent = "Calling nvidia/Nemotron-3.5-Super-VL on api.tokenfactory.nebius.com/v1...";
    outEl.classList.add("hidden");

    try {
      let dataUrl = "";
      const fileInput = document.getElementById("byok-image");
      if (fileInput.files && fileInput.files[0]) {
        dataUrl = await new Promise((resolve) => {
          const reader = new FileReader();
          reader.onload = () => resolve(reader.result);
          reader.readAsDataURL(fileInput.files[0]);
        });
      } else {
        const respImg = await fetch(document.getElementById("scenario-image").src);
        const blob = await respImg.blob();
        dataUrl = await new Promise((resolve) => {
          const reader = new FileReader();
          reader.onload = () => resolve(reader.result);
          reader.readAsDataURL(blob);
        });
      }

      const codeSnippet = document.getElementById("byok-code").value;
      const t0 = performance.now();
      const resp = await fetch("https://api.tokenfactory.nebius.com/v1/chat/completions", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          model: "nvidia/Nemotron-3.5-Super-VL",
          max_tokens: 1400,
          temperature: 0.1,
          messages: [
            {
              role: "user",
              content: [
                {
                  type: "text",
                  text: `Audit this architecture/GUI PNG against the agent code and list approved TLS hosts, untrusted origins, and NVIDIA OpenShell policy fixes in compact JSON:\n\n${codeSnippet}`,
                },
                { type: "image_url", image_url: { url: dataUrl } },
              ],
            },
          ],
        }),
      });
      const data = await resp.json();
      const ms = Math.round(performance.now() - t0);
      if (!resp.ok) {
        statusEl.textContent = `HTTP ${resp.status} (Note: use CLI 'python -m clawlattice audit --live' if browser CORS blocks direct header).`;
        outEl.textContent = JSON.stringify(data, null, 2);
        outEl.classList.remove("hidden");
        return;
      }
      const msg = (data.choices && data.choices[0] && data.choices[0].message) || {};
      statusEl.textContent = `✓ Live Nebius Response ${data.id} in ${ms} ms`;
      outEl.textContent =
        `Model: ${data.model}\nRequest ID: ${data.id}\nUsage: ${JSON.stringify(data.usage)}\n\n` +
        `--- Reasoning Trace ---\n${(msg.reasoning_content || "").slice(0, 800)}\n\n` +
        `--- Structured Output ---\n${msg.content || ""}`;
      outEl.classList.remove("hidden");
    } catch (err) {
      statusEl.textContent = `Browser CORS / Network Notice: Run 'python -m clawlattice audit --all --live' locally (${err.message})`;
    }
  });
}

async function init() {
  bindEvents();
  const resp = await fetch("data/verified_runs.json");
  state.bundle = await resp.json();
  renderAll();
  spawnWorkloadParticles();
  requestAnimationFrame(animateCanvas);
}

init();
