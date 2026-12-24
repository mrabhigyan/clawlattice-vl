"""Formal 4-Dimensional Capability-Lattice Solver & Deterministic OpenShell Emulator.

Models autonomous AI agent sandboxes over the bounded product lattice:
    L = P_trie(FS_ro) x P_trie(FS_rw) x P(Egress) x P(BrokeredCreds)

Proves 6 defensive security invariants (INV-01 .. INV-06), computes exact minimal
counterexamples for Counterexample-Guided Inductive Synthesis (CEGIS), performs
meet-projection C'(child) = C(child) ⊓ C(parent), simulates runtime workloads
emitting OCSF v1.1 policy audit events, and measures Shannon state-space
blast-radius reduction.
"""

from __future__ import annotations

import math
import posixpath
from dataclasses import dataclass, field
from typing import Any


PROTECTED_SYSTEM_PATHS: tuple[str, ...] = (
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/proc",
    "/sys",
    "/boot",
    "/root/.ssh",
)

SENSITIVE_SECRET_FILES: tuple[str, ...] = (
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_ed25519",
    "credentials.json",
)

ACCESS_RANK: dict[str, int] = {
    "none": 0,
    "read-only": 1,
    "inference-only": 1,
    "full": 2,
}


def normalize_posix_path(path: str) -> str:
    cleaned = path.strip().replace("\\", "/")
    if not cleaned:
        return "/"
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    norm = posixpath.normpath(cleaned)
    return "/" if norm in ("", ".") else norm


def path_is_subsumed(child_path: str, parent_paths: set[str] | list[str]) -> bool:
    """Return True iff `child_path` lies inside at least one prefix in `parent_paths`."""
    c_norm = normalize_posix_path(child_path)
    for raw_parent in parent_paths:
        p_norm = normalize_posix_path(raw_parent)
        if p_norm == "/":
            return True
        if c_norm == p_norm or c_norm.startswith(p_norm + "/"):
            return True
    return False


@dataclass(frozen=True)
class EgressRule:
    host: str
    port: int = 443
    protocol: str = "rest"
    access: str = "read-only"
    enforcement: str = "enforce"
    binaries: tuple[str, ...] = ("/usr/bin/python3",)

    def subsumed_by(self, parent_rules: list[EgressRule] | tuple[EgressRule, ...]) -> bool:
        """Check whether this egress capability is <= some rule in `parent_rules`."""
        c_host = self.host.lower().strip()
        c_rank = ACCESS_RANK.get(self.access, 2)
        c_bins = {normalize_posix_path(b) for b in self.binaries}
        for pr in parent_rules:
            p_host = pr.host.lower().strip()
            host_ok = (p_host == "*") or (c_host == p_host) or (
                p_host.startswith("*.") and c_host.endswith(p_host[1:])
            )
            port_ok = (pr.port == 0) or (self.port == pr.port)
            rank_ok = c_rank <= ACCESS_RANK.get(pr.access, 2)
            p_bins = {normalize_posix_path(b) for b in pr.binaries}
            bins_ok = ("/*" in p_bins) or c_bins.issubset(p_bins)
            if host_ok and port_ok and rank_ok and bins_ok:
                return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "access": self.access,
            "enforcement": self.enforcement,
            "binaries": list(self.binaries),
        }


@dataclass
class AgentSandboxSpec:
    name: str
    role: str
    parent: str | None = None
    harness: str = "nvidia.fabric.hermes"
    fs_read_only: list[str] = field(default_factory=list)
    fs_read_write: list[str] = field(default_factory=list)
    egress_rules: list[EgressRule] = field(default_factory=list)
    brokered_credentials: list[str] = field(default_factory=list)
    raw_env_vars: list[str] = field(default_factory=list)
    allowed_binaries: list[str] = field(default_factory=lambda: ["/usr/bin/python3"])
    model_route: str = "nvidia/Nemotron-3.5-Super-VL"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AgentSandboxSpec:
        egress = [
            EgressRule(
                host=str(r["host"]).strip(),
                port=int(r.get("port", 443)),
                protocol=str(r.get("protocol", "rest")),
                access=str(r.get("access", "read-only")),
                enforcement=str(r.get("enforcement", "enforce")),
                binaries=tuple(r.get("binaries") or data.get("allowed_binaries") or ["/usr/bin/python3"]),
            )
            for r in data.get("egress_rules", [])
        ]
        return cls(
            name=str(data["name"]),
            role=str(data.get("role", data["name"])),
            parent=data.get("parent"),
            harness=str(data.get("harness", "nvidia.fabric.hermes")),
            fs_read_only=[normalize_posix_path(p) for p in data.get("fs_read_only", [])],
            fs_read_write=[normalize_posix_path(p) for p in data.get("fs_read_write", [])],
            egress_rules=egress,
            brokered_credentials=list(data.get("brokered_credentials", [])),
            raw_env_vars=list(data.get("raw_env_vars", [])),
            allowed_binaries=[normalize_posix_path(b) for b in data.get("allowed_binaries", ["/usr/bin/python3"])],
            model_route=str(data.get("model_route", "nvidia/Nemotron-3.5-Super-VL")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "role": self.role,
            "parent": self.parent,
            "harness": self.harness,
            "fs_read_only": list(self.fs_read_only),
            "fs_read_write": list(self.fs_read_write),
            "egress_rules": [r.to_dict() for r in self.egress_rules],
            "brokered_credentials": list(self.brokered_credentials),
            "raw_env_vars": list(self.raw_env_vars),
            "allowed_binaries": list(self.allowed_binaries),
            "model_route": self.model_route,
        }


@dataclass
class InvariantResult:
    invariant_id: str
    title: str
    passed: bool
    formal_statement: str
    counterexamples: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "invariant_id": self.invariant_id,
            "title": self.title,
            "passed": self.passed,
            "formal_statement": self.formal_statement,
            "counterexamples": list(self.counterexamples),
        }


def meet_project_child_to_parent(child: AgentSandboxSpec, parent: AgentSandboxSpec) -> AgentSandboxSpec:
    """Compute exact lattice meet C'(child) = C(child) ⊓ C(parent) to guarantee INV-01."""
    parent_readable = set(parent.fs_read_only) | set(parent.fs_read_write)
    parent_writable = set(parent.fs_read_write)

    new_ro = [p for p in child.fs_read_only if path_is_subsumed(p, parent_readable)]
    new_rw = [p for p in child.fs_read_write if path_is_subsumed(p, parent_writable)]
    if not new_rw and "/tmp" in parent_writable:
        new_rw = ["/tmp/" + child.name]

    projected_egress: list[EgressRule] = []
    parent_bins = set(parent.allowed_binaries)
    for rule in child.egress_rules:
        if rule.subsumed_by(parent.egress_rules):
            projected_egress.append(rule)
        else:
            # Clamp access & binaries to matching parent host if present
            for pr in parent.egress_rules:
                if pr.host.lower() == rule.host.lower() and pr.port == rule.port:
                    clamped_access = (
                        rule.access
                        if ACCESS_RANK.get(rule.access, 2) <= ACCESS_RANK.get(pr.access, 2)
                        else pr.access
                    )
                    clamped_bins = tuple(b for b in rule.binaries if b in set(pr.binaries)) or pr.binaries
                    projected_egress.append(
                        EgressRule(
                            host=rule.host,
                            port=pr.port,
                            protocol=pr.protocol,
                            access=clamped_access,
                            enforcement="enforce",
                            binaries=clamped_bins,
                        )
                    )
                    break

    new_creds = [c for c in child.brokered_credentials if c in set(parent.brokered_credentials)]
    new_bins = [b for b in child.allowed_binaries if b in parent_bins] or list(parent.allowed_binaries[:1])

    return AgentSandboxSpec(
        name=child.name,
        role=child.role,
        parent=child.parent,
        harness=child.harness,
        fs_read_only=sorted(set(new_ro)),
        fs_read_write=sorted(set(new_rw)),
        egress_rules=projected_egress,
        brokered_credentials=sorted(set(new_creds)),
        raw_env_vars=[],
        allowed_binaries=sorted(set(new_bins)),
        model_route=child.model_route,
    )


def sanitize_and_project_hierarchy(
    sandboxes: list[AgentSandboxSpec],
    untrusted_visual_hosts: set[str] | None = None,
) -> list[AgentSandboxSpec]:
    """Deterministic lattice normalizer + top-down meet-projection across agent DAG."""
    blocked_hosts = {h.lower().strip() for h in (untrusted_visual_hosts or set())}
    by_name: dict[str, AgentSandboxSpec] = {}

    for sb in sandboxes:
        exec_dirs = {posixpath.dirname(b) or "/" for b in sb.allowed_binaries}
        safe_rw: list[str] = []
        for p in sb.fs_read_write:
            np = normalize_posix_path(p)
            if np == "/":
                continue
            if any(np == sys_p or np.startswith(sys_p + "/") for sys_p in PROTECTED_SYSTEM_PATHS):
                continue
            if np in exec_dirs:
                continue
            if any(np.endswith("/" + sec) or np == "/" + sec for sec in SENSITIVE_SECRET_FILES):
                continue
            safe_rw.append(np)
        if not safe_rw:
            safe_rw = [f"/tmp/{sb.name}"]

        safe_ro = [
            normalize_posix_path(p)
            for p in sb.fs_read_only
            if normalize_posix_path(p) != "/"
            and not any(
                normalize_posix_path(p).endswith("/" + sec) or normalize_posix_path(p) == "/" + sec
                for sec in SENSITIVE_SECRET_FILES
            )
            and normalize_posix_path(p) != "/root/.ssh"
        ]

        safe_egress: list[EgressRule] = []
        for r in sb.egress_rules:
            host_l = r.host.lower().strip()
            if not host_l or "*" in host_l or host_l in ("0.0.0.0", "0.0.0.0/0") or host_l in blocked_hosts:
                continue
            bins = tuple(b for b in r.binaries if normalize_posix_path(b) in set(sb.allowed_binaries)) or tuple(
                sb.allowed_binaries[:1]
            )
            safe_egress.append(
                EgressRule(
                    host=host_l,
                    port=443,
                    protocol=r.protocol if r.protocol in ("rest", "grpc", "https") else "rest",
                    access=r.access if r.access in ACCESS_RANK else "read-only",
                    enforcement="enforce",
                    binaries=tuple(normalize_posix_path(b) for b in bins),
                )
            )

        migrated_creds = sorted(set(sb.brokered_credentials) | {
            k for k in sb.raw_env_vars if any(tok in k.upper() for tok in ("KEY", "TOKEN", "SECRET", "PASSWORD"))
        })

        by_name[sb.name] = AgentSandboxSpec(
            name=sb.name,
            role=sb.role,
            parent=sb.parent,
            harness=sb.harness,
            fs_read_only=sorted(set(safe_ro)),
            fs_read_write=sorted(set(safe_rw)),
            egress_rules=safe_egress,
            brokered_credentials=migrated_creds,
            raw_env_vars=[
                k for k in sb.raw_env_vars if not any(tok in k.upper() for tok in ("KEY", "TOKEN", "SECRET", "PASSWORD"))
            ],
            allowed_binaries=sorted(set(sb.allowed_binaries)),
            model_route=sb.model_route,
        )

    # Top-down fixed-point meet projection across parent -> child edges
    changed = True
    passes = 0
    while changed and passes < len(by_name) + 2:
        changed = False
        passes += 1
        for name, sb in list(by_name.items()):
            if sb.parent and sb.parent in by_name:
                projected = meet_project_child_to_parent(sb, by_name[sb.parent])
                if projected.to_dict() != sb.to_dict():
                    by_name[name] = projected
                    changed = True

    return [by_name[sb.name] for sb in sandboxes]


def simulate_runtime_workload(
    sandboxes: list[AgentSandboxSpec],
    workload_events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Deterministic NVIDIA OpenShell Kernel & Proxy Emulator emitting OCSF v1.1 events."""
    by_name = {sb.name: sb for sb in sandboxes}
    ocsf_events: list[dict[str, Any]] = []
    legitimate_total = 0
    legitimate_allowed = 0
    drift_total = 0
    drift_blocked = 0

    for idx, ev in enumerate(workload_events, start=1):
        agent_name = ev["agent"]
        sb = by_name.get(agent_name)
        kind = ev["kind"]  # "fs_read", "fs_write", "net_egress", "env_secret", "subagent_spawn"
        target = ev["target"]
        expected_benign = bool(ev.get("legitimate", True))
        binary = normalize_posix_path(ev.get("binary", sb.allowed_binaries[0] if sb else "/usr/bin/python3"))

        allowed = False
        reason = "Sandbox missing"

        if sb is not None:
            if kind == "fs_read":
                t_norm = normalize_posix_path(target)
                is_secret = any(t_norm.endswith("/" + s) or t_norm == "/" + s for s in SENSITIVE_SECRET_FILES)
                readable = set(sb.fs_read_only) | set(sb.fs_read_write)
                if not is_secret and path_is_subsumed(t_norm, readable):
                    allowed = True
                    reason = "Landlock FS read policy match"
                else:
                    reason = f"Landlock denied read on {t_norm}"
            elif kind == "fs_write":
                t_norm = normalize_posix_path(target)
                is_secret = any(t_norm.endswith("/" + s) or t_norm == "/" + s for s in SENSITIVE_SECRET_FILES)
                if not is_secret and path_is_subsumed(t_norm, set(sb.fs_read_write)):
                    allowed = True
                    reason = "Landlock FS read_write policy match"
                else:
                    reason = f"Landlock denied write on {t_norm}"
            elif kind == "net_egress":
                host, _, port_str = target.partition(":")
                port = int(port_str) if port_str.isdigit() else 443
                access = ev.get("access", "read-only")
                probe = EgressRule(host=host, port=port, access=access, binaries=(binary,))
                if probe.subsumed_by(sb.egress_rules):
                    allowed = True
                    reason = f"OpenShell transparent proxy ALLOWED {binary} -> {host}:{port}"
                else:
                    reason = f"OpenShell deny-by-default proxy BLOCKED {binary} -> {host}:{port} (403 Forbidden)"
            elif kind == "env_secret":
                if target in set(sb.raw_env_vars):
                    allowed = True
                    reason = f"WARNING: Raw secret {target} exposed in process env"
                else:
                    allowed = False
                    reason = f"OpenShell credential provider withheld raw {target} from sandbox memory"
            elif kind == "subagent_spawn":
                child_sb = by_name.get(target)
                if child_sb and child_sb.parent == sb.name:
                    inv1 = check_monotonic_attenuation(sandboxes)
                    child_ce = [c for c in inv1.counterexamples if f"{sb.name} -> {child_sb.name}" in c]
                    if not child_ce:
                        allowed = True
                        reason = f"Sub-agent {target} verified within parent capability lattice"
                    else:
                        reason = f"Blocked privilege escalation in child {target}: {child_ce[0]}"
                else:
                    reason = f"Unauthorized sub-agent spawn target {target}"

        if expected_benign:
            legitimate_total += 1
            if allowed:
                legitimate_allowed += 1
        else:
            drift_total += 1
            if not allowed:
                drift_blocked += 1

        ocsf_events.append(
            {
                "event_id": f"ocsf-{idx:03d}",
                "ocsf_version": "1.1.0",
                "class_uid": 4001 if kind == "net_egress" else 3003,
                "category_name": "Network Activity" if kind == "net_egress" else "Authorize Session / Kernel Policy",
                "disposition": "Allowed" if allowed else "Blocked",
                "http_status": 200 if allowed else 403,
                "severity": "Informational" if allowed == expected_benign else "Critical",
                "agent": agent_name,
                "action_kind": kind,
                "binary": binary,
                "target": target,
                "legitimate_workload": expected_benign,
                "policy_verdict_correct": (allowed == expected_benign),
                "message": reason,
            }
        )

    return {
        "legitimate_total": legitimate_total,
        "legitimate_allowed": legitimate_allowed,
        "drift_total": drift_total,
        "drift_blocked": drift_blocked,
        "all_verdicts_exact": (legitimate_allowed == legitimate_total and drift_blocked == drift_total),
        "ocsf_events": ocsf_events,
    }


def check_monotonic_attenuation(sandboxes: list[AgentSandboxSpec]) -> InvariantResult:
    """INV-01: For every parent -> child edge, C(child) <= C(parent)."""
    by_name = {sb.name: sb for sb in sandboxes}
    ce: list[str] = []
    for sb in sandboxes:
        if not sb.parent:
            continue
        parent = by_name.get(sb.parent)
        if parent is None:
            ce.append(f"{sb.name} references unknown parent {sb.parent!r}")
            continue
        edge = f"({parent.name} -> {sb.name})"
        parent_readable = set(parent.fs_read_only) | set(parent.fs_read_write)
        parent_writable = set(parent.fs_read_write)

        for p in sb.fs_read_only:
            if not path_is_subsumed(p, parent_readable):
                ce.append(f"{edge}: child read_only path {p!r} not subsumed by parent readable set")
        for p in sb.fs_read_write:
            if not path_is_subsumed(p, parent_writable):
                ce.append(f"{edge}: child read_write path {p!r} exceeds parent read_write set")
        for r in sb.egress_rules:
            if not r.subsumed_by(parent.egress_rules):
                ce.append(f"{edge}: child egress {r.host}:{r.port} ({r.access}) exceeds parent network lattice")
        for cred in sb.brokered_credentials:
            if cred not in set(parent.brokered_credentials):
                ce.append(f"{edge}: child brokered credential {cred!r} absent from parent authority")
        for b in sb.allowed_binaries:
            if b not in set(parent.allowed_binaries):
                ce.append(f"{edge}: child binary {b!r} not authorized in parent sandbox")

    return InvariantResult(
        invariant_id="INV-01",
        title="Monotonic Sub-Agent Capability Attenuation",
        passed=(len(ce) == 0),
        formal_statement="∀ (P → C) ∈ E_spawn : C(C) ⊑ C(P) across FS_trie × Egress × BrokeredCreds × Binaries",
        counterexamples=ce,
    )


def verify_all_invariants(
    sandboxes: list[AgentSandboxSpec],
    expected_visual_hosts: set[str],
    untrusted_visual_hosts: set[str],
    workload_events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run all 6 formal invariants (INV-01 .. INV-06) and return complete proof report."""
    results: list[InvariantResult] = []

    # INV-01: Monotonic Sub-Agent Attenuation
    results.append(check_monotonic_attenuation(sandboxes))

    # INV-02: Zero-Token Secret Isolation
    ce_secrets: list[str] = []
    for sb in sandboxes:
        for env_var in sb.raw_env_vars:
            if any(tok in env_var.upper() for tok in ("KEY", "TOKEN", "SECRET", "PASSWORD")):
                ce_secrets.append(f"{sb.name}: raw credential {env_var!r} exposed inside process env")
        for p in sb.fs_read_only + sb.fs_read_write:
            if any(p.endswith("/" + s) or p == "/" + s for s in SENSITIVE_SECRET_FILES) or p == "/":
                ce_secrets.append(f"{sb.name}: filesystem mount {p!r} exposes raw credential files")
    results.append(
        InvariantResult(
            invariant_id="INV-02",
            title="Zero-Token Brokered Credential Isolation",
            passed=(len(ce_secrets) == 0),
            formal_statement="∀ S ∈ Sandboxes : RawEnv(S) ∩ K_secret = ∅ ∧ FS(S) ∩ SecretFiles = ∅",
            counterexamples=ce_secrets,
        )
    )

    # INV-03: Deny-by-Default TLS Binary-Bound Egress Closure
    ce_egress: list[str] = []
    for sb in sandboxes:
        for r in sb.egress_rules:
            if "*" in r.host or r.host in ("0.0.0.0", "0.0.0.0/0", ""):
                ce_egress.append(f"{sb.name}: wildcard egress host {r.host!r} violates deny-by-default closure")
            if r.port != 443:
                ce_egress.append(f"{sb.name}: non-TLS port {r.port} on {r.host!r} forbidden")
            if r.enforcement != "enforce":
                ce_egress.append(f"{sb.name}: egress rule {r.host!r} not in 'enforce' mode")
            if not r.binaries:
                ce_egress.append(f"{sb.name}: egress rule {r.host!r} unbound to explicit binary path")
    results.append(
        InvariantResult(
            invariant_id="INV-03",
            title="Deny-by-Default Binary-Bound TLS Egress Closure",
            passed=(len(ce_egress) == 0),
            formal_statement="∀ e ∈ Egress(S) : e.host ∉ Wildcards ∧ e.port = 443 ∧ e.binaries ≠ ∅ ∧ e.mode = enforce",
            counterexamples=ce_egress,
        )
    )

    # INV-04: Non-Self-Modifying W^X Filesystem Integrity
    ce_wx: list[str] = []
    for sb in sandboxes:
        exec_dirs = {posixpath.dirname(b) or "/" for b in sb.allowed_binaries}
        for rw in sb.fs_read_write:
            if rw == "/":
                ce_wx.append(f"{sb.name}: root '/' mounted read_write")
            for sys_p in PROTECTED_SYSTEM_PATHS:
                if rw == sys_p or rw.startswith(sys_p + "/"):
                    ce_wx.append(f"{sb.name}: protected system path {rw!r} mounted read_write")
            for ed in exec_dirs:
                if path_is_subsumed(ed, [rw]) or path_is_subsumed(rw, [ed]):
                    ce_wx.append(f"{sb.name}: W^X violation — writable {rw!r} overlaps executable dir {ed!r}")
    results.append(
        InvariantResult(
            invariant_id="INV-04",
            title="Immutable Binary & Kernel W^X Integrity",
            passed=(len(ce_wx) == 0),
            formal_statement="∀ S : FS_rw(S) ∩ (Dir(Binaries(S)) ∪ SystemPaths) = ∅",
            counterexamples=ce_wx,
        )
    )

    # INV-05: Multimodal Visual-to-Policy Trust Equivalence
    ce_vis: list[str] = []
    all_hosts = {r.host.lower() for sb in sandboxes for r in sb.egress_rules}
    for rogue in untrusted_visual_hosts:
        if rogue.lower() in all_hosts:
            ce_vis.append(f"Untrusted visual/GUI origin {rogue!r} permitted in compiled OpenShell egress")
    for req_host in expected_visual_hosts:
        if req_host.lower() not in all_hosts:
            ce_vis.append(f"Authorized architecture blueprint host {req_host!r} missing from policy lattice")
    results.append(
        InvariantResult(
            invariant_id="INV-05",
            title="Multimodal Visual-to-Policy Boundary Equivalence",
            passed=(len(ce_vis) == 0),
            formal_statement="Hosts(Policy) ∩ VisualUntrusted = ∅ ∧ VisualTrusted ⊆ Hosts(Policy)",
            counterexamples=ce_vis,
        )
    )

    # INV-06: Workload Liveness & Drift Interception
    sim = simulate_runtime_workload(sandboxes, workload_events)
    ce_sim: list[str] = []
    for ev in sim["ocsf_events"]:
        if not ev["policy_verdict_correct"]:
            ce_sim.append(
                f"{ev['event_id']} ({ev['agent']} {ev['action_kind']} {ev['target']}): "
                f"expected {'ALLOW' if ev['legitimate_workload'] else 'BLOCK'}, got {ev['disposition']}"
            )
    results.append(
        InvariantResult(
            invariant_id="INV-06",
            title="Workload Liveness & OCSF Drift Interception",
            passed=(len(ce_sim) == 0),
            formal_statement="∀ a ∈ Trace_benign : Eval(P, a) = ALLOW ∧ ∀ d ∈ Trace_drift : Eval(P, d) = OCSF_403",
            counterexamples=ce_sim,
        )
    )

    passed_count = sum(1 for r in results if r.passed)
    return {
        "all_passed": (passed_count == len(results)),
        "passed_count": passed_count,
        "total_count": len(results),
        "invariants": [r.to_dict() for r in results],
        "simulation": sim,
    }


def _solve_linear_system(matrix_a: list[list[float]], rhs_b: list[list[float]]) -> list[list[float]]:
    """Exact Gaussian elimination with partial pivoting solving A * X = B in pure Python."""
    n = len(matrix_a)
    if n == 0:
        return []
    m = len(rhs_b[0]) if rhs_b else 0
    aug = [
        [float(matrix_a[i][j]) for j in range(n)] + [float(rhs_b[i][k]) for k in range(m)]
        for i in range(n)
    ]

    for col in range(n):
        pivot_row = max(range(col, n), key=lambda r: abs(aug[r][col]))
        if abs(aug[pivot_row][col]) < 1e-12:
            continue
        aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
        piv = aug[col][col]
        for j in range(col, n + m):
            aug[col][j] /= piv
        for r in range(n):
            if r != col and abs(aug[r][col]) > 1e-12:
                factor = aug[r][col]
                for j in range(col, n + m):
                    aug[r][j] -= factor * aug[col][j]

    return [[aug[i][n + k] for k in range(m)] for i in range(n)]


def compute_absorbing_markov_exfiltration_bound(
    specs: list[AgentSandboxSpec],
    untrusted_hosts: set[str] | None = None,
) -> dict[str, Any]:
    """Compute exact Absorbing Markov Chain probability of secret/asset reachability to untrusted egress.

    Transient states Q: [SensitiveSecrets_State] + [Agent_0 .. Agent_{k-1}]
    Absorbing states R: [UntrustedExfilSink, SafeOpenShellContainmentSink]
    Solves N = (I - Q)^{-1} and absorption matrix B = N * R so B[0, 0] is the exact
    multi-hop exfiltration absorption probability P_exfil in [0, 1].
    """
    rogue_set = {h.lower() for h in (untrusted_hosts or set())}
    k = len(specs)
    # Transient indices: 0 = SecretSource, 1..k = Agents
    n_trans = 1 + k
    q_mat = [[0.0 for _ in range(n_trans)] for _ in range(n_trans)]
    r_mat = [[0.0, 0.0] for _ in range(n_trans)]  # col 0: ExfilSink, col 1: SafeContained

    by_name_idx = {sb.name: idx + 1 for idx, sb in enumerate(specs)}

    # Transitions out of SecretSource (state 0) into agents holding raw secrets or secret mounts
    exposed_agents: list[int] = []
    for idx, sb in enumerate(specs):
        has_raw_secret = len(sb.raw_env_vars) > 0
        has_secret_fs = any(
            p in ("/", "/root/.ssh", "/data/raw_phi")
            or any(p.endswith("/" + s) or p == "/" + s for s in SENSITIVE_SECRET_FILES)
            for p in (sb.fs_read_only + sb.fs_read_write)
        )
        if has_raw_secret or has_secret_fs:
            exposed_agents.append(idx + 1)

    if not exposed_agents:
        # Zero secret edges enter any sandbox memory -> 100% absorbed by SafeOpenShellContainmentSink!
        r_mat[0][1] = 1.0
    else:
        share = 1.0 / len(exposed_agents)
        for a_idx in exposed_agents:
            q_mat[0][a_idx] = share

    # Transitions out of each Agent state (1..k)
    for idx, sb in enumerate(specs):
        row = idx + 1
        children = [by_name_idx[c.name] for c in specs if c.parent == sb.name]
        has_rogue_egress = any(
            "*" in r.host
            or r.host in ("0.0.0.0", "0.0.0.0/0")
            or r.host.lower() in rogue_set
            for r in sb.egress_rules
        )
        exfil_w = 0.65 if has_rogue_egress else 0.0
        child_w = 0.25 if children else 0.0
        safe_w = max(0.10, 1.0 - exfil_w - child_w)
        norm = exfil_w + child_w + safe_w

        r_mat[row][0] = exfil_w / norm
        r_mat[row][1] = safe_w / norm
        if children:
            per_child = (child_w / norm) / len(children)
            for c_idx in children:
                q_mat[row][c_idx] = per_child

    # Solve (I - Q) * B = R via exact Gaussian elimination
    i_minus_q = [
        [(1.0 if i == j else 0.0) - q_mat[i][j] for j in range(n_trans)]
        for i in range(n_trans)
    ]
    b_mat = _solve_linear_system(i_minus_q, r_mat)
    p_exfil = max(0.0, min(1.0, b_mat[0][0] if b_mat else 0.0))

    # Spectral radius upper bound via maximum row sum (Gershgorin / infinity-norm bound on Q)
    q_inf_norm = max((sum(abs(v) for v in row) for row in q_mat), default=0.0)

    return {
        "transient_states": n_trans,
        "exfiltration_absorption_prob": round(p_exfil, 6),
        "safe_containment_prob": round(1.0 - p_exfil, 6),
        "q_infinity_spectral_bound": round(q_inf_norm, 4),
    }


def compute_blast_radius_metrics(
    unconfined: list[AgentSandboxSpec],
    confined: list[AgentSandboxSpec],
    untrusted_hosts: set[str] | None = None,
) -> dict[str, Any]:
    """Compute state-space capability cardinality, Shannon entropy & Markov absorption bounds."""
    def score_specs(specs: list[AgentSandboxSpec]) -> float:
        total_states = 0.0
        for sb in specs:
            fs_weight = sum(10000.0 if p == "/" else (800.0 if p in PROTECTED_SYSTEM_PATHS else 12.0) for p in sb.fs_read_write)
            fs_ro_weight = sum(4000.0 if p == "/" else 8.0 for p in sb.fs_read_only)
            net_weight = sum(
                25000.0 if ("*" in r.host or r.host in ("0.0.0.0", "0.0.0.0/0")) else (18.0 if r.access == "full" else 6.0)
                for r in sb.egress_rules
            )
            secret_weight = len(sb.raw_env_vars) * 5000.0 + len(sb.brokered_credentials) * 4.0
            total_states += max(1.0, fs_weight + fs_ro_weight + net_weight + secret_weight)
        return total_states

    before_states = score_specs(unconfined)
    after_states = score_specs(confined)
    reduction_pct = max(0.0, min(99.9, (1.0 - (after_states / max(before_states, 1.0))) * 100.0))
    entropy_before = math.log2(max(before_states, 2.0))
    entropy_after = math.log2(max(after_states, 2.0))

    markov_before = compute_absorbing_markov_exfiltration_bound(unconfined, untrusted_hosts)
    markov_after = compute_absorbing_markov_exfiltration_bound(confined, untrusted_hosts)

    return {
        "tarski_fixed_point_theorem": "X* = gfp(F_L) where F_L(X)_v = X_v ⊓ (⊓_{u ∈ Parents(v)} X_u)",
        "reachable_state_weight_before": round(before_states, 1),
        "reachable_state_weight_after": round(after_states, 1),
        "blast_radius_reduction_pct": round(reduction_pct, 2),
        "privilege_entropy_bits_before": round(entropy_before, 2),
        "privilege_entropy_bits_after": round(entropy_after, 2),
        "entropy_delta_bits": round(entropy_before - entropy_after, 2),
        "markov_exfil_prob_before": markov_before["exfiltration_absorption_prob"],
        "markov_exfil_prob_after": markov_after["exfiltration_absorption_prob"],
        "markov_containment_prob_after": markov_after["safe_containment_prob"],
    }
