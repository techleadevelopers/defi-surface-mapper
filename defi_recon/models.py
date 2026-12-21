"""Shared dataclasses and JSONL helpers."""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Optional



def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class MintInfo:
    mint: str
    symbol: Optional[str] = None
    token2022: bool = False
    mint_authority: Optional[str] = None
    freeze_authority: Optional[str] = None
    decimals: Optional[int] = None
    metadata_uri: Optional[str] = None


@dataclass
class ProgramInfo:
    program_id: str
    label: Optional[str] = None
    verified_source: bool = False
    repo_url: Optional[str] = None
    source_status: Optional[str] = None
    source_commit: Optional[str] = None
    source_evidence: list[dict[str, Any]] = field(default_factory=list)
    deployment_evidence: list[dict[str, Any]] = field(default_factory=list)
    program_data: Optional[str] = None
    upgrade_authority: Optional[str] = None
    bytecode_hash: Optional[str] = None
    program_account_hash: Optional[str] = None
    idl_compatibility: dict[str, Any] = field(default_factory=dict)
    source_available: Optional[bool] = None
    verified_deployment: Optional[bool] = None
    evidence_provenance: dict[str, Any] = field(default_factory=dict)


@dataclass
class PoolInfo:
    account: str
    type: str = "unknown"
    lamports: int = 0
    owner_program: Optional[str] = None


@dataclass
class AuditFinding:
    auditor: str
    date: str
    finding: str
    severity: str
    remediated: bool = False
    reference: Optional[str] = None
    remediation_evidence: Optional[str] = None


@dataclass
class PublicIncident:
    date: str
    loss_usd: Optional[float] = None
    attacker_profit_usd: Optional[float] = None
    execution: Optional[str] = None
    post_mortem_confirmed: bool = False


@dataclass
class RiskSurface:
    price_sources: list[str] = field(default_factory=list)
    cache_window: Optional[str] = None
    rate_derivation: Optional[str] = None
    caps_per_tx: Optional[bool] = None
    cooldown: Optional[bool] = None
    pausable: Optional[bool] = None
    loss_absorber: Optional[str] = None
    duplicate_price_references: list[dict[str, Any]] = field(default_factory=list)
    stale_pricing: Optional[bool] = None
    share_accounting_consistent: Optional[bool] = None
    collateral_valuation_consistent: Optional[bool] = None
    liquidity_accounting_consistent: Optional[bool] = None
    cross_program_dependencies: list[dict[str, Any]] = field(default_factory=list)
    accounting_inconsistencies: list[dict[str, Any]] = field(default_factory=list)
    risk_correlation: list[dict[str, Any]] = field(default_factory=list)
    temporal_anomalies: list[dict[str, Any]] = field(default_factory=list)
    state_freshness: dict[str, Any] = field(default_factory=dict)
    reproduction_method: Optional[str] = None
    refutation_criterion: Optional[str] = None
    attestation_consistent: Optional[bool] = None
    bridge_state_consistent: Optional[bool] = None
    launch_state_consistent: Optional[bool] = None
    pool_reserves: Any = None
    pool_account: Optional[str] = None
    oracle_account: Optional[str] = None
    oracle_accounts: list[str] = field(default_factory=list)
    vault_account: Optional[str] = None
    vault_accounts: list[str] = field(default_factory=list)
    attestation_account: Optional[str] = None
    attestation_accounts: list[str] = field(default_factory=list)


@dataclass
class ReconRecord:
    id: str
    discovered_at: str = field(default_factory=now_iso)
    discovery_source: str = "manual"
    mints: list[MintInfo] = field(default_factory=list)
    programs: list[ProgramInfo] = field(default_factory=list)
    program_ids: list[str] = field(default_factory=list)
    pools: list[PoolInfo] = field(default_factory=list)
    architecture: str = "unknown"
    risk_surface: RiskSurface = field(default_factory=RiskSurface)
    audit: list[AuditFinding] = field(default_factory=list)
    public_incidents: list[PublicIncident] = field(default_factory=list)
    risk_score: int = 0
    queue: str = "inventory"
    relationships: list[dict[str, Any]] = field(default_factory=list)
    discovery_provenance: list[dict[str, Any]] = field(default_factory=list)
    documented_vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    incident_providers: list[dict[str, Any]] = field(default_factory=list)
    unverified_mentions: list[dict[str, Any]] = field(default_factory=list)
    candidate_kind: Optional[str] = None
    discovered_slot: Optional[int] = None
    protocol: Optional[str] = None
    resolution: Optional[str] = None
    resolution_source: Optional[str] = None
    resolution_evidence: bool = False
    resolution_reason: Optional[str] = None
    repo_url: Optional[str] = None
    source_repo_url: Optional[str] = None
    idl_url: Optional[str] = None
    idl_repo_url: Optional[str] = None
    artifact_source: Optional[str] = None
    deployment_binding: dict[str, Any] = field(default_factory=dict)
    idl: dict[str, Any] = field(default_factory=dict)
    source_snapshot: dict[str, Any] = field(default_factory=dict)
    contract_analysis: dict[str, Any] = field(default_factory=dict)
    search_evidence: list[dict[str, Any]] = field(default_factory=list)
    discovery_source_mode: Optional[str] = None
    low_confidence: bool = False
    discovery_diagnostics: list[dict[str, Any]] = field(default_factory=list)
    fork_accounts: list[str] = field(default_factory=list)
    fork_accounts_reason: Optional[str] = None
    simulation_script: Optional[str] = None
    dependency_graph: dict[str, Any] = field(default_factory=dict)
    risk_correlation: list[dict[str, Any]] = field(default_factory=list)
    temporal_state: dict[str, Any] = field(default_factory=dict)
    temporal_anomalies: list[dict[str, Any]] = field(default_factory=list)
    state_freshness: dict[str, Any] = field(default_factory=dict)
    precision_score: int = 0
    precision_breakdown: dict[str, float] = field(default_factory=dict)
    precision_gates: list[dict[str, Any]] = field(default_factory=list)
    evidence_basis: dict[str, list[str]] = field(default_factory=dict)
    evidence_origins: dict[str, list[str]] = field(default_factory=dict)
    evidence_intelligence: dict[str, Any] = field(default_factory=dict)
    gates_passed: bool = False
    confidence: str = "low"
    scheduler_priority: str = "P3"
    scheduler_queue: str = "unresolved"
    scheduler_cost: Any = "unknown"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d


@dataclass
class SimulationResult:
    fork: str = "local"
    donation_sol: Optional[float] = None
    rate_delta_pct: Optional[float] = None
    flash_loan_size_sol: Optional[float] = None
    pnl_usd: Optional[float] = None
    net_usd: Optional[float] = None
    pool_impact_pct: Optional[float] = None
    fees_costs_usd: Optional[float] = None
    reproduction: bool = False
    invariant_violated: bool = False
    artificial_conditions: Optional[bool] = None
    caps_bypassed: Optional[bool] = None
    error: Optional[str] = None
    status: str = "inconclusive"
    cloned_accounts: list[str] = field(default_factory=list)
    validator_command: list[str] = field(default_factory=list)
    command: list[str] = field(default_factory=list)
    simulation_script: Optional[str] = None
    simulation_script_sha256: Optional[str] = None
    simulation_script_version: Optional[str] = None
    script_hash: Optional[str] = None
    script_version: Optional[str] = None
    result_path: Optional[str] = None
    data_source: Optional[str] = None
    reference_only: bool = False
    declared: dict[str, Any] = field(default_factory=dict)
    observed: dict[str, Any] = field(default_factory=dict)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    economic: dict[str, Any] = field(default_factory=dict)
    independent_validation: dict[str, Any] = field(default_factory=dict)
    economic_validation: dict[str, Any] = field(default_factory=dict)
    # Explicit names for the evidence contract.  The shorter fields above are
    # retained for serialized/backwards-compatible callers.
    declared_result: dict[str, Any] = field(default_factory=dict)
    observed_state: dict[str, Any] = field(default_factory=dict)
    simulation_evidence: list[dict[str, Any]] = field(default_factory=list)
    economic_assessment: dict[str, Any] = field(default_factory=dict)
    execution_trace: dict[str, Any] = field(default_factory=dict)
    verification_level: str = "recon_only"
    verification_level_reason: str = "not_verified"
    fallback_used: Optional[str] = None
    autonomous_sequence_plan: dict[str, Any] = field(default_factory=dict)
    exploit_results: list[dict[str, Any]] = field(default_factory=list)
    execution_results: list[dict[str, Any]] = field(default_factory=list)
    inconclusive_scenarios: list[dict[str, Any]] = field(default_factory=list)
    not_executable_scenarios: list[dict[str, Any]] = field(default_factory=list)
    techniques_applied: list[dict[str, Any]] = field(default_factory=list)
    fork_receipt: dict[str, Any] = field(default_factory=dict)
    p3_executables: list[dict[str, Any]] = field(default_factory=list)
    p3_executable: dict[str, Any] = field(default_factory=dict)
    ai_generation: dict[str, Any] = field(default_factory=dict)
    hylo_runtime: dict[str, Any] = field(default_factory=dict)
    ai_security_analysis: dict[str, Any] = field(default_factory=dict)
    ai_enabled: bool = True
    ai_disabled_reason: Optional[str] = None
    autonomous_mode: str = "EXECUTION_READY"


@dataclass
class Hypothesis:
    text: str
    invariant: Optional[str] = None
    preconditions: list[str] = field(default_factory=list)
    counter_evidence: list[str] = field(default_factory=list)
    expected_outcome: Optional[str] = None
    reproduction_method: Optional[str] = None
    refutation_criterion: Optional[str] = None
    quality: float = 0.0

    def __str__(self) -> str:
        return self.text

    def __contains__(self, value: str) -> bool:
        return value in self.text


@dataclass
class FindingRecord:
    protocol_id: str
    hypothesis: str
    architecture: str = "unknown"
    architecture_basis: str = "not_verified"
    architecture_verified: bool = False
    program_ids: list[str] = field(default_factory=list)
    risk_surface: dict[str, Any] = field(default_factory=dict)
    contract_analysis: dict[str, Any] = field(default_factory=dict)
    source_snapshot: dict[str, Any] = field(default_factory=dict)
    idl_metadata: dict[str, Any] = field(default_factory=dict)
    repo_url: Optional[str] = None
    source_repo_url: Optional[str] = None
    idl_url: Optional[str] = None
    idl_repo_url: Optional[str] = None
    artifact_source: Optional[str] = None
    idl_resolution_status: Optional[str] = None
    artifact_blocking_reasons: list[str] = field(default_factory=list)
    evidence_provenance: dict[str, Any] = field(default_factory=dict)
    deployment_binding: dict[str, Any] = field(default_factory=dict)
    p3_research: dict[str, Any] = field(default_factory=dict)
    p3_executable: dict[str, Any] = field(default_factory=dict)
    p3_executables: list[dict[str, Any]] = field(default_factory=list)
    exploit_results: list[dict[str, Any]] = field(default_factory=list)
    ai_generation: dict[str, Any] = field(default_factory=dict)
    hylo_runtime: dict[str, Any] = field(default_factory=dict)
    ai_security_analysis: dict[str, Any] = field(default_factory=dict)
    hypothesis_inventory: dict[str, Any] = field(default_factory=dict)
    token_contract_catalog: dict[str, Any] = field(default_factory=dict)
    execution_results: list[dict[str, Any]] = field(default_factory=list)
    inconclusive_scenarios: list[dict[str, Any]] = field(default_factory=list)
    not_executable_scenarios: list[dict[str, Any]] = field(default_factory=list)
    techniques_applied: list[dict[str, Any]] = field(default_factory=list)
    ai_enabled: bool = True
    ai_disabled_reason: Optional[str] = None
    autonomous_mode: str = "EXECUTION_READY"
    autonomous_sequence_plan: dict[str, Any] = field(default_factory=dict)
    scan_state: str = "not_assessed"
    scan_counters: dict[str, int] = field(default_factory=dict)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    simulation: SimulationResult = field(default_factory=SimulationResult)
    execution_trace: dict[str, Any] = field(default_factory=dict)
    data_source: Optional[str] = None
    reference_only: bool = False
    limits_bypassed: Optional[bool] = None
    severity: str = "info"
    exploitable: bool = False
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    generated_at: str = field(default_factory=now_iso)
    verification: list[dict[str, Any]] = field(default_factory=list)
    documented_vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    documented_risk_score: int = 0
    contradictions: list[dict[str, Any]] = field(default_factory=list)
    incident_providers: list[dict[str, Any]] = field(default_factory=list)
    onchain_observation: dict[str, Any] = field(default_factory=dict)
    unverified_mentions: list[dict[str, Any]] = field(default_factory=list)
    state: str = "candidate"
    hypothesis_invariant: Optional[str] = None
    preconditions: list[str] = field(default_factory=list)
    counter_evidence: list[str] = field(default_factory=list)
    expected_outcome: Optional[str] = None
    reproduction_method: Optional[str] = None
    refutation_criterion: Optional[str] = None
    hypothesis_quality: float = 0.0
    economic_impact: dict[str, Any] = field(default_factory=dict)
    verification_gates: dict[str, Any] = field(default_factory=dict)
    evidence_basis: Optional[str] = None
    evidence_origins: list[str] = field(default_factory=list)
    evidence_intelligence: dict[str, Any] = field(default_factory=dict)
    fork_accounts: list[str] = field(default_factory=list)
    fork_accounts_reason: Optional[str] = None
    verification_level: str = "recon_only"
    verification_level_reason: str = "not_verified"
    fallback_used: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def verification_level_for_simulation(simulation: Any) -> tuple[str, str]:
    """Return the strongest level independently supported by a simulation."""
    status = getattr(simulation, "status", None)
    data_source = getattr(simulation, "data_source", None)
    error = getattr(simulation, "error", None)
    fallback_used = getattr(simulation, "fallback_used", None)
    if status == "dry_run":
        return "recon_only", error or ("dry_run" if status == "dry_run" else "simulation_unavailable")
    if error == "catalog_scenarios_not_executable":
        return "bytecode_only", "catalog_handlers_not_executable"
    # C is a fail-closed fallback, not proof that a synthetic simulation ran.
    # Only label it synthetic when there is an actual result to report.
    if fallback_used == "C":
        if getattr(simulation, "exploit_results", None):
            return "synthetic_simulation", "real_protocol_sequence_required"
        return "recon_only", "no_scenarios_executed"
    if status == "unavailable":
        return "recon_only", error or "simulation_unavailable"
    if data_source == "synthetic_fixture" or getattr(simulation, "reference_only", False):
        return "synthetic_simulation", error or "synthetic_fixture_not_promoted"
    if not getattr(simulation, "simulation_script", None):
        return "recon_only", error or "simulation_not_available"
    observed = getattr(simulation, "observed_state", None) or getattr(simulation, "observed", None)
    evidence = getattr(simulation, "simulation_evidence", None) or getattr(simulation, "evidence", None)
    independent = getattr(simulation, "independent_validation", None)
    net_usd = getattr(simulation, "net_usd", None)
    if net_usd is None and isinstance(getattr(simulation, "economic", None), dict):
        economic = simulation.economic
        net_usd = economic.get("net_usd")
        if net_usd is None and all(isinstance(economic.get(key), (int, float))
                                   for key in ("pnl_usd", "fees_costs_usd", "slippage_usd", "capital_usd")):
            net_usd = (economic["pnl_usd"] - economic["fees_costs_usd"]
                       - economic["slippage_usd"] - economic["capital_usd"])
    real_verified = (
        data_source == "operator_script" and status == "verified" and bool(observed) and bool(evidence)
        and isinstance(independent, dict) and independent.get("passed") is True
        and isinstance(net_usd, (int, float)) and net_usd > 0
        and getattr(simulation, "artificial_conditions", None) is False
    )
    if real_verified:
        if fallback_used == "B":
            return "real_verification", "operator_research_complete"
        return "real_verification", "operator_script_observed"
    return "recon_only", error or "operator_script_not_verified"


def write_jsonl(path: str, records: list[Any]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            obj = r.to_dict() if hasattr(r, "to_dict") else r
            f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def read_jsonl(path: str) -> list[dict[str, Any]]:
    out = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
    except FileNotFoundError:
        pass
    return out
