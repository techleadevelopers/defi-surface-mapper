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
    source_evidence: list[dict[str, Any]] = field(default_factory=list)
    deployment_evidence: list[dict[str, Any]] = field(default_factory=list)
    program_data: Optional[str] = None
    upgrade_authority: Optional[str] = None
    bytecode_hash: Optional[str] = None
    source_available: Optional[bool] = None
    verified_deployment: Optional[bool] = None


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


@dataclass
class ReconRecord:
    id: str
    discovered_at: str = field(default_factory=now_iso)
    discovery_source: str = "manual"
    mints: list[MintInfo] = field(default_factory=list)
    programs: list[ProgramInfo] = field(default_factory=list)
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
    resolution_reason: Optional[str] = None
    repo_url: Optional[str] = None
    search_evidence: list[dict[str, Any]] = field(default_factory=list)
    discovery_source_mode: Optional[str] = None
    low_confidence: bool = False
    discovery_diagnostics: list[dict[str, Any]] = field(default_factory=list)
    fork_accounts: list[str] = field(default_factory=list)
    simulation_script: Optional[str] = None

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
    pool_impact_pct: Optional[float] = None


@dataclass
class FindingRecord:
    protocol_id: str
    hypothesis: str
    evidence: list[dict[str, Any]] = field(default_factory=list)
    simulation: SimulationResult = field(default_factory=SimulationResult)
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

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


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
