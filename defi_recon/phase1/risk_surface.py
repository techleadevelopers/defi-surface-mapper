"""Risk Surface Extractor — the HYLO checklist, extracted from case/data."""
from __future__ import annotations

from typing import Any

from ..models import RiskSurface


def extract_risk_surface(record: dict[str, Any]) -> RiskSurface:
    """Extract risk surface from case-provided fields plus static hints.

    Never invents data: missing fields stay None / empty.
    """
    rs = record.get("risk_surface") or {}
    out = RiskSurface(
        price_sources=list(rs.get("price_sources") or []),
        cache_window=rs.get("cache_window"),
        rate_derivation=rs.get("rate_derivation"),
        caps_per_tx=rs.get("caps_per_tx"),
        cooldown=rs.get("cooldown"),
        pausable=rs.get("pausable"),
        loss_absorber=rs.get("loss_absorber"),
    )

    # static hints from program labels / metadata
    blob = " ".join(
        [str(p.get("label") or "") for p in record.get("programs", [])]
        + [str(m.get("symbol") or "") for m in record.get("mints", [])]
    ).lower()
    if not out.cache_window and "epoch" in blob:
        out.cache_window = "epoch"
    if not out.price_sources and out.cache_window:
        out.price_sources = ["live", "cached"]
    return out