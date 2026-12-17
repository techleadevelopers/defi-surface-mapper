"""Safe, local-only simulation script templates."""
from __future__ import annotations

from pathlib import Path


_ROOT = Path(__file__).with_name("simulation_templates")


def template_for_architecture(architecture: str) -> str | None:
    normalized = (architecture or "").lower()
    name = "amm.py" if normalized == "amm" else "lst.py" if normalized in {"lst", "stake_pool"} else None
    path = _ROOT / name if name else None
    return str(path) if path and path.exists() else None
