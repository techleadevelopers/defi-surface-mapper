"""Safe, local-only simulation script templates."""
from __future__ import annotations

from pathlib import Path


_ROOT = Path(__file__).with_name("simulation_templates")


def template_for_architecture(architecture: str) -> str | None:
    normalized = (architecture or "").lower()
    name = {
        "amm": "amm.py",
        "lst": "lst.py",
        "stake_pool": "lst.py",
        "lending_cdp": "lending_cdp.py",
        "cdp_stable_lst": "lending_cdp.py",
        "bridge": "bridge.py",
        "launchpad": "launchpad.py",
    }.get(normalized)
    path = _ROOT / name if name else None
    return str(path) if path and path.exists() else None
