"""Shared fail-closed evidence eligibility policy.

An HTTP success envelope is not evidence by itself. A source observation is
usable only when its status is successful and it carries a useful payload.
"""
from __future__ import annotations

from typing import Any


SUCCESS_STATUSES = frozenset({"ok", "verified", "resolved"})
NON_EVIDENCE_SOURCES = frozenset({
    "hypothesis", "reproduction", "refutation", "structured_enrichment",
})
PAYLOAD_KEYS = (
    "program_id", "id", "repo_url", "repository", "repo", "external_url",
    "url", "commit_hash", "pda", "mint", "verified", "idl", "payload", "data",
)


def evidence_source(item: dict[str, Any]) -> str:
    value = (item.get("source") or item.get("provider") or item.get("method") or
             item.get("resolution") or item.get("name"))
    return str(value or "").strip().lower()


def has_useful_payload(item: dict[str, Any]) -> bool:
    """Return whether the observation contains source-specific information."""
    for key in PAYLOAD_KEYS:
        value = item.get(key)
        if value is True or value not in (None, "", [], {}):
            return True
    return False


def is_usable_evidence(item: Any) -> bool:
    """Shared eligibility predicate for precision, provenance and findings."""
    if not isinstance(item, dict):
        return False
    status = str(item.get("status") or item.get("evidence_status") or "ok").strip().lower()
    source = evidence_source(item)
    return (status in SUCCESS_STATUSES and bool(source) and
            source not in NON_EVIDENCE_SOURCES and has_useful_payload(item))
