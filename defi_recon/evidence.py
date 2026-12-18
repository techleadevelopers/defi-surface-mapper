"""Shared fail-closed evidence eligibility policy.

An HTTP success envelope is not evidence by itself. A source observation is
usable only when its status is successful and it carries a useful payload.
"""
from __future__ import annotations

import hashlib
import json
from urllib.parse import urlsplit, urlunsplit
from typing import Any


SUCCESS_STATUSES = frozenset({"ok", "verified", "resolved"})
NON_EVIDENCE_SOURCES = frozenset({
    "hypothesis", "reproduction", "refutation", "structured_enrichment",
})
PAYLOAD_KEYS = (
    "program_id", "id", "repo_url", "repository", "repo", "external_url",
    "url", "commit_hash", "pda", "mint", "verified", "idl", "payload", "data",
)

_PROVENANCE_KEYS = frozenset({
    "source", "provider", "method", "name", "status", "evidence_status",
    "role", "retrieved_at", "observed_at", "timestamp", "date", "rpc",
    "url", "external_url",
})


def _artifact_payload(item: dict[str, Any]) -> dict[str, Any]:
    """Return stable content for hashing, excluding transport provenance."""
    return {key: value for key, value in item.items() if key not in _PROVENANCE_KEYS}


def artifact_sha256(item: Any) -> str | None:
    """Hash the substantive evidence artifact, not its provider envelope."""
    if not isinstance(item, dict):
        return None
    try:
        encoded = json.dumps(_artifact_payload(item), sort_keys=True,
                             separators=(",", ":"), ensure_ascii=False,
                             default=str).encode("utf-8")
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(encoded).hexdigest()


def _canonical_url(value: Any) -> str:
    try:
        parsed = urlsplit(str(value or "").strip().lower())
        if parsed.scheme and parsed.netloc:
            return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
    except ValueError:
        pass
    return str(value or "").strip().lower()


def evidence_intelligence(items: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Summarize correlated artifacts without treating them as corroboration.

    Exact artifacts are deduplicated for quality counting, while every input is
    retained in ``artifacts`` and conflicts are explicitly reported.  This is
    provenance intelligence only; it never establishes a protocol invariant.
    """
    artifacts: list[dict[str, Any]] = []
    by_hash: dict[str, dict[str, Any]] = {}
    by_identity: dict[str, set[str]] = {}
    duplicates: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    for index, item in enumerate(items or []):
        if not isinstance(item, dict):
            continue
        digest = artifact_sha256(item)
        source = evidence_source(item)
        identity = (_canonical_url(item.get("url") or item.get("external_url")) or
                    str(item.get("commit_hash") or source).strip().lower())
        entry = {"index": index, "sha256": digest, "source": source,
                 "identity": identity}
        if digest and digest in by_hash:
            by_hash[digest]["count"] += 1
            by_hash[digest]["sources"] = sorted(set(by_hash[digest]["sources"] + [source]))
            duplicates.append({"index": index, "sha256": digest,
                               "duplicate_of": by_hash[digest]["index"],
                               "source": source})
        elif digest:
            by_hash[digest] = {"index": index, "sha256": digest, "count": 1,
                               "sources": [source] if source else []}
            artifacts.append(by_hash[digest])
        else:
            artifacts.append({**entry, "count": 1, "sources": [source] if source else []})
        if identity:
            hashes = by_identity.setdefault(identity, set())
            if digest:
                hashes.add(digest)
    for identity, hashes in by_identity.items():
        if len(hashes) > 1:
            conflicts.append({"identity": identity, "sha256": sorted(hashes),
                              "status": "contradictory",
                              "reason": "correlated_sources_disagree"})
    distinct_artifacts = len({item["sha256"] for item in artifacts if item.get("sha256")})
    return {
        "artifacts": artifacts,
        "duplicates": duplicates,
        "conflicts": conflicts,
        "artifact_count": distinct_artifacts,
        "correlated_duplicate_count": len(duplicates),
        "independent_artifact_count": max(0, distinct_artifacts - len(conflicts)),
        "quality_signal": min(1.0, 0.5 + 0.1 * max(0, distinct_artifacts - 1))
                           if distinct_artifacts else 0.0,
    }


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
