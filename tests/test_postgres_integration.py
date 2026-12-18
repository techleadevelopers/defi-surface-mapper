import json
import os

import pytest

from defi_recon.storage import JsonlStorage, PostgresStorage, SqliteStorage


def test_jsonl_sqlite_postgres_payload_parity(tmp_path):
    if not os.environ.get("DATABASE_URL"):
        pytest.skip("DATABASE_URL is not configured")
    pytest.importorskip("psycopg2")

    record = {"id": "integration-parity", "state": "candidate",
              "evidence_basis": {"direct": [], "inferred": ["manual_override"]}}
    jsonl = JsonlStorage(str(tmp_path))
    sqlite = SqliteStorage(str(tmp_path / "parity.sqlite"))
    postgres = PostgresStorage(os.environ["DATABASE_URL"])
    jsonl.write("findings.jsonl", [record])
    sqlite.write("findings", [record])
    postgres.write("findings", [record])
    expected = json.loads(json.dumps(record, sort_keys=True))
    assert jsonl.read("findings.jsonl")[0] == expected
    assert sqlite.read("findings")[0] == expected
    assert postgres.read("findings")[-1] == expected
