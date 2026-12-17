# PATH 1 audit handoff

Date: 2026-12-17

## Scope and execution

Inspected the complete repository: CLI, discovery sources and RPC adapters,
entity/source enrichment, risk surface and graph construction, temporal state,
precision and queueing, hypothesis/static analysis, caps, fork simulation,
economic assessment, verification, models, persistence, metrics, configuration,
case data, and tests.

The main execution path is:

`discover -> recon/enrichment -> architecture/risk surface -> precision and
queue -> verify -> hypothesis/static evidence -> caps -> fork simulation ->
finding finalization/economic assessment -> independent verification -> JSONL or
database persistence`.

Promotion state is created in `phase2/scorer.py`; economic promotion is applied
in `phase2/economic.py`. RPC and provider checks in `phase2/verification.py`
annotate the record after finalization, so they are not themselves a promotion
source. `phase1/precision.py` produces score, breakdown, gates, and confidence;
`phase1/queue.py` persists those fields into `ReconRecord` and routes candidates.

## Baseline

- Original suite: `95 passed` (`pytest -q tests/test_pipeline.py`).
- New adversarial suite after fixes: `4 passed`.
- `pytest -q` with both modules: `96 passed, 3 failed`. The three failures are
  legacy GitHub identity-cache/rate-state tests that pass when
  `tests/test_pipeline.py` runs alone. They share module-level cache state and
  are order-sensitive when a preceding test module is loaded. This is retained
  as an unresolved QA defect for PATH 2; no test was deleted or weakened.

## Defects fixed in PATH 1

1. Finalization could promote a positive, reproduced simulation despite
   contradictory documented-vs-detector evidence. Contradictions now remain in
   the finding and block promotion.
2. Finalization ignored an explicitly failed precision gate. When precision
   metadata is present, `gates_passed=False` is now a blocking reason.
3. Counter-evidence was preserved but did not block promotion. It now blocks
   confirmation and is exposed through `verification_gates`.
4. A simulation was considered eligible without constraining its fork identity.
   Only `local` and `surfpool` verified runs can promote.
5. Non-finite or malformed PnL/fees could enter economic classification.
   Invalid and non-finite values now become unknown and cannot confirm impact.
6. A failed validator process could be followed by execution of the simulation
   script. Non-zero validator exit now stops the run; timeout cleanup attempts
   to terminate the process.
7. On-chain confirmation matched any one expected account rather than all
   expected accounts. Confirmation now requires the expected account set.

Each fixed promotion gate records deterministic `verification_gates` and
`blocking_reasons` in the `FindingRecord`.

## Remaining risks for PATH 2

- The combined test suite has shared GitHub identity/rate-limit cache state and
  requires explicit isolation/reset between tests.
- The finalizer is called before `verify_finding`; PATH 2 should formalize the
  state machine so post-finalization verification can only add evidence or
  downgrade a state, never silently upgrade it.
- Simulation result JSON is structurally checked but is still operator-supplied;
  PATH 2 should bind result provenance to the executed script, fork identity,
  account snapshot, and invariant assertions.
- Precision is conditionally enforced for backward-compatible direct callers;
  PATH 2 should define the required metadata contract for production pipeline
  inputs and reject missing gate metadata at the orchestration boundary.
- Metrics currently recognize generic `confirmed`/`verified_invariant` values;
  PATH 2 should align metrics with the canonical state machine and evidence
  provenance.
- Persistence parity, malformed JSONL, duplicate records, and concurrent cache
  behavior need a dedicated adversarial matrix.

PATH 1 intentionally does not declare the audit complete. PATH 2 remains open
for the full adversarial matrix, state-machine enforcement, and further fixes.
