# PATH 2 security validation report

Date: 2026-12-17

## Result

The requested test command passes:

`python -m pytest tests -q` -> **107 passed**

Also passed:

- `python -m compileall -q defi_recon tests`
- `git diff --check`
- CLI/import paths covered by the existing pipeline tests

No static/type checker is configured in `requirements.txt` or repository
configuration. `mypy`, `ruff`, and external Solana validators were not claimed
as executed. No actual on-chain verification was performed.

## Files and execution paths reviewed

Reviewed the complete PATH 1 scope and all connected modules: discovery/RPC
adapters, entity resolution and source intelligence, architecture/risk surface,
graph and temporal enrichment, precision/queue/scheduler, hypothesis/static
analysis, caps, simulation templates/fork runner, scorer/economic verifier,
models, CLI, storage, metrics, config, environment template, case data, and
all tests.

The exercised data path remains:

`discovery -> enrichment -> architecture/risk surface -> precision/gates ->
queue -> hypothesis/static evidence -> cap check -> local-fork runner ->
finalizer -> economic assessment -> independent/provider/RPC annotation ->
serialization/storage`.

Promotion remains centralized in `phase2/scorer.py` and
`phase2/economic.py`. The new `phase2/state.py` centralizes valid states and
evidence-gated transitions.

## Adversarial scenarios executed

- Missing/unavailable freshness, missing fork accounts, malformed age values,
  missing simulation results, and incomplete hypotheses remain candidate or
  inconclusive.
- Conflicting/duplicate evidence is preserved and duplicate sources do not
  corroborate. Contradictory documented-vs-detector evidence blocks promotion.
- Precision boundary/config tests cover failed gates, invalid thresholds,
  NaN, unavailable state, deterministic repeatability, and legacy config.
- Hypothesis tests cover missing invariants, missing reproduction/refutation,
  counter-evidence, and inflated/non-finite quality.
- Economic tests cover positive gross/negative net, missing fees, non-finite
  values, invalid units/slippage/cost/state flags, artificial conditions, and
  successful simulation without invariant violation.
- Simulation tests cover dry-run, unavailable validator, non-zero validator,
  missing accounts, script failure/non-zero execution, missing/invalid result,
  inconclusive status, and retained execution context.
- State tests cover invalid transitions, required evidence for rejected and
  inconclusive states, technical/economic confirmation requirements, and JSON
  serialization of state/gates.

## Fixes made in PATH 2

1. Replaced GitHub requester `id()` tracking with callable identity tracking so
   reused Python object ids cannot leak rate-limit state between requesters.
   This fixed the PATH 1 combined-suite defect: 99 tests with 3 failures became
   107/107 passing.
2. Precision configuration now validates finite threshold/gate ranges and adds
   a failing configuration gate for invalid values. Invalid freshness values
   become zero confidence contribution rather than NaN propagation.
3. Non-finite hypothesis quality is normalized to zero.
4. Economic validation flags for units, slippage, costs, and state matching
   block economic confirmation when explicitly false.
5. Added centralized state transition validation for candidate,
   verified-invariant, economic-impact-confirmed, confirmed, rejected, and
   inconclusive states.
6. Fork simulations with no cloned accounts are explicitly inconclusive.
   Simulation results now retain cloned accounts, validator command, script,
   result path, and economic-validation context.
7. String environment booleans are parsed fail-closed; `SURFPOOL_ENABLED=false`
   no longer enables Surfpool merely because a binary path is configured.

## Evidence boundaries and limitations

The tests use mocked RPC/provider/validator behavior and temporary local result
files. They validate deterministic control flow and fail-closed classification;
they do not prove any protocol invariant on Solana mainnet, reproduce an actual
exploit, validate real token decimals/prices, or establish real economic PnL.

The operator-provided simulation script/result remains a trust boundary. The
pipeline now preserves context and requires verified status, reproduction,
invariant violation, cap bypass, valid economics, and no blocking evidence for
promotion, but cryptographic binding of result contents to every executed
transaction/account snapshot is not implemented.

Precision metadata is enforced when present in production records; direct
backward-compatible callers without precision metadata remain supported. PATH 3
could tighten the orchestration contract once downstream consumers migrate.

Metrics and historical records still accept legacy state names for compatibility;
canonical state migration and human review of old persisted findings remain
unresolved. Generated `__pycache__` artifacts are modified by test execution;
they are not source changes.

## Readiness assessment

The requested automated acceptance gates pass, and no tested critical promotion
bypass remains. Readiness is **conditionally acceptable for continued local
testing and PATH 3 review**, not a claim of protocol security or on-chain
verification. Human review is still required for simulation-result provenance,
real account snapshots, economic assumptions, and legacy persisted findings.
