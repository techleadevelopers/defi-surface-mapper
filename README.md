# DeFi Recon — Solana vulnerability reconnaissance & verification

Two-phase pipeline for discovering Solana protocols with financial logic and
verifying whether a price/rate manipulation is actually exploitable.

- **Phase 1 (recon)**: open universe. Discovery -> Entity Resolver ->
  Source Intelligence -> Architecture Mapper -> Risk Surface -> Audit Queue.
  Output: `recon.jsonl`.
- **Phase 2 (verification)**: closed target. Hypothesis -> Static Analysis ->
  Fork Simulation -> Cap Check -> Scorer -> `findings.jsonl`.

Read-only by default. No mainnet transactions are ever sent.
Fork simulation runs against a local `solana-test-validator` clone.

## Install

```
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Fase 1 (não precisa de chave; fontes vazias degradam para lista vazia)
python -m defi_recon.cli discover --out recon_candidates.jsonl
python -m defi_recon.cli recon --input recon_candidates.jsonl --out recon.jsonl

# Fase 2 com o caso HYLO, dry-run (sem fork, sem rede de escrita)
python -m defi_recon.cli verify --case cases/hylo.json --dry-run

# Testes
python -m pytest tests -q
```