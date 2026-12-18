) Commit + push no PC
powershell
cd C:\Users\Chainfx\Desktop\Photon\defi-recon

git status --porcelain
git diff --stat

git status --porcelain | Select-String -Pattern "__pycache__|\.pyc|\.env|helius|hunt_|findings|manual_overrides|recon_.*\.jsonl|\.db"

git add -A
git commit -m "fix: base58 program_id validation (placeholder -> unresolved/invalid_program_id, never reaches RPC/GitHub/cascade/search_evidence/finding); scorer._record_evidence_provenance ignores failure statuses and derives provenance from recon; finalize_finding enforces evidence_quality <-> direct consistency — 157 tests"
git push origin master
Se aparecer .pyc/__pycache__ não-ignorado:

powershell
git rm -r --cached __pycache__ defi_recon\__pycache__ defi_recon\phase1\__pycache__ defi_recon\phase2\__pycache__ tests\__pycache__ 2>$null
git add -A
git commit -m "..."
git push origin master
2) No Colab — pull + pytest
python
%cd /content/defi-surface-mapper
!git fetch origin && git reset --hard origin/master
!git log --oneline -3
!pip install -q -r requirements.txt pytest websocket-client
!python -m pytest tests -q
Esperado: 157 passed.

3) Re-rodar o fluxo
python
from dotenv import load_dotenv
import os
load_dotenv("/content/defi-surface-mapper/.env", override=True)

%cd /content/defi-surface-mapper
!python -m defi_recon.cli recon --input recon_candidates_incident.jsonl --out recon_incident.jsonl --manual-overrides manual_overrides.jsonl
!python -m defi_recon.cli verify --from-recon recon_incident.jsonl --manual-overrides manual_overrides.jsonl
4) Conferir
python
import json
rows = [json.loads(l) for l in open("recon_incident.jsonl") if l.strip()]
for r in rows:
    if r.get("resolution") == "resolved":
        print(r.get("protocol"), "| src:", r.get("resolution_source"))
        print("  evidence_basis:", r.get("evidence_basis"))
        print("  resolution_reason:", r.get("resolution_reason"))
        print("  search_evidence:", json.dumps(r.get("search_evidence"))[:500])
        print("---")
python
import glob, json, os
files = sorted(glob.glob("findings_*.jsonl"), key=os.path.getmtime, reverse=True)
for f in files[:7]:
    row = json.loads(open(f).readline())
    g = row.get("verification_gates") or {}
    print(f, "| state:", row.get("state"))
    print("  blocking:", g.get("blocking_reasons"))
    print("  evidence_basis:", row.get("evidence_basis"), "| origins:", row.get("evidence_origins"))
    print("  resolution_reason:", row.get("resolution_reason"))
O que observar

## Fork local (somente simulação autorizada)

No Colab, instale o validator oficial e confirme o binário antes de executar:

```bash
!sh -c "$(curl -sSfL https://release.anza.xyz/stable/install)"
!export PATH="$HOME/.local/share/solana/install/active_release/bin:$PATH"; \
  solana-test-validator --version
```

Alternativamente, use Surfpool:

```bash
!curl --proto '=https' --tlsv1.2 -sSfL https://run.surfpool.run/ | bash
!export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"; surfpool --version
```

O comando real, sem dry-run, pode ser executado no modo `--case` ou no fluxo
completo `--from-recon --no-dry-run`:

```bash
%env SOLANA_TEST_VALIDATOR_BIN=solana-test-validator
!python -m defi_recon.cli verify --case cases/lending_cdp.json --out findings_lending.jsonl --json
!python -m defi_recon.cli verify --from-recon recon_incident.jsonl --no-dry-run --json
```

O caso precisa fornecer `fork_accounts` e script/resultado de simulação. O
validator recebe `--reset --url mainnet-beta` e um `--clone` para cada conta;
`FORK_URL` define a origem passada ao validator no `--url` (default
`mainnet-beta`). Sem `--no-dry-run`, `verify --from-recon` permanece dry-run.

O resultado só é `simulation_verified` quando `status=verified`,
`reproduction=true` e `invariant_violated=true`. Confira também
`economic_impact.net_usd`, `state` e `verification_gates.blocking_reasons`.
Sem validator, contas, script ou resultado coerente, o finding permanece
candidate com `simulation_not_verified`; contas, comando, script e caminho do
resultado são preservados. O teste de fumaça é:

```bash
!python -m pytest tests/test_fork_smoke.py -q
```
