# DeFi Surface Mapper

Reconhecimento e verificação de superfícies de risco financeiro em programas Solana.
O sistema é read-only por padrão: consulta RPCs, fontes públicas e artefatos locais,
sem enviar transações à mainnet. Simulações usam validator local.

O fluxo autônomo possui dois modos: `ANALYSIS_READY` coleta IDL/source,
analisa superfícies e chama o OpenRouter para gerar candidatos P3, mas não
assina nem executa transações e permanece em C. `EXECUTION_READY` exige
binding IDL/deploy, contas, decoder, liquidez local e `fork_reset`; somente
esse modo chama o executor. B continua exigindo estado observado, evidência,
validação independente, `net_usd > 0` e `artificial_conditions=false`.

## Objetivo e estado atual

O pipeline transforma um universo aberto de programas em findings reproduzíveis:

- descoberta por deploy events, RPC, launchpads e providers existentes;
- resolução de Mint, Program ID, Pool, Vault e Oracle;
- source/IDL, ProgramData, upgrade authority, hash de bytecode e metadados;
- detectores de preço, cache, taxa, caps, contabilidade, liquidez e dependências;
- verificação independente, freshness, unidades, update rules, contradições e invariantes;
- correlação de auditorias/incidentes em documented_vulnerabilities[];
- persistência compatível em JSONL, SQLite e PostgreSQL opcional.

Dado ausente não é seguro. Falha de RPC preserva findings anteriores; fallback nunca
confirma sozinho; indicadores sem prova permanecem unverified.

## Fluxo lógico

~~~text
discover → providers → dedupe/provenance → recon_candidates.jsonl
recon    → entity resolver → source intel → architecture
         → risk surface/graph → risk queue → recon.jsonl
verify   → hypotheses → static evidence → independent verification
         → fork simulation → cap check → scorer → findings.jsonl
~~~

discover opera em universo aberto. recon enriquece e prioriza. verify opera em caso
fechado e só confirma com evidência reproduzível compatível com o detector.

## Instalação e CLI

~~~powershell
python -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env

python -m defi_recon.cli discover --out recon_candidates.jsonl
python -m defi_recon.cli recon --input recon_candidates.jsonl --out recon.jsonl
python -m defi_recon.cli verify --from-recon recon.jsonl
python -m defi_recon.cli verify --case cases/hylo.json --dry-run --out findings.jsonl
python -m defi_recon.cli storage import --from findings.jsonl --to sqlite
~~~

### Add Solana Entity

`override add` adiciona um program ID, mint ou pool Solana sem assumir dados não
fornecidos pelo operador. Endereços são validados como base58 Solana; `0x...`
é rejeitado. Pools só são gravados quando o parser RPC reconhece o layout e
confirma owner e dois mints.

~~~powershell
python -m defi_recon.cli override add --protocol kamino --program-id <program_id> --out manual_overrides.jsonl --json
python -m defi_recon.cli override add --mint <mint> --out manual_overrides.jsonl --json
python -m defi_recon.cli override add --pool <pool_account> --out manual_overrides.jsonl --json
python -m defi_recon.cli override list --json
python -m defi_recon.cli override remove <id>
~~~

O registro é idempotente por ID, program ID ou mint. O override padrão usa
`resolution_source: manual_override`, evidência `inferred` e origem
`manual_override`; não cria fonte independente nem confirmação técnica.
O arquivo também persiste `program_ids: [<base58>]` e `architecture` quando
informados. O recon propaga esses campos ao `ReconRecord`/`FindingRecord` e
inclui os program IDs nas contas do fork sem promover a proveniência manual a
`direct`.

Com `--json`, `discover`, `recon` e `verify` produzem JSON consumível sem
mensagens humanas no stdout. O contrato inclui `id`, `protocol`, `program_ids`,
`mints`, `architecture`, `resolution`, `resolution_source`, `evidence_basis`,
`evidence_origins`, `precision_score`, `precision_breakdown`, `confidence`,
`gates_passed`, `blocking_reasons`, `risk_surface`, `state`, `queue` e
`scheduler_priority`; findings também incluem `economic_impact` e
`verification_gates`.

discover, recon e verify permanecem compatíveis. dry-run evita fork e escritas.
A migração de storage é explícita e não altera o JSONL de origem.

### Reproducible build com solana-verify

Durante o enrichment, quando existe um repositório de código, o pipeline tenta
executar:

~~~text
solana-verify verify-from-repo <repo_url> --program-id <program_id>
~~~

O hash do executável produzido é comparado ao `bytecode_hash` extraído do
`ProgramData` on-chain. O binário pode ser indicado por `SOLANA_VERIFY_BIN`;
sem essa variável, o pipeline procura `solana-verify` no `PATH`. O timeout
padrão é 900 segundos e pode ser ajustado com `SOLANA_VERIFY_TIMEOUT`.

Workspaces Rust com mais de um target precisam de uma seleção explícita. Nesse
Antes de chamar `solana-verify`, o pipeline testa automaticamente `docker info`
e `docker run --rm hello-world`. Se Docker nÃ£o conectar, `unshare` for
bloqueado ou o container nÃ£o iniciar, registra `docker_unavailable`, nÃ£o chama
`verify-from-repo` e usa automaticamente o fallback local com `cargo build-sbf`.
NÃ£o existe flag de CLI para pular Docker; `SOLANA_VERIFY_DISABLE=1` Ã© apenas um
override opcional de ambiente.

caso, configure `SOLANA_VERIFY_LIBRARY_NAME` com o `lib name` confirmado no
`Cargo.toml` do programa. O pipeline nunca escolhe o primeiro target por
heurística; sem essa configuração, a ambiguidade permanece bloqueada.

Pré-requisitos: `solana-verify`, Rust/Cargo e as ferramentas Solana/BPF
compatíveis com o repositório. Docker pode ser necessário conforme o projeto
e o toolchain usado pelo build. O processo pode clonar e compilar o repositório
em cache, mas não envia transações nem altera a rede.

Resultados são fail-closed: hash igual produz `idl_compatibility.status=verified`;
hash diferente produz `unverified/hash_mismatch`; ausência do binário produz
`unverified/verifier_unavailable`; erro de compilação produz
`unverified/build_failed`. Nenhum desses estados promove o planner para execução.
O comando não inventa hash quando a saída do verifier não contém um hash
SHA-256 identificável.

### Runtime oficial no Fly.io

#### Fly.io sem Docker

As Machines do Fly.io rodam em uma VM Firecracker e normalmente não possuem
`docker` nem `dockerd`. Por isso `solana-verify verify-from-repo` não deve ser
invocado diretamente nessa VM: o pipeline testa `docker info` antes e registra
`docker_unavailable`. O fallback é um build local com `cargo-build-sbf`, que
continua fail-closed e normalmente retorna `hash_mismatch` quando o artefato
não reproduz exatamente o ELF on-chain.

`SOLANA_VERIFY_IMAGE` só é usado quando Docker está funcional. Uma imagem
pré-construída ainda precisa ser carregada pelo Docker para o comando
`verify-from-image`; sem Docker o resultado é `image_unavailable` e o pipeline
continua pelo build local. `SOLANA_VERIFY_BASE_IMAGE` é acrescentado ao
`verify-from-repo` quando configurado; sem ele, uma falha de autodetecção da
versão Solana é registrada como `base_image_missing`.

O caminho da configuração da CLI é diagnosticado em `solana_config.path`. Se
`config.yml` não existir, o finding registra `solana_config_missing`; isso não
é confundido com `docker_unavailable` nem com falha de compilação. Os estados
possíveis da verificação são `verified`, `hash_mismatch`, `build_failed`,
`base_image_missing`, `image_unavailable` e `solana_config_missing`, sem
promover um resultado inconclusivo para execução.

O `Dockerfile` usa `python:3.12-slim-trixie`, cuja glibc Ã© compatÃ­vel com o
binÃ¡rio distribuÃ­do, e baixa o `solana-verify` 0.6.1 como
`bin/solana-verify-linux-x86_64.zip` diretamente do `raw.githubusercontent.com`.
O binario nao e compilado durante o build: nao existe `cargo install
solana-verify` nem stage Rust. Esse arquivo nao e um asset de GitHub Release;
nao use `/releases/download` para baixa-lo.

O `Dockerfile` Ã© a imagem Ãºnica do runtime oficial. Ela inclui Python, o
toolchain Solana/SBF, `solana-verify` e inicia o serviÃ§o HTTP na porta 8080.
O Colab nÃ£o participa da execuÃ§Ã£o oficial; pode apenas chamar a API e observar
o JSON retornado.

Depois de autenticar o `flyctl` e configurar os secrets, publique e escale para
duas Machines:

~~~bash
fly launch --no-deploy --copy-config --name defi-recon
fly secrets set SOLANA_RPC_URL="..." HELIUS_API_KEY="..."
fly deploy
fly scale count 2
fly status
~~~

As duas Machines sÃ£o rÃ©plicas do mesmo runtime HTTP. Um worker separado exige
uma fila e coordenaÃ§Ã£o persistente, que nÃ£o sÃ£o inventadas nesta configuraÃ§Ã£o.
O fork local e qualquer transaÃ§Ã£o adversarial continuam restritos Ã  Machine,
enquanto RPCs remotos sÃ£o somente leitura.

### Frontend local

O frontend é uma UI fina sobre o mesmo runtime do CLI. Ele exige `Program ID`,
aceita protocolo, arquitetura, repositório e fonte oficial como contexto opcional,
e executa `recon` seguido de `verify --from-recon`. Campos opcionais vazios não
inventam dados: o runtime tenta classificar/enriquecer e mantém o fallback B → A → C.
O adaptador HTTP não reimplementa recon/verify: ele cria um input temporário e
invoca `python -m defi_recon.cli recon` e `python -m defi_recon.cli verify` como
subprocessos, retornando os mesmos JSONs usados no terminal.

~~~powershell
python -m defi_recon.cli serve
# abra http://127.0.0.1:8787
~~~

O endpoint `POST /api/analyze` retorna recon, findings e o diagnóstico dos
subprocessos do CLI. `dry_run: true` valida o fluxo sem iniciar o fork local.

### Contrato de `evidence_basis`

No `ReconRecord`, `evidence_basis` e `evidence_origins` são mapas:

~~~json
{"direct": ["idl_catalog"], "inferred": ["structured_enrichment"]}
~~~

Uma origem só é utilizável quando o status é `ok`, `verified` ou `resolved` e o
item contém payload útil da fonte. Status de falha, resposta vazia e hipóteses
nunca são evidência utilizável. Em `FindingRecord`, `evidence_basis` é
intencionalmente escalar: `direct` se houver origem direct utilizável, senão
`inferred` quando houver apenas contexto inferido, ou `null` quando não houver
base. `finalize_finding` faz essa conversão de modo determinístico; uma lista
direct previamente declarada no recon não recria evidência sem uma observação
utilizável correspondente.

### Modos explícitos de descoberta

O modo padrão `all` mantém o fluxo compatível e combina incidentes, eventos e
seeds de launchpad. Os modos especializados gravam arquivos separados:

**Incidentes (HYLO):**
~~~powershell
$env:INCIDENT_DISCOVERY_TERMS = "hylo"
python -m defi_recon.cli discover --mode incident
python -m defi_recon.cli recon --input recon_candidates_incident.jsonl --out recon.jsonl
python -m defi_recon.cli verify --from-recon recon.jsonl
~~~

**Novos mints/programas:**
~~~powershell
# Opção A: webhook JSONL exportado pelo Helius
$env:HELIUS_WEBHOOK_FILE = "webhook_events.jsonl"
# Opção B: logsSubscribe; HELIUS_API_KEY permite derivar a URL padrão
$env:HELIUS_LOGS_WS_URL = "wss://mainnet.helius-rpc.com/?api-key=$env:HELIUS_API_KEY"
python -m defi_recon.cli discover --mode new-mints
python -m defi_recon.cli recon --input recon_candidates_new_mints.jsonl --out recon.jsonl
python -m defi_recon.cli verify --from-recon recon.jsonl
~~~

Sem webhook/websocket, `new-mints` também consulta `getProgramAccounts` em
`RAYDIUM_PROGRAM_IDS`, `ORCA_PROGRAM_IDS` e `METEORA_PROGRAM_IDS`, preservando
owner, slot e provenance. A ausência dessas fontes aparece no diagnóstico como
`empty` com motivo, nunca como sucesso silencioso. O objetivo operacional é o
conjunto de candidatos `event`/`pool_provider`, não o caso HYLO.

`new-mints` ingere `initializeMint`/`initializeMint2`, deploy BPF e criação de
pools, preservando `kind`, `source: event`, `slot` e `tx`. O `recon` executa
enrichment de entidade, architecture, risk surface e contas para fork antes da
fila. É possível combinar arquivos com `recon --input incident.jsonl
--input events.jsonl` (ou uma lista separada por vírgulas). `token_only` e
`unknown` permanecem em `inventory` e não vão para `verify`; incidentes sem ID
Solana geram `unresolved`, deixando a resolução protocolo→program ID para o
enrichment posterior.

### Recon aberto para alvos novos

Para investigar protocolos ainda não conhecidos, configure um launchpad ou outro
program owner no `.env` e mantenha um RPC read-only:

~~~powershell
LAUNCHPAD_PROGRAM_ID=6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P
python -m defi_recon.cli discover --out recon_candidates.jsonl
python -m defi_recon.cli recon --input recon_candidates.jsonl --out recon.jsonl
~~~

`discover` usa `getProgramAccounts`, preserva `source`, `slot` e provenance, e
deduplica contas encontradas por múltiplos RPCs. `recon` resolve as contas como
programa/owner e pool candidato, classifica a arquitetura e aplica a fila:

Além da opção seed-based de launchpad, `helius_webhook`/`events` ingere eventos
de `initializeMint`/`initializeMint2`, deploy BPF `DeployWithMaxDataLen` e criação
de pools Raydium/Orca/Meteora. O provider opcional `logs_subscribe` usa uma janela
limitada de `logsSubscribe`; todos produzem o mesmo candidato `{kind, id, source,
slot, tx}` e passam pelo mesmo dedupe/provenance.

- `token_only` fica em `inventory` e nunca é enviado a `verify`;

O foco principal também inclui contratos de `token_contract`, `stablecoin` e
`meme`. Eles são diferentes de um mint SPL simples: o runtime lê o IDL e o
snapshot do repositório, preserva todas as instruções e inventaria superfícies
de mint/burn, authorities, freeze/pause/blacklist, fees/taxes, upgrades,
oráculos/preço, colateral e flash liquidity quando presentes. O inventário
gera hipóteses de pesquisa sobre supply, privilégios, contabilidade, valuation
e atomicidade; não afirma uma vulnerabilidade sem execução e evidência.

AMM, lending/CDP, stake pool, launchpad e bridge continuam como arquiteturas
especializadas auxiliares. A confirmação de qualquer hipótese segue os mesmos
gates: pesquisa da sequência, fork local, assinatura local, estado observado,
validação independente e modelo econômico fail-closed.
- `financial`/arquiteturas financeiras atingem `verify` somente quando o score
  ultrapassa `phase1.risk_queue.threshold`;
- `unknown` permanece em `inventory` até haver evidência suficiente;
- somente candidatos na fila `verify` devem ser encaminhados à fase fechada:
  `python -m defi_recon.cli verify --case <case.json>`.

O fluxo aberto não presume que uma conta de launchpad seja um pool financeiro:
ownership é evidência de relação, enquanto a função econômica continua sujeita
à resolução de entidade, source intelligence e detectors da risk surface.

`verify --from-recon` é o orquestrador Fase 1→Fase 2: lê apenas registros com
`queue: verify`, processa cada candidato em dry-run e grava `findings_<id>.jsonl`.
Candidatos em `inventory`, incluindo `token_only`, não entram na fila. Para
descoberta orientada por incidentes, habilite `incidents` em
`phase1.discovery.sources` e informe `INCIDENT_DISCOVERY_TERMS`; IDs Solana
explicitamente citados viram candidatos `source: incident` com reference, data e
provenance preservados. A opção seed-based `launchpad` continua independente.

`verify_ready` é exatamente a contagem de `queue: verify`. Recon e verify
deduplicam candidatos pelo id estável (ou por program/mint/pool quando não há
id), e uma segunda execução reutiliza o mesmo arquivo de finding em vez de
criar sufixos ou findings duplicados.

Um override manual aplicado durante recon/verify é uma decisão operacional
explícita: ele resolve o candidato e o coloca em `queue: verify`. Sem esse
override, registros em `queue: research` não são processados por
`verify --from-recon`.

## Arquitetura e funções

### Entrada

- defi_recon/cli.py: configura ambiente, normaliza casos, conecta fases e preserva CLI.
- defi_recon/models.py: contratos MintInfo, ProgramInfo, PoolInfo, RiskSurface,
  ReconRecord, FindingRecord e helpers JSONL.
- config.yaml/.env.example: providers, thresholds, pesos, RPCs, TTL, fork e storage.

### Fase 1 — Recon

| Módulo | Funções | Lógica |
|---|---|---|
| phase1/discovery.py | run_discovery, dedupe, discover_from_deploy_events, discover_from_rpc_program | Agrega candidatos e mescla sources/provenance sem duplicação. |
| phase1/entity_resolver.py | build_entity, resolve_mint, resolve_program, resolve_pools, resolve_relationships | Owner/authority/conta decodificada pode ser confirmed; indícios são inferred com confidence e basis. Nome nunca prova ownership. |
| phase1/source_intel.py | attach_source_intel, inspect_program_deployment, inspect_public_source, search_incidents, build_documented_vulnerabilities | Une source/IDL a deployment e preserva bytecode, metadados e citações. |
| phase1/architecture.py | classify_architecture, is_financial | Classifica o papel do programa. |
| phase1/risk_surface.py | extract_risk_surface, detect_accounting_inconsistencies, build_cross_program_graph | Extrai detectores e paths cross-program. |
| phase1/queue.py | score_risk, route_to_queue, apply_queue | Aplica scoring e prioriza revisão/verificação. |

### Fase 2 — Verification

| Módulo | Funções | Lógica |
|---|---|---|
| phase2/hypothesis.py | generate_hypotheses | Deriva hipóteses dos detectores ativos. |
| phase2/static_analysis.py | analyze_static | Relaciona hipótese, auditoria, source e evidência estática. |
| phase2/verification.py | verify_finding, collect_source_evidence, check_freshness, check_economic_quantity, check_update_rules | Reconsulta fontes independentes e registra tempo, unidades, regras e conflitos. |
| phase2/fork_sim.py | run_simulation, build_clone_args | Reproduz localmente quando possível. |
| phase2/cap_check.py | check_caps | None é dado indisponível, não sucesso. |
| phase2/scorer.py | score_documented_vulnerabilities, severity_from_pnl, finalize_finding | Combina impacto, detector e documentação. |

## Evidência e ciclo documentado

Relações usam status, confidence e basis. confirmed exige evidência direta e
reproduzível; inferred é associação plausível, mas não provada. Falha de fonte não
apaga observação anterior nem a promove. Nome semelhante nunca prova associação.

source_available, source_status e verified_deployment são distintos. Um repositório
público não prova correspondência com o deployment on-chain. A inspeção preserva
ProgramData, upgrade authority, bytecode hash e metadados. Retrieval failure é
diferente de source unavailable.

documented_vulnerabilities[] é aditivo ao JSONL:

~~~json
{
  "source": "audit|incident|report|postmortem",
  "reference": "https://example.invalid/report",
  "date": "2026-07",
  "title": "stale LST price within epoch",
  "severity_at_reporting": "low",
  "severity_current": "critical",
  "remediated": false,
  "remediation_evidence": null,
  "exploited_in_incident": true,
  "incident_date": "2026-08",
  "matched_risk_surface": ["cache_window:epoch", "price_sources:2"],
  "status": "documented_and_exploited",
  "evidence_basis": "direct",
  "verified_by": "primary"
}
~~~

documented_unfixed + detector ativo confirma diretamente. documented_fixed +
detector ativo registra contradictions[]. documented_and_exploited no mesmo
protocolo/versão tem severidade mínima high e pode chegar a critical com impacto
reproduzido. matched_risk_surface só recebe detectores que dispararam. Sem URL e
data, o item é unverified_mention e nunca confirma. Ausência de notícia não mitiga.

## Incident intelligence

search_incidents é plugável e cacheado: DefiLlama e Rekt são camadas estruturadas
primárias; Google News RSS e GitHub são fallback textual; Helius verifica anomalia
on-chain, mas não substitui citação pública. URL e data são obrigatórios. Fallback
mantém confirmed_by_fallback: false e verified_by: fallback. O cache por provider e
consulta respeita INCIDENT_CACHE_TTL; toggles desligam providers.

## Scoring, storage e configuração

phase1.scoring pondera preço duplicado, cache, taxas, caps, auditoria e incidente;
phase1.risk_queue decide a fila, não a explorabilidade. Verification separa
observação, validação independente, reprodução por invariante/fork e classificação.
documented_and_exploited tem peso alto; documented_unfixed confirma quando detector
casa; documented_fixed com detector aumenta risco. Notícia sozinha nunca torna
exploitable=true.

storage.py define Storage:
- JsonlStorage: default, DEFI_RECON_STORAGE=jsonl, formato atual.
- SqliteStorage: defi_recon.db ou DEFI_RECON_SQLITE_PATH, tabelas recon, findings,
  documented_vulnerabilities e incident_cache, com payload JSON.
- PostgresStorage: somente com DEFI_RECON_STORAGE=postgres e DATABASE_URL; requer
  psycopg2 separado.

~~~powershell
$env:DEFI_RECON_STORAGE = "sqlite"
$env:DEFI_RECON_SQLITE_PATH = "defi_recon.db"
pip install psycopg2-binary  # somente PostgreSQL
$env:DEFI_RECON_STORAGE = "postgres"
$env:DATABASE_URL = "postgresql://user:pass@host/db"
~~~

## Fork local: bootstrap e smoke test

O fork é exclusivamente local. O código atual executa `solana-test-validator`
ou Surfpool, clona os valores de `fork_accounts` e executa um script de caso;
nunca envia uma transação para a mainnet. A instalação abaixo é adequada para
um runtime Linux/Colab.

### Instalação no Colab

Opção oficial via instalador Agave (o pacote inclui
`solana-test-validator`):

~~~bash
!sh -c "$(curl -sSfL https://release.anza.xyz/stable/install)"
!export PATH="$HOME/.local/share/solana/install/active_release/bin:$PATH"; \
  solana-test-validator --version
~~~

Instalação explícita do tarball oficial, com versão fixada pelo operador:

~~~bash
AGAVE_VERSION=v4.5.1
wget -q "https://github.com/anza-xyz/agave/releases/download/${AGAVE_VERSION}/solana-release-x86_64-unknown-linux-gnu.tar.bz2"
tar jxf "solana-release-x86_64-unknown-linux-gnu.tar.bz2"
export PATH="$PWD/solana-release/bin:$PATH"
solana-test-validator --version
~~~

Alternativa Surfpool:

~~~bash
!curl --proto '=https' --tlsv1.2 -sSfL https://run.surfpool.run/ | bash
!export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"; surfpool --version
~~~

No processo, configure `SURFPOOL_BIN` para o caminho retornado por `command -v
surfpool` e `SURFPOOL_ENABLED=true`. Sem Surfpool, use
`SOLANA_TEST_VALIDATOR_BIN=solana-test-validator`. Se nenhum binário estiver
disponível, o resultado correto é `simulation_not_verified`; o pipeline não
fabrica uma simulação.

### Execução sem dry-run

O comando de execução real suportado hoje é o modo `--case` sem `--dry-run`:

~~~bash
export SOLANA_TEST_VALIDATOR_BIN="$(command -v solana-test-validator)"
export SURFPOOL_ENABLED=false
python -m defi_recon.cli verify --case cases/lending_cdp.json --out findings_lending.jsonl --json
~~~

O caso deve conter `fork_accounts` com contas clonáveis e um
`simulation_script`/`simulation_result_path`. O comando interno é equivalente
a:

~~~text
solana-test-validator --reset --url mainnet-beta \
  --clone <program> --clone <pool> --clone <mint> --clone <vault> --clone <oracle>
~~~

As contas específicas são as presentes no caso; não são inventadas pelo
validator. `FORK_URL` controla a origem passada ao `--url` do validator e tem
default `mainnet-beta`. `--no-dry-run` habilita a execução local no fluxo
`verify --from-recon`; sem ele, esse fluxo permanece dry-run. Para um único
caso, `verify --case ...` sem `--dry-run` também executa o fork.

Os templates existentes são selecionados automaticamente por arquitetura quando
o caso não fornece `simulation_script`. Eles são pontos de partida seguros e
retornam `inconclusive` até que a sequência específica do protocolo seja
implementada pelo operador:

| Arquitetura | Sequência que o script deve reproduzir |
|---|---|
| `lending_cdp` | manipulação de oracle/LTV e comparação da valuation com o invariant |
| `bridge` | replay local de attestation/estado da bridge |
| `launchpad` | replay local de pool/estado/liquidez |

Os templates e `scripts/pumpfun_launchpad.py` são fixtures sintéticas: não
descrevem a sequência real do protocolo e nunca promovem
`economic_impact_confirmed`. Para executar uma sequência real, o operador deve
pesquisar o IDL/`Anchor.toml`/source do protocolo e fornecer
`scripts/<protocol>_<architecture>.py` (ou `simulation_script` no caso). O
script deve executar as instruções reais contra o fork e gravar o resultado em
`DEFI_RECON_SIMULATION_RESULT_PATH`, incluindo `observed` (estado observado),
`evidence` (traços/contas que sustentam a observação),
`independent_validation: {"passed": true}`, `reproduction: true`,
`invariant_violated: true` e os valores econômicos medidos (`pnl_usd` e
`fees_costs_usd`). O executor valida o schema, compara `declared` com
`observed` e o finding só promove com observação, evidência, validação
independente e todos os demais gates aprovados.

Para Pump.fun, a sequência real ainda requer pesquisa; o operador deve fornecer
o script específico. O placeholder local retorna `inconclusive` deliberadamente.

### Critério e leitura do finding

`simulation_verified` só é verdadeiro quando o resultado tem `status: verified`,
fork `local`/`surfpool`, `reproduction: true` e `invariant_violated: true`.
O executor preserva `net_usd` quando o script o informa; a avaliação econômica
continua recalculando o líquido a partir de PnL e custos. Falhas preservam
`cloned_accounts`, `validator_command`, `simulation_script` e `result_path`.
Observe no JSON:

~~~text
verification_gates.simulation_verified
simulation.reproduction
simulation.invariant_violated
economic_impact.net_usd
state: candidate | verified_invariant | economic_impact_confirmed
verification_gates.blocking_reasons
~~~

O estado econômico só avança com invariant verificado, reprodução, custos
válidos, `net_usd > 0` e sem condições artificiais. Validator ausente,
timeout, script ausente, resultado inválido ou `inconclusive` mantêm
`simulation_not_verified` e não confirmam o finding.

Os gates são separados: `evidence_confidence` mede qualidade/proveniência das
fontes, `technical_exploitability` mede a reprodução técnica (incluindo caps) e
`economic_viability` mede o impacto líquido. Assim, `evidence_quality` falhando
não desfaz uma simulação local verificada; sem simulação verificada ou sem
`caps_bypassed: true`, o estado permanece `candidate`.

O recon monta `fork_accounts` somente a partir de contas explicitamente
identificadas em programas, pools, mints, vaults, oracles e campos equivalentes
do `risk_surface`. Quando esses dados não existem, mantém a lista vazia e
registra `fork_accounts_reason`; nenhuma conta é derivada por nome de protocolo
ou por template. Esses campos são propagados para o finding e para
`simulation.cloned_accounts`.

Os templates de arquitetura são apenas scripts locais seguros e não afirmam
uma exploração. Para um protocolo sem sequência específica, o operador deve
fornecer `simulation_script` (Python executável localmente) e o arquivo
`simulation_result_path`/`simulation_result.json`. O JSON esperado é um objeto
com, no mínimo:

~~~json
{"status":"inconclusive", "reproduction":false,
 "invariant_violated":false, "artificial_conditions":null,
 "pnl_usd":null, "fees_costs_usd":null}
~~~

Somente `status: verified` junto com `reproduction: true` e
`invariant_violated: true` é aceito como simulação verificada; script ausente,
resultado ausente/inválido ou sequência não implementada permanece
`inconclusive`.

O formato operacional recomendado é
`scripts/<protocol>_<architecture>.py`, por exemplo
`scripts/kamino_lending_cdp.py`, `scripts/marginfi_lending_cdp.py`,
`scripts/pumpfun_launchpad.py` ou `scripts/allbridge_bridge.py`. O caminho
deve ser passado no campo `simulation_script` do case/override quando o operador
quiser uma sequência explícita. Sem esse campo, o executor procura
automaticamente o nome normalizado no diretório `scripts/` da raiz do
repositório (o script explícito sempre tem precedência); se não encontrar,
usa o template seguro da arquitetura. O processo local recebe
`DEFI_RECON_FORK_ACCOUNTS` e `DEFI_RECON_SIMULATION_RESULT_PATH` e deve gravar
o JSON no caminho indicado por `simulation_result_path` (ou
`simulation_result.json` no diretório de trabalho).

### Segurança do executor

O script roda em subprocesso separado, com ambiente allowlistado. Chaves e
credenciais (`SOLSCAN_API_KEY`, `HELIUS_API_KEY`, `GITHUB_TOKEN` e demais
segredos do processo pai) não são repassadas. O timeout padrão é 60 segundos e
pode ser alterado por `FORK_SCRIPT_TIMEOUT_S`; em POSIX também são aplicados
limites best-effort de CPU e memória (`FORK_SCRIPT_MEMORY_MB`, padrão 512 MB).
Timeout, erro de isolamento ou falha do processo permanecem `inconclusive`.

`simulation_result_path` deve permanecer no diretório de trabalho, no diretório
do script ou em `simulation_result_dir` explicitamente configurado. Componentes
`..`, caminhos externos e symlinks são rejeitados. O JSON é validado antes de
ser aceito: `status`, `reproduction` e `invariant_violated` têm tipos/valores
controlados, e valores econômicos devem ser numéricos finitos ou `null`.

O resultado mantém campos separados: `declared` contém afirmações do script;
`observed` contém estado/diffs observados no fork; `evidence` referencia contas,
transações ou diffs; `economic` contém PnL, fees, slippage, capital e `net_usd`;
`independent_validation` registra validação adicional. `caps_bypassed: true`
sozinho nunca libera o gate: é necessário estado observável, evidência e
validação independente. `simulation.data_source` distingue
`synthetic_fixture`, `operator_script` e `real`; execuções locais não são
classificadas automaticamente como exploração real.
`simulation.reference_only` e o mesmo campo no finding identificam sequências
de referência que não devem ser apresentadas como exploração real; fixtures
locais usam `synthetic_fixture` e não promovem impacto econômico confirmado.

O finding preserva `simulation_script_sha256` e `simulation_script_version`
(declarada como `SIMULATION_SCRIPT_VERSION` ou `__version__`), inclusive nas
falhas após o script ser localizado.

`scripts/pumpfun_launchpad.py` é uma sequência de referência determinística
para validar o encadeamento do fork: com contas derivadas não vazias, produz
um resultado sintético com `reproduction: true`, `invariant_violated: true`,
`net_usd: 10.0` e `artificial_conditions: false`. Ele não executa instruções
do pump.fun, não acessa a mainnet e não é evidência de uma exploração real.
Os valores econômicos são apenas fixture do fluxo local; operadores devem
substituí-lo por uma sequência específica e evidência apropriada.
Os templates embutidos por arquitetura apenas gravam o erro
`operator_<architecture>_sequence_required` e permanecem inconclusivos até o
operador fornecer a sequência específica.

Há fixtures sintéticas determinísticas em
`scripts/fixtures/lending_cdp/` para limite respeitado, limite violado,
evidência insuficiente, estado inconsistente e resultados econômicos negativo
ou positivo. Elas são contratos locais de validação, não reproduções de Kamino
ou Marginfi e não promovem `economic_impact_confirmed`.

### Estados de verificação

`candidate` é o estado inicial. `verified_invariant` significa que a
invariante foi verificada, mas não prova impacto econômico. O estado
`economic_impact_confirmed` é o estado emitido pelo fluxo principal e exige,
simultaneamente, evidência técnica da invariante, `reproduction: true`,
`net_usd > 0` e `artificial_conditions: false`. Portanto, PnL bruto positivo,
hipótese ou score não podem promovê-lo.

`confirmed` permanece aceito somente como estado legado para compatibilidade
com JSONL/consumidores antigos. Ele é deprecated, não é emitido pelo scorer e
qualquer transição explícita para ele exige os mesmos requisitos técnicos e
econômicos completos. As transições de confirmação partem de
`verified_invariant`; falha, timeout ou evidência incompleta permanecem em
`candidate`/`inconclusive` e nunca são convertidos em `confirmed`.

Smoke test local, sem mainnet:

~~~bash
python -m pytest tests/test_fork_smoke.py -q
~~~

Esse teste usa um processo mockado para validar o contrato `verified` e também
o fallback fail-closed quando o validator não está instalado; não é uma
verificação on-chain.

Consulte .env.example e config.yaml: SOLANA_RPC_URL/_1…_7, INCIDENT_PROVIDER_*,
INCIDENT_CACHE_TTL, DEFI_RECON_STORAGE, DEFI_RECON_SQLITE_PATH, DATABASE_URL,
FORK_* e phase1/phase2. Não commite credenciais.

## Testes e limitações

~~~powershell
python -m pytest tests -q
git diff --check
~~~

A suíte cobre provenance, confirmed/inferred, source/deployment, fallback, citações,
freshness, invariantes, contradições, golden HYLO, alvo saudável, determinismo e
paridade JSONL↔SQLite/TTL. APIs/RPCs podem ficar indisponíveis ou mudar; sem dados
o resultado é unverified, nunca seguro. Simulação depende de validator e contas
clonáveis. PostgreSQL não está nas dependências base.

### Auditoria de confiabilidade RPC

As URLs `SOLANA_RPC_URL`, `SOLANA_RPC_URL_1` ... `_7` são lidas nessa ordem:
primária e secundárias. `SOLANA_RPC_PUBLIC_URL` é opcional e serve somente
para diagnóstico público. Cada requisição read-only registra provider, operação,
endpoint sem credenciais, status HTTP, erro JSON-RPC sanitizado, classe de erro,
retry, latência e resultado. Failover ocorre apenas para rate limit, erro de
servidor, timeout ou falha de conexão; 401/403 e requisições inválidas não
trocam de provedor silenciosamente. `RPC_MAX_RETRIES` limita as tentativas e
HTTP 429 respeita `Retry-After`.

Para testar todos os endpoints com chamadas idênticas:

~~~powershell
python -m defi_recon.cli rpc-health --program-id PROGRAM_ID
python -m defi_recon.cli rpc-health --program-id PROGRAM_ID --json
~~~

O executor de transações não usa essas URLs: execução adversarial continua
restrita ao validator local (`127.0.0.1`/`localhost`).
### Seletor de fonte e estado atual

`discover` aceita `--source rpc|github|all` (ou `phase1.discovery.source` em
`config.yaml`). `all` é o padrão compatível; `rpc` executa somente eventos,
owners, pools e launchpads via RPC; `github` executa somente a busca em lote
para enriquecer candidatos de incidentes.

~~~powershell
python -m defi_recon.cli discover --mode new-mints --source rpc
python -m defi_recon.cli discover --mode incident --source github
python -m defi_recon.cli discover --source all
~~~

O RPC é a Fase 1 de runtime: um candidato `pool_provider:*` é resolvido
diretamente por `getAccountInfo`, extraindo mints e owner/programa e marcando
`architecture: amm`, sem GitHub ou Solscan no caminho crítico. A Fase 0 é o
enriquecimento batch de GitHub (repo/code search, com cache e limite); ele é
usado para incidentes com `protocol`/`name` e nunca é requisito para analisar
um pool descoberto por RPC. O resumo inclui `rpc_resolved` e `github_resolved`.

No estado atual, `discover` grava `recon_candidates_incident.jsonl` e
`recon_candidates_new_mints.jsonl`; eles podem ser combinados no `recon
--input`. `unresolved` e `low_confidence` continuam no inventário até haver
evidência suficiente; somente `queue: verify` segue para `verify --from-recon`.
HYLO permanece um golden de regressão; o alvo operacional é descobrir novos
program IDs, pools e mints potencialmente vulneráveis.
### Tokens GitHub no enrichment

`GITHUB_TOKEN` aceita múltiplos tokens separados por vírgula, por exemplo
`GITHUB_TOKEN=ghp_T1,ghp_T2,ghp_T3`. O resolver faz round-robin e failover em
`403/429`; o `GITHUB_CODE_SEARCH_MAX` é um budget **por token**, enquanto
`GITHUB_REQUESTS_PER_MINUTE` limita cada janela de token. Quando todos estão
limitados, o candidato permanece explícito como `github_rate_limited` com
`retry_after` e o pipeline segue para o próximo candidato.

Overrides manuais podem ser aplicados sem substituir dados existentes:

~~~powershell
python -m defi_recon.cli recon --input recon_candidates.jsonl --manual-overrides manual_overrides.jsonl
python -m defi_recon.cli verify --from-recon recon.jsonl --manual-overrides manual_overrides.jsonl
~~~

Falhas de resolução geram `manual_overrides.todo.jsonl` com os campos mínimos
para preenchimento do operador.

### Cascata RPC e GitHub manual

No modo `--source rpc`, o runtime não executa busca GitHub aberta. A cascata
read-only tenta, nesta ordem: PDA de verificação Otter, Solscan Verification,
catálogo IDL (`SOLANA_IDLS_URL`), Solscan IDL Dictionary, Metaplex,
`PROTOCOL_PROGRAM_IDS` e `manual_overrides.jsonl`. Cada etapa possui timeout;
falhas ficam como `unavailable`, registram `search_evidence` e seguem para a
próxima fonte.

`SOLANA_IDLS_URL` is optional. When empty, the catalog records
`status: not_configured`, makes no request, and the cascade continues.

#### Enrichment fallback configuration

The effective enrichment order has one precedence rule: the comma-separated
`ENRICHMENT_FALLBACK_ORDER` environment variable overrides
`phase1.enrichment.fallback_order` in `config.yaml`, which overrides the
built-in order only when neither is configured. Supported names are
`github_repo_search`, `github_code_search`, `solscan_verification`, `otter_pda`,
`idl_catalog`, `solscan_idl`, `metaplex`, `protocol_program_ids`, and
`manual_override`. An unknown name fails closed with `invalid_fallback_order`
and no enrichment source is called.

There are two intentionally distinct execution paths:

* `resolve_rpc_program_cascade` is the read-only runtime path used for known
  program IDs. It follows the effective order, but skips GitHub, protocol-map,
  and manual entries; it attempts the independent on-chain/catalog sources and
  preserves each failure before continuing.
* `attach_source_intel` is the batch recon path. It invokes the runtime cascade
  per program and then merges source/deployment intelligence; unresolved
  candidates may also use the GitHub identity path and the configured protocol
  or manual enrichment. These paths share the same validated order but do not
  make GitHub requests from the RPC runtime path.

There is no default IDL catalog URL. An empty `SOLANA_IDLS_URL` is
`not_configured`, not an error, and causes no HTTP request. To enable it, point
the variable at a catalog JSON whose entries identify a program ID and contain
the corresponding IDL/payload expected by the catalog lookup.
To enable it, point the variable to an accessible `catalog.json`. The accepted
format is a top-level list or an object containing `items`, for example:

~~~json
{"items":[{"program_id":"<base58-program-id>","name":"Example Protocol",
"protocol":"example protocol","slug":"example","idl":{"instructions":[]}}]}
~~~

Each entry must identify the program with `program_id` (or another identity
field recognized by the resolver) and include a name/protocol matching the
candidate. A configured URL returning 404, timeout, or another error is
recorded in `search_evidence` and does not stop later sources.

Program IDs must be real Solana base58 addresses with 32-44 characters
(`1-9A-HJ-NP-Za-km-z`). Placeholders such as
`PROGRAM_ID_ALLBRIDGE_AQUI`, EVM `0x...` values, or strings outside this
format are rejected before any RPC/enrichment. The candidate remains
`unresolved` with `resolution_reason: invalid_program_id` and is not sent to
the search cascade.

Solscan authentication is opt-in: set `SOLSCAN_API_KEY`; requests use the
`token` header by default, configurable with `SOLSCAN_AUTH_HEADER`. These
headers are sent only to the configured Solscan URLs. The official Solscan V2
program API currently documents program list, popular platforms, and program
analytics; it does not document generic `/program/{program_id}/verification`
or `/program/{program_id}/idl` endpoints. Therefore the two URLs above are
optional caller-supplied integrations, not paths invented by this project. If
they are absent, the cascade records `unsupported` and continues.

Use `--source github` separadamente para o enriquecimento batch (repo/code
search). Candidatos RPC sem PDA, Verification ou repositório geram
`github_manual.todo.jsonl`; o operador pode preencher o arquivo ou injetar o
programa por `PROTOCOL_PROGRAM_IDS`/`manual_overrides.jsonl` e repetir o recon.
Assim, o GitHub nunca fica no caminho crítico do runtime.

### Fork simulation observation and validation

The phase-2 executor never treats `observed` or `evidence` written by a script
as facts. After the local validator starts, it queries only the local RPC
(`FORK_RPC_URL` or `http://127.0.0.1:8899`) for `fork_accounts`, before and
after the sequence. The observed payload records slot, account state before and
after, account type/owner, balances, relevant data digest, provenance, and the
executor-computed diff. Each actual change produces `simulation_evidence`
containing account, slot, complete before/after snapshots, a computed diff, and
the executor criterion (`executor_state_diff`). Textual evidence or evidence
written by the script is retained only as an untrusted declaration.

If the local RPC, accounts, or state diff is unavailable,
`observed_state`/`simulation_evidence` remain empty and promotion is blocked.
The executor validates declared `caps_bypassed` and `invariant_violated` against
executor observations and records per-field results in
`independent_validation` with `valid`, `invalid`, or `missing` status and RPC
provenance; this remains a separate gate. Any `independent_validation` object
written by the script is ignored. Operator code runs as a child process with a
sanitized environment, timeout and memory/CPU limits where supported, and no
inherited API credentials. Result paths reject traversal, symlinks, and
out-of-directory writes; the JSON result is schema- and size-validated. The
executor records the script SHA-256 and declared version and gives the child
only the local fork RPC address. Hard OS network/filesystem isolation is
platform-dependent; deployments requiring it should run this worker in a
container or VM with network egress disabled and a read-only source mount.

Economic confirmation requires executor-observed `pnl_usd`, `fees_costs_usd`,
`slippage_usd`, and `capital_usd`. The calculation is
`net_usd = pnl_usd - fees_costs_usd - slippage_usd - capital_usd`.
Missing costs, `reference_only`, or `data_source=synthetic_fixture` prevent
`economic_impact_confirmed`. `FORK_URL` is not used for observation; simulation
remains local and never sends transactions to mainnet.

### Protocol reference sequences (P3)

This repository does not claim a real Pump.fun, Kamino, or Marginfi exploit
sequence. The bundled `scripts/pumpfun_launchpad.py` and lending/CDP template
are deliberately synthetic placeholders and return
`real_protocol_sequence_required`; they are `reference_only`/
`synthetic_fixture` and cannot promote a finding.

When the operator has completed protocol research from the protocol's IDL,
`Anchor.toml`, source, and fork account layout, provide a script named
`scripts/<protocol>_<architecture>.py`. The recon case must explicitly set
`data_source=operator_script` (otherwise repository scripts are classified as
synthetic fixtures). The script must execute the researched instructions
against the local validator and write its declared result to
`DEFI_RECON_SIMULATION_RESULT_PATH`; it must not claim that declarations are
observations. The executor clones the case's `fork_accounts`, reads the local
RPC before/after the script, computes `observed_state` and
`simulation_evidence`, and independently checks the declared invariant/cap and
complete economic cost model. Missing or contradictory observations leave the
finding `candidate`.

The operator must document in the script/README: the real instruction names
and arguments, account derivation, invariant, expected cap/saldo transition,
fork slot, and how fees, slippage, and capital are measured. If that research
is not available, the required behavior is: `sequência real de <protocolo>
requer pesquisa; o operador fornece o script` — no simulated instruction or
economic result may be invented.

### Modo A: script real fornecido pelo operador

No Modo A, o operador escreve `scripts/<protocol>_<architecture>.py` a partir
da pesquisa do protocolo. O script deve executar as instruções reais no
validator local usando `DEFI_RECON_FORK_RPC_URL` e escrever o resultado em
`DEFI_RECON_SIMULATION_RESULT_PATH` com `data_source=operator_script` e
`reference_only=false`. Os campos `observed_state`, `simulation_evidence` e
`independent_validation` escritos pelo script são declarações auxiliares; não
são aceitos como prova independente. O executor coleta snapshots RPC antes e
depois e só permite promoção quando a observação independente, evidência
rastreável, validação recalculada e modelo completo de custos são consistentes.
Campo ausente ou contradição mantém o finding como `candidate`.

### Modo C: auditoria e intelligence de evidência

Quando não existe pesquisa suficiente (Modo B) nem script real (Modo A), o
resultado permanece `candidate` e o operador pode consultar
`AUDIT_HARDCODES.md` para a auditoria de placeholders, stubs e dados sintéticos
do runtime. O P2 também pode ser executado sobre as fontes disponíveis:
artefatos recebem hash estável, cópias correlacionadas são deduplicadas,
conflitos são preservados e mudanças temporais de autoridade/bytecode marcam a
necessidade de reavaliação. Essa inteligência melhora a qualidade e a
proveniência da evidência, mas não cria observação no fork, validação
independente ou impacto econômico confirmado.

No `verify --from-recon --no-dry-run`, a seleção é determinística: tenta B
quando a pesquisa está `complete` e o runner existe; se a pesquisa está
`insufficient` ou não há runner, tenta A quando há um script de operador com
`data_source=operator_script`; sem B/A usa C e mantém o finding como
`candidate`. O finding registra `fallback_used` (`B`, `A` ou `C`) e a razão da
seleção. Os templates sintéticos distribuídos pelo projeto nunca são tratados
como scripts A.

### Pesquisa de protocolo e Modo B

### Kamino: resolver autônomo e executor do fork

`defi_recon.phase2.kamino.KaminoStateResolver` resolve o estado do Kamino
somente por RPC: lending market, reserve, oracle (inclusive a referência lida
da reserve), obligation PDA e ATA/collateral mint. Cada conta é conferida por
existência, owner e decodificação; uma conta ausente, com owner inesperado ou
não decodificável retorna `candidate`, `fallback_used=C`,
`synthetic_simulation` e `real_protocol_sequence_required`. O resolver não
escolhe uma sequência de exploit.

`KaminoForkExecutor` é a segunda etapa e aceita apenas a sequência pesquisada
pelo operador (ou pelo Codex quando essa pesquisa foi fornecida). Ele exige
keypair local, airdrop local, liquidez legítima local (SOL/wSOL ou Surfpool),
instruções Anchor derivadas do IDL, assinatura e envio ao RPC local. A promoção
para `real_verification` exige `observed_state`, `simulation_evidence`,
`independent_validation.passed=true`, `net_usd > 0` e
`artificial_conditions=false`. Qualquer ausência retorna C; nenhum saldo,
conta, instrução, observação ou sequência é fabricado, e nenhum RPC de mainnet
é usado pelo executor.

Use `override research add` para registrar IDL, source, invariante e exploit em
`research/<protocol>_<architecture>.json`. Caminhos locais existentes e URLs
são aceitos como referências. Com pesquisa completa, a ferramenta gera
`scripts/<protocol>_<architecture>.py` com `data_source=operator_script` e
`reference_only=false`.

O arquivo gerado é um runner fail-closed: não inventa instruções Anchor/IDL.
`execute_real_sequence()` deve ser preenchida com as instruções reais e retornar
o resultado da sequência; o `main()` chama essa função. Exceção, função não
implementada ou retorno inválido continua em `real_protocol_sequence_required`.
As contas clonadas, observações RPC e custos econômicos devem estar completos
antes de qualquer promoção. Se a
pesquisa for insuficiente, nenhum script é gerado e o registro informa:
`pesquisa insuficiente para <protocolo>; operador fornece o script (modo A)`.

### Hylo: adapter e drift

`HyloStateResolver` faz discovery read-only por `getProgramAccounts` usando os
discriminadores Anchor do IDL e valida as contas concretas por owner, bytes e
decoder de layout fornecido. Endereços/PDA só são aceitos quando vêm do caso,
da pesquisa P3 ou de seeds explícitas no IDL; conta ausente, owner divergente,
decoder ausente ou layout inválido retorna C. `HyloForkExecutor` aceita a
sequência P3 explícita, gera keypair local, exige airdrop e liquidez legítima,
constrói payloads Anchor primitivos, assina/envia apenas em RPC local e exige
observação antes/depois, evidência, validação independente e `net_usd > 0`.

O binding usa por padrão um verificador de drift embutido em Python. Ele valida
o endereço e a estrutura do IDL e só promove para `verified` quando existe um
hash de build reproduzível confiável que coincide com o hash ELF observado no
deploy. Um ELF sozinho não contém os nomes/tipos semânticos do IDL; portanto,
sem essa prova o resultado continua `unverified` e o planner não executa.

`IDL_VERIFY_BIN` ou `IDL_DRIFT_BIN` é um override opcional para conectar um
verificador externo (`idl-verify`/`idl-drift`). O processo externo precisa
receber `--program-id`, `--idl`, `--bytecode-hash` e, quando disponível,
`--slot`, além de devolver JSON com `{"compatible": true}`. O usuário final
não instala Rust nem configura esses binários; essa é uma configuração do
backend. O runtime não inventa a
sequência Hylo de flash loan, doação, oracle ou mint: a pesquisa P3 deve fornecer
nomes, argumentos, contas, invariante e critério de refutação.

Uma P3 descritiva não é executável. Na fase 2, `p3_research` precisa conter
`instructions` e uma `sequence` ordenada; cada instrução deve possuir `args`
concretos e `accounts` materializadas por endereço ou PDA, além de decoder e
liquidez local legítima. Sem esses campos o executor retorna C
(`p3_research_descriptive`, `p3_decoder_missing`, `p3_accounts_not_concrete`
ou `p3_liquidity_missing`). Com todos eles, o executor constrói os payloads
Anchor, assina e envia somente no validator local, mantendo os gates de estado,
evidência, validação independente e `net_usd > 0`.

#### Runtime local Hylo e mÃºltiplos exploits

O adapter aceita o envelope `{"exploits": [...]}`. Cada item Ã© validado contra
o IDL e executado separadamente; para mais de um item, `fork_reset` Ã©
obrigatÃ³rio. O runtime nÃ£o inventa layout, saldo ou conta: um decoder Anchor
genÃ©rico sÃ³ Ã© criado quando o IDL contiver `accounts[].type.fields`.

Configure explicitamente os recursos locais (os comandos devem retornar cÃ³digo
0):

```powershell
$env:FORK_RPC_URL = "http://127.0.0.1:8899"
$env:HYLO_ACCOUNTS_JSON = '{"hylo":{"address":"...","owner":"..."},"exo_pair":{"address":"...","owner":"..."}}'
$env:HYLO_LIQUIDITY_COMMAND = "python scripts/hylo_liquidity_local.py"
$env:HYLO_FORK_RESET_COMMAND = "python scripts/hylo_reset_local.py"
python -m defi_recon.cli autonomous --program-id HYEXCHtHkBagdStcJCp3xbbb9B7sdMdWXFNj6mdsG4hn --architecture token_contract --repo-url https://github.com/hylo-so/sdk --protocol hylo --no-dry-run
```

#### Resolução de artefatos e execução universal

O modo `autonomous` tenta os artefatos nesta ordem: IDL on-chain pelo índice
público configurado em `SOLANA_IDLS_URL` (por padrão `idl.solana.com`), aliases
oficiais do catálogo, caminhos convencionais do repositório informado e os
resolvers RPC/índice já configurados. O source é capturado separadamente do
IDL. Um repositório 404 gera `repo_unavailable`; ausência de IDL gera
`idl_unavailable`; nenhum dos dois é inventado.

A IA pode gerar hipóteses a partir do IDL e do source, mas não substitui um
adapter de execução. Para promover uma hipótese a exploração verificada ainda
são obrigatórios decoder, contas concretas, args tipados, liquidez local,
reset do fork e evidência independente. Sem esses artefatos, o resultado
`operator_sequence_required` permanece C, mesmo quando a análise do contrato e
as hipóteses da IA estão disponíveis.

`FORK_URL=mainnet-beta` Ã© apenas a origem read-only dos `--clone` do
`solana-test-validator`; transaÃ§Ãµes usam sempre `FORK_RPC_URL` local. O
comando de liquidez deve provisionar saldo legÃ­timo e o reset deve restaurar o
estado inicial entre candidatos. Sem IDL/layout, binding verificado, contas,
liquidez ou reset, o finding permanece C com o bloqueio registrado.

### Binding IDL, bytecode e slot

### Benchmark Sanctum e fechamento

O benchmark Sanctum registra IA, IDL, source, contas, PDAs, hipóteses, planos,
estado do fork, transações, snapshots before/after, validação independente e
`exploit_results`. `N=0` é válido quando as tentativas e seus bloqueios são
registrados. `operator_sequence_required` só é removido quando adapter, planos,
fork, transações, before/after, validação independente e `real_verification`
estão simultaneamente comprovados; caso contrário, o relatório permanece C.
O relatório é gerado em `RELATORIO_BENCHMARK_SANCTUM.md` por
`write_benchmark_report(...)` em `defi_recon.benchmark_sanctum`.

### Wallet local do fork

Antes de qualquer transação adversarial, `ForkWalletPreflight` exige keypair
externo e descartável, fora do repositório e do `.env`, em formato Solana
válido. A pubkey precisa não ter histórico mainnet, receber airdrop confirmado
no `FORK_RPC_URL` local, ter saldo suficiente e passar pelos checks de
liquidez, reset por comparação de snapshot, decoder e owner/layout das contas.

O subprocesso recebe somente ambiente allowlistado; chaves Helius, OpenRouter,
GitHub, tokens, seeds e keypairs nunca entram no finding. O finding registra
somente `wallet_pubkey`, saldo, tx de airdrop, hashes/versões dos scripts,
`reset_verified`, `preconditions` e `blocking_reasons`. Falha em qualquer check
mantém C e impede builder, signer e sender. Endpoints que não sejam localhost
ou `127.0.0.1` são rejeitados como `wallet_not_local`/`mainnet_forbidden`.

### Gerador P3 via OpenRouter

O flag `IA` controla a camada de geração. O padrão é `IA=true`. Com
`IA=false`, o runtime executa somente catálogo, IDL, análise de contrato,
superfícies de risco e hipóteses; não chama OpenRouter, não gera P3 e não
executa o fork. O finding permanece `candidate`/`C`, com
`verification_level=synthetic_simulation`, e preserva os artefatos da Fase 1.

Se `IA=true` mas `OPENROUTER_API_KEY` estiver ausente, o runtime faz fallback
automático para `IA=false` e registra `ai_disabled_no_key`. Falhas de rede,
autenticação ou provedor registram `ai_error`. O relatório sempre exibe
`IA=true|false` e o motivo; uma proposta da IA nunca é evidência nem promove o
finding sem observed state, simulation evidence, validação independente e
resultado econômico positivo no fork local.

A ordem padrão de provedores é `gemini,groq,openrouter,mistral,sambanova,
github_models,ia_false`. Ela pode ser alterada com `AI_FALLBACK_ORDER`. O
Gemini usa `GEMINI_API_KEY` e `GEMINI_MODEL`; Groq usa `GROQ_API_KEY` e
`GROQ_MODEL`; OpenRouter usa as variáveis já documentadas. Mistral, SambaNova
e GitHub Models são opcionais. A primeira resposta que passa pelo parser
estrito é selecionada; falhas de HTTP, timeout, resposta vazia ou JSON inválido
seguem para o próximo provedor. Se todos falharem, o resultado é `IA=false`
e C.

Quando `OPENROUTER_API_KEY` está configurada, o adapter Hylo pode enviar a
pesquisa descritiva, o IDL, o `risk_surface` e as contas resolvidas a um modelo
OpenRouter para propor um manifesto P3. A resposta é tratada como não
confiável: `p3_generator.py` exige JSON, nomes presentes no IDL, args com tipos
válidos e contas concretas, rejeitando placeholders ou texto descritivo.

O manifesto validado ainda não é evidência. O `HyloForkExecutor` constrói as
instruções, assina e envia somente no validator local, observa antes/depois,
valida independentemente e calcula `net_usd`. Sem chave, JSON válido, decoder,
liquidez, binding verificado ou evidência completa, o resultado permanece C.

O IDL vindo de GitHub ou crates é um artefato de interface, não uma prova do
ELF deployado. Com `FORK_SLOT` configurado, o enriquecimento registra o slot,
deriva o `ProgramData` da conta `Program`, lê o layout do Upgradeable Loader e
calcula o SHA-256 do ELF, preservando `program_data`, `deployed_slot` e
`upgrade_authority`. O IDL recebe um hash canônico e pode ser cacheado em
`IDL_CACHE_DIR/<program_id>/<slot>/<idl_hash>.json`.

### Reproducible build on Fly

The container installs Rust/Cargo in `/opt/rust/cargo/bin`, the Solana
toolchain (including `cargo-build-sbf`) in `/opt/solana/active_release/bin`,
and runs as the non-root `app` user. The Dockerfile applies `a+rX` to both
directories and defines `PATH`. Diagnose a Fly machine with:

```sh
whoami
which cargo
which cargo-build-sbf
which solana-verify
printf '%s\n' "$PATH"
```

When set, `CARGO_BUILD_SBF_BIN` and `SOLANA_VERIFY_BIN` are absolute paths and
are used as-is. The verifier records configured/resolved paths, `exists`,
`executable`, user, and `PATH`; the directory containing `CARGO_BIN` is also
added to the child `PATH` because `cargo-build-sbf` is a wrapper that invokes
`cargo`. Without an explicit value, resolution uses `PATH`.

Local builds discover `Cargo.toml` only when there is one unambiguous target
(or when `SOLANA_VERIFY_MANIFEST_PATH`/`SOLANA_VERIFY_LIBRARY_NAME` is set);
ambiguity is `build_failed` with `discovery_reason`. `build_tool_missing`
means a tool is absent, non-executable, or cannot start; `build_failed` means
the tool started but clone, discovery, compilation, or artifact selection
failed; `docker_unavailable` means Docker cannot be used; and `hash_mismatch`
means the produced ELF differs from the on-chain ELF. Only an equal hash can
promote `idl_compatibility=verified`. Without it, the planner stays
`insufficient` and hypotheses cannot become executions. `N=0` exploit results
are valid when attempts are recorded; promotion requires observed state,
simulation evidence, independent validation, positive economics, and
`artificial_conditions=false`.

RPC não prova sozinho que cada instrução do IDL corresponde ao bytecode. Por
isso `idl_compatibility` só é `compatible` com hash de build reproduzível que
coincida com o ELF; divergência é `incompatible` e ausência de prova é
`unverified`. O planner bloqueia ambos e o finding permanece C. Fuzzing ou
mutation de slippage, oracle, flash liquidity e reentrância continua sendo
pesquisa P3 fornecida pelo operador; o runtime não inventa um exploit a partir
do grafo de instruções.
