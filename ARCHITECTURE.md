# Arquitetura atual — DeFi Surface Mapper

Documento gerado a partir do código presente no repositório. Ele descreve o comportamento implementado, não o comportamento pretendido pelo README ou por planos futuros. As referências usam `arquivo:linha` e devem ser atualizadas quando o código mudar.

## 1. Visão geral

O sistema descobre candidatos e entidades Solana, enriquece sua identidade e superfície de risco, roteia-os para pesquisa/verificação e produz registros JSONL de recon e findings. O ponto de entrada é [`defi_recon/cli.py:810`](defi_recon/cli.py#L810), com os comandos `discover`, `recon`, `verify`, `override`, `storage import` e `metrics`.

Os princípios observáveis no código são:

- evidência técnica e estados são separados de hipótese, score e menção de provedor;
- fontes têm proveniência `direct` ou `inferred`, com deduplicação e exclusão de hipóteses ([`source_intel.py:187`](defi_recon/phase1/source_intel.py#L187), [`scorer.py:20`](defi_recon/phase2/scorer.py#L20));
- entradas incompletas, endereços inválidos, fonte não configurada e simulação inconclusiva permanecem não verificadas ou candidatas;
- a simulação, quando executada, é local: o fork usa `solana-test-validator` ou Surfpool e não envia transação à mainnet ([`fork_sim.py:1`](defi_recon/phase2/fork_sim.py#L1));
- confirmação econômica exige invariante verificado, reprodução, `net_usd > 0` e validação sem condições artificiais ([`economic.py:16`](defi_recon/phase2/economic.py#L16)).

Fases implementadas:

```text
discover -> recon/enrichment/entity/risk/queue -> verify/hypothesis/static/simulation
         -> FindingRecord -> JSONL e/ou Storage (JSONL, SQLite, PostgreSQL)
```

`discover` descobre candidatos; `recon` transforma candidatos em `ReconRecord`; `verify` processa apenas casos roteados para a fila `verify` quando usa `--from-recon`; storage é uma persistência adicional, não uma fase que prova um finding.

## 2. Fluxo de dados

```text
fontes RPC / webhook / Dune / launchpad / incidentes / GitHub
                 |
                 v
recon_candidates*.jsonl  <-- discover (cli.py:511)
                 |
                 v
recon*.jsonl              <-- recon (cli.py:536)
  manual_overrides.jsonl  -- merge antes de enrichment/recon/verify
  manual_overrides.todo.jsonl -- pendências escritas durante recon/verify
                 |
                 | verify --from-recon lê somente candidatos queue=verify
                 v
findings_<id>.jsonl       <-- FindingRecord por candidato (cli.py:731)
                 |
                 v
JSONL / SQLite / PostgreSQL (storage.py)
```

| Artefato | Escritor | Leitor/uso | Observações |
|---|---|---|---|
| `recon_candidates*.jsonl` | `discover` | `recon` | Candidatos brutos; o nome padrão é `recon_candidates.jsonl`. |
| `recon*.jsonl` | `recon` e storage configurado | `verify --from-recon`, `metrics`, operadores | Contém registros serializados de `ReconRecord`; o padrão de recon é `recon.jsonl`. |
| `manual_overrides.jsonl` | `override add`, operador | `recon`, `verify` | Merge por id ou por program/mint; resolução manual é inferida por padrão ([`cli.py:180`](defi_recon/cli.py#L180)). |
| `manual_overrides.todo.jsonl` | recon/verify | operador | Candidatos sem resolução/ação manual suficiente. |
| `findings_<id>.jsonl` | `verify` | `metrics`, operador/frontend | Um ou mais `FindingRecord`; nomes duplicados recebem sufixo determinístico. |
| `github_manual.todo.jsonl` | recon | operador | Candidatos sem repo URL para pesquisa manual GitHub. |

O elo explícito entre fases é `cmd_verify --from-recon`: carrega os JSONL indicados, aplica overrides, seleciona `queue == "verify"`, executa `_verify_case` e grava findings ([`cli.py:731`](defi_recon/cli.py#L731)). O argumento `--input` do recon aceita múltiplos arquivos e listas separadas por vírgula ([`cli.py:536`](defi_recon/cli.py#L536)).

`verify_ready` é a contagem de registros com `queue == "verify"`; resolução
isolada não autoriza processamento. Recon e verify deduplicam ids/candidatos
repetidos e persistem findings no mesmo caminho determinístico em execuções
repetidas. `override add` mescla por id, program ou mint e remove duplicatas
existentes durante a mesclagem.
Um override manual aplicado durante recon/verify resolve o candidato e força
explicitamente sua entrada na fila `verify`; sem override, `queue == "research"`
é ignorado por `verify --from-recon`.

## 3. Módulos e contratos

### 3.1 CLI e modelos

`cli.py` carrega YAML e ambiente, sanitiza program IDs, aplica overrides, chama as fases e imprime JSON opcional ([`cli.py:264`](defi_recon/cli.py#L264), [`cli.py:47`](defi_recon/cli.py#L47)). Os comandos e flags são:

| Comando | Flags principais | Efeito |
|---|---|---|
| `discover` | `--mode all\|incident\|new-mints`, `--source rpc\|github\|all`, `--out`, `--json` | Executa descoberta e grava candidatos. |
| `recon` | `--input` repetível, `--max-candidate`, `--manual-overrides`, `--out`, `--json` | Enrichment, entidades, arquitetura, risco, fila e `ReconRecord`. |
| `verify` | `--case`, `--from-recon`, `--max-candidate`, `--manual-overrides`, `--out`, `--dry-run`, `--no-dry-run`, `--surfpool`, `--json` | Gera/valida findings; `--from-recon --no-dry-run` permite o fork local. |
| `override add` | `--protocol`, `--program-id`, `--mint`, `--pool`, `--architecture`, `--repo`, `--risk-surface`, `--out`, `--id`, `--json` | Acrescenta/mescla override idempotente; pool reconhecido pode preencher mints/program/amm. |
| `override list/remove` | `--out`, `--json`; `remove <id>` | Consulta ou remove override. |
| `storage import` | `--from`, `--to jsonl\|sqlite\|postgres` | Importa registros para backend. |
| `metrics` | `--recon`, `--findings`, `--out` | Calcula métricas dos artefatos. |

`models.py` define os contratos ([`models.py:15`](defi_recon/models.py#L15)):

| Tipo | Campos relevantes |
|---|---|
| `MintInfo` | mint, symbol, token2022, authorities, decimals, metadata URI. |
| `ProgramInfo` | program_id, label, verified_source, repo, source/deployment evidence, upgrade authority, bytecode hash e flags de disponibilidade/verificação. |
| `PoolInfo` | account, type, lamports, owner_program. |
| `RiskSurface` | price sources, cache/rate/caps/cooldown, pausable/loss absorber, accounting/oracle/staleness, cross-program/temporal fields, `attestation_consistent`, `bridge_state_consistent`, `launch_state_consistent`, `pool_reserves`, reprodução e refutação. |
| `ReconRecord` | identidade, mints/programs/program_ids/pools, arquitetura, risk surface, incidentes/auditorias, score/queue, provenance, resolução, `search_evidence`, fork/simulation, precision, evidência, gates/confidence/scheduler. |
| `SimulationResult` | fork, contas clonadas, comando/script/resultado, status, reprodução, invariant violation, PnL, fees, impacto, artificial conditions e validação econômica. |
| `Hypothesis` | texto, invariant, preconditions, counter-evidence, expected outcome, reproduction/refutation e quality. |
| `FindingRecord` | hipótese/evidência/simulação, severidade, exploitable, referências/remediação, verification, contradições, estado, campos estruturados da hipótese, economic impact, verification gates e provenance. |

`to_dict` usa `dataclasses.asdict`, portanto campos novos são serializados quando presentes ([`models.py:145`](defi_recon/models.py#L145), [`models.py:221`](defi_recon/models.py#L221)).

### 3.2 Phase 1

| Arquivo | Funções/papel implementado |
|---|---|
| `phase1/discovery.py` | RPC/eventos de criação, webhook Helius, Dune, launchpad, incidentes, deduplicação e `run_discovery` ([`discovery.py:26`](defi_recon/phase1/discovery.py#L26), [`discovery.py:324`](defi_recon/phase1/discovery.py#L324)). Valida program IDs antes de chamadas RPC. |
| `phase1/entity_resolver.py` | `resolve_mint`, `resolve_program`, `resolve_pools`, relacionamentos e `build_entity` ([`entity_resolver.py:31`](defi_recon/phase1/entity_resolver.py#L31), [`entity_resolver.py:90`](defi_recon/phase1/entity_resolver.py#L90)). |
| `phase1/source_intel.py` | GitHub, Solscan, Otter/PDA, catálogo IDL, Metaplex, mapas de protocolo, cascata RPC, status e provenance ([`source_intel.py:254`](defi_recon/phase1/source_intel.py#L254), [`source_intel.py:1225`](defi_recon/phase1/source_intel.py#L1225)). |
| `phase1/architecture.py` | Classifica arquitetura e identifica superfícies financeiras ([`architecture.py:24`](defi_recon/phase1/architecture.py#L24)). |
| `phase1/risk_surface.py` | Extrai `RiskSurface`, inconsistências contábeis e grafo cross-program ([`risk_surface.py:56`](defi_recon/phase1/risk_surface.py#L56)). |
| `phase1/queue.py` | `score_risk`, roteamento, precision/scheduler e construção de `ReconRecord` ([`queue.py:11`](defi_recon/phase1/queue.py#L11), [`queue.py:58`](defi_recon/phase1/queue.py#L58)). |
| `phase1/precision.py` | Calcula exposição, attack surface, verifiability, evidence quality, score, gates e confidence ([`precision.py:111`](defi_recon/phase1/precision.py#L111)). |
| `evidence.py` | Política compartilhada `is_usable_evidence`: status de sucesso + payload útil; exclui falhas e fontes de hipótese/reprodução. |
| `phase1/temporal.py` | Snapshot/diff, freshness e anomalias quando habilitado; o default do YAML é desabilitado. |
| `phase1/scheduler.py` / `graph.py` | Priorização de scheduler e grafo de dependências usados na montagem do recon. |

### 3.3 Phase 2

| Arquivo | Funções/papel implementado |
|---|---|
| `hypothesis.py` | Templates por arquitetura e hipóteses genéricas; template só se a superfície aplicável estiver presente ([`hypothesis.py:35`](defi_recon/phase2/hypothesis.py#L35), [`hypothesis.py:86`](defi_recon/phase2/hypothesis.py#L86)). |
| `static_analysis.py` | Produz observações estáticas para hipóteses ([`static_analysis.py:7`](defi_recon/phase2/static_analysis.py#L7)). |
| `verification.py` | Reavalia incidentes/documentação, freshness, quantidades, regras de atualização, fontes, observações on-chain e contradições ([`verification.py:211`](defi_recon/phase2/verification.py#L211)). |
| `fork_sim.py` | Inicia validator local/Surfpool, clona contas, executa script fornecido e lê `simulation_result.json` ([`fork_sim.py:58`](defi_recon/phase2/fork_sim.py#L58)). |
| `simulation_templates.py` | Resolve caminho de script existente por arquitetura ([`simulation_templates.py:10`](defi_recon/phase2/simulation_templates.py#L10)); não é, por si só, um executor. |
| `cap_check.py` | Determina caps/cooldown como verdadeiro, falso ou desconhecido. |
| `economic.py` | Calcula `net_usd`, valida finitude/custos/reprodução/condições artificiais e estado econômico ([`economic.py:16`](defi_recon/phase2/economic.py#L16)). |
| `scorer.py` | Consolida hipótese, evidência, simulação, gates, provenance, severidade e estado final ([`scorer.py:159`](defi_recon/phase2/scorer.py#L159)). |
| `state.py` | Valida transições e requisitos de prova ([`state.py:27`](defi_recon/phase2/state.py#L27)). |

## 4. Cascade de fontes

A ordem efetiva usa `ENRICHMENT_FALLBACK_ORDER` quando definido; caso
contrário usa `phase1.enrichment.fallback_order` em `config.yaml`, e por fim o
default embutido. Nomes desconhecidos falham fechado com
`invalid_fallback_order`, sem executar fontes ([`source_intel.py`](defi_recon/phase1/source_intel.py)):

```text
github_repo_search -> github_code_search -> solscan_verification -> otter_pda
-> idl_catalog -> solscan_idl -> metaplex -> protocol_program_ids -> manual_override
```

`resolve_rpc_program_cascade` usa o caminho runtime sem GitHub aberto e tenta fontes independentes mesmo quando GitHub está rate-limited. O enrichment batch de identidade executa GitHub/cache e depois complementos ([`source_intel.py:254`](defi_recon/phase1/source_intel.py#L254), [`source_intel.py:1091`](defi_recon/phase1/source_intel.py#L1091)). Em `config.yaml`, `continue_on_rate_limit` é `true`.

Os caminhos não são um único loop: o runtime segue a ordem validada, mas só
executa fontes independentes (Solscan/Otter/IDL/Metaplex); GitHub, mapa de
protocolos e override não abrem requests nesse caminho. `attach_source_intel`
é o caminho batch de recon: chama o runtime por programa e mescla identidade,
source/deployment evidence e enriquecimento GitHub/protocolo/override.

| Fonte | Entrada/efeito | Status observáveis | Proveniência |
|---|---|---|---|
| GitHub repo/code | Busca repo, código e identidade; tokens podem falhar por token | ok, rate-limited, timeout, unavailable, inconclusive e falhas HTTP | Repo oficial confirmado pode ser `direct`; terceiro é `inferred`; hipóteses nunca contam. |
| Solscan verification/IDL | URL configurada com program ID | ok/verified/resolved, `http_401`, `http_404`, unsupported, timeout/unavailable | Payload útil confirmado pode ser `direct`; endpoint ausente ou falho não é direct. |
| Otter PDA | Consulta read-only do PDA/registro de verificação | ok/empty/unavailable/timeout/error | Payload repo/commit útil é `direct`. |
| IDL catalog | Consulta `SOLANA_IDLS_URL`; vazio não faz request | ok, not_configured, http_404/unavailable/timeout/error | IDL correspondente ao program é `direct`; catálogo ausente/falho não é. |
| Solscan IDL | Consulta URL específica, quando configurada | ok, http_401/http_404, unsupported, timeout/unavailable | IDL útil é `direct`. |
| Metaplex | Metadata de mint quando aplicável | ok/empty/unavailable/error | Metadata útil é evidência da fonte; não prova vulnerabilidade. |
| `PROTOCOL_PROGRAM_IDS` | Mapa determinístico protocol→program/mint | resolved ou não resolvido | `structured_enrichment` é `inferred`, salvo confirmação independente posterior. |
| `manual_override` | Dados fornecidos pelo operador | resolved/manual, mas sem fonte independente | Default `inferred`/`manual_override`; não aumenta independência. |

O header Solscan é `token: <SOLSCAN_API_KEY>` por padrão; o nome pode ser alterado por `SOLSCAN_AUTH_HEADER`. O header não é enviado às fontes não-Solscan ([`source_intel.py:178`](defi_recon/phase1/source_intel.py#L178)). A cascata registra erros e segue; só não resolve quando todas as fontes aplicáveis falham. IDs que não são base58 Solana válido são rejeitados antes da cascata ([`cli.py:47`](defi_recon/cli.py#L47)).

Regra central: apenas status de sucesso (`ok`, `verified`, `resolved`) com payload útil podem gerar `direct`; `http_401`, `http_404`, `not_configured`, `unsupported`, `empty`, `unavailable`, `timeout`, `rate_limited`, `error`, `failed` e `inconclusive` nunca são evidência direta.

## 5. Evidência e provenance

`ReconRecord` mantém `evidence_basis` e `evidence_origins` como mapas `{direct: [...], inferred: [...]}`; `FindingRecord` mantém uma base escalar (`direct`/`inferred`/`None`) e uma lista de origins ([`models.py:97`](defi_recon/models.py#L97), [`models.py:190`](defi_recon/models.py#L190)). No recon, esses mapas são copiados do candidato antes de `attach_source_intel` ([`cli.py:536`](defi_recon/cli.py#L536)).

`_provenance_from_evidence` e `_merge_evidence_provenance` ([`source_intel.py:187`](defi_recon/phase1/source_intel.py#L187), [`source_intel.py:224`](defi_recon/phase1/source_intel.py#L224)) fazem, em termos observáveis:

1. aceitam apenas status de sucesso e payload com campos úteis (program/repo/commit/PDA/mint/IDL/payload/data);
2. classificam fontes GitHub de terceiro como `inferred`;
3. removem duplicatas e ordenam as listas;
4. ignoram fontes `hypothesis` e reprodução como origem independente;
5. preservam falhas em `search_evidence`, mas não as promovem a `direct`.

`scorer._record_evidence_provenance` recompõe a proveniência do finding a partir de evidência atual, `search_evidence`, source/deployment evidence e declarações válidas ([`scorer.py:29`](defi_recon/phase2/scorer.py#L29)). `finalize_finding` ainda impõe consistência: se `evidence_quality` falha, remove origens direct e mantém no máximo base inferida; se há gate aprovado sem origem correspondente, marca a verificação como incompleta ([`scorer.py:159`](defi_recon/phase2/scorer.py#L159)).

Overrides manuais persistem `program_ids` como lista base58 e `architecture` quando fornecidos. O merge os propaga para `ReconRecord` e `FindingRecord`; a origem manual continua `inferred` e não promove evidência para `direct`. Esses program IDs também entram em `fork_accounts` quando o candidato não os tinha explicitamente.

`resolution_source` identifica a fonte que resolveu a identidade; `resolution_evidence` é um indicador separado de que há evidência de resolução. `search_evidence` preserva tentativas, status, token index e retry/backoff. `documented_vulnerabilities` é construído a partir de auditorias/incidentes e contém `matched_risk_surface`, status de evidência e contradição; menções não verificadas ficam em `unverified_mentions` ([`verification.py:211`](defi_recon/phase2/verification.py#L211)). Nenhum desses campos, isoladamente, prova exploração.

## 6. Gates, scoring e estados

### Precision

`score_precision` calcula um score agregado e breakdown de exposição, attack surface, verifiability, evidence quality e gates ([`precision.py:111`](defi_recon/phase1/precision.py#L111)). Os defaults no YAML são:

| Critério | Default |
|---|---:|
| `precision.verify_threshold` | 60 |
| `evidence_quality_min` | 0.5 |
| `verifiability_min` | 0.4 |

Evidence quality combina fontes direct utilizáveis, documentação, search items, resolução independente, programas, enrichment estruturado, base manual e observação on-chain. Verifiability combina programas/mints, resolução, fork accounts, invariante aplicável, hipótese explícita e simulação local; sem reprodução/refutação e sem simulação há teto de verifiability. Configuração inválida/NaN falha fechada. O threshold agregado não substitui os gates.

`blocking_reasons` nomeia falhas como `hypothesis_incomplete`, `simulation_not_verified`, `precision_gates_failed` e `precision_gate:evidence_quality`/`precision_gate:verifiability`, além de contradições, counter-evidence e caps quando aplicável. A fila de verify não equivale a confirmação.

### Hipótese e promoção

Templates estruturados são condicionais: `lending_cdp` usa consistência de valuation, `amm` accounting de liquidez, `stake_pool` janela de cache, `bridge` attestation/estado e `launchpad` estado/pool somente se a superfície correspondente existe ([`hypothesis.py:35`](defi_recon/phase2/hypothesis.py#L35)). Sem invariant, reprodução e refutação suficientes, o finding permanece candidato.

`transition_state` permite os estados `candidate`, `verified_invariant`, `economic_impact_confirmed`, `confirmed`, `rejected` e `inconclusive`, mas exige evidência específica: invariant verificado para `verified_invariant`; evidência técnica e econômica para confirmação; evidência de rejeição ou motivo explícito para os estados correspondentes ([`state.py:27`](defi_recon/phase2/state.py#L27)).

`assess_economic_impact` calcula `net = pnl - fees`, rejeita valores não finitos e só retorna `economic_impact_confirmed` com invariant técnico, reprodução, net positivo e `artificial_conditions is False` ([`economic.py:16`](defi_recon/phase2/economic.py#L16)). `severity_from_pnl` usa impacto do pool e PnL, com os limiares do YAML; vulnerabilidades documentadas podem elevar severidade, mas documentação não substitui simulação.

`SimulationResult` separa `declared`, `observed`, `evidence`, `economic` e
`independent_validation`. A declaração `caps_bypassed=true` não é suficiente:
o cap só deixa de bloquear quando há estado observável, evidência e validação
independente. `data_source` é `synthetic_fixture`, `operator_script` ou `real`;
os scripts locais de referência não são exploração on-chain. Para
`lending_cdp`, o modelo econômico também exige capital, slippage e custos
completos. Contradições, validação independente ausente ou dados incompletos
mantêm o finding não confirmado.
`reference_only` é propagado do JSON produzido pelo script para
`SimulationResult`, `FindingRecord` e `economic_impact`; identifica fixtures ou
sequências de referência e não é evidência de exploração real.

Os gates são independentes: `evidence_confidence` representa a qualidade/proveniência das fontes; `technical_exploitability` representa a reprodução local do invariant, incluindo caps; e `economic_viability` representa o impacto líquido validado. Portanto, uma simulação local verificada pode avançar para `verified_invariant` e `economic_impact_confirmed` mesmo com `evidence_quality` reprovada, enquanto ausência de simulação verificada ou caps não bypassados mantém o finding como candidato.

## 7. Fork local e simulação

`_verify_case` reavalia precision antes e depois de `run_simulation`, gera hipóteses, análise estática, caps e finding ([`cli.py:699`](defi_recon/cli.py#L699)). `run_simulation`:

- retorna `dry_run` quando dry-run está ativo;
- requer `SOLANA_TEST_VALIDATOR_BIN`/bin configurado ou Surfpool habilitado e disponível;
- inicia validator com `--reset --url mainnet-beta --clone ...`;
- exige `fork_accounts` e usa `simulation_script` fornecido ou o template seguro resolvido pela arquitetura;
- executa o script em subprocesso com ambiente sanitizado, timeout configurável e limites de recursos best-effort, lê `simulation_result.json` e preserva comando, script, hash/versão, contas e caminho;
- rejeita path traversal, caminhos fora dos diretórios permitidos e symlinks; valida schema e falha fechado em qualquer erro;
- só aceita status `verified` se `reproduction` e `invariant_violated` forem booleanos verdadeiros; caso contrário retorna `inconclusive`.

Os templates existentes são selecionados por arquitetura em `simulation_templates.py`, incluindo lending/CDP, AMM, stake/LST, bridge e launchpad ([`simulation_templates.py:10`](defi_recon/phase2/simulation_templates.py#L10)). O código de `fork_sim.py` não implementa sozinho uma exploração ou cria resultado econômico: o script e o JSON de resultado precisam existir. Falha, timeout, validator indisponível, contas ausentes, script ausente ou resultado inválido não confirmam.

O boundary do subprocesso remove credenciais do ambiente herdado, usa `FORK_SCRIPT_TIMEOUT_S` (default 60s), `FORK_SCRIPT_MEMORY_MB` (default 512 MB; best-effort em POSIX), valida o caminho do resultado antes de iniciar o validator e registra `simulation_script_sha256`/`simulation_script_version`. O schema aceita somente status `verified`/`inconclusive`, booleanos estritos para reprodução/invariante e números finitos ou `null` para valores econômicos. Qualquer violação permanece `inconclusive`.

## 8. Storage

`storage.py` define uma interface `Storage` com append/write/read/cache get/set ([`storage.py:17`](defi_recon/storage.py#L17)).

| Backend | Implementação | TTL |
|---|---|---|
| JSONL | `JsonlStorage`, leitura/escrita de linhas JSON e cache em memória | Cache baseado em `time.time`; artefato histórico permanece JSONL. |
| SQLite | `SqliteStorage`, tabelas `recon`, `findings`, `documented_vulnerabilities`, `incident_cache` | `expires_at`/TTL no cache. |
| PostgreSQL | `PostgresStorage` opcional via `psycopg2`, mesmas coleções em JSONB | TTL no cache. |

`get_storage` escolhe `jsonl` por default e aceita `sqlite`/`postgres`; backend desconhecido falha ([`storage.py:240`](defi_recon/storage.py#L240)). O CLI mantém JSONL mesmo quando um backend alternativo também é escrito ([`cli.py:289`](defi_recon/cli.py#L289)). Paridade de esquema é estrutural/JSON, não há migração formal versionada encontrada.

## 9. Gaps e ambiguidades conhecidos

Os itens abaixo são observações do código atual; não são afirmações de segurança.

1. A política de evidência agora é compartilhada por `precision.py`, `source_intel.py` e `scorer.py` via `defi_recon/evidence.py`: status de sucesso sem payload útil não é utilizável. O ponto restante de atenção é manter fixtures e integrações aderentes ao contrato ([`evidence.py:1`](defi_recon/evidence.py#L1)).
2. `FindingRecord.evidence_basis` continua escalar, enquanto `ReconRecord.evidence_basis` é mapa direct/inferred por contrato. `finalize_finding` converte determinísticamente: direct útil → `direct`; somente inferido → `inferred`; nenhum → `None` ([`models.py:97`](defi_recon/models.py#L97), [`models.py:190`](defi_recon/models.py#L190), [`scorer.py:159`](defi_recon/phase2/scorer.py#L159)).
3. A cascata agora tem precedência explícita env > YAML > default e validação central; os dois caminhos continuam deliberadamente distintos, conforme descrito na seção 4 ([`source_intel.py`](defi_recon/phase1/source_intel.py)).
4. `.env.example` é verificado por teste contra `load_env()`; variáveis cujo default estrutural é YAML continuam documentadas como override de ambiente ([`cli.py`](defi_recon/cli.py), `tests/test_config_alignment.py`).
5. `SOLANA_IDLS_URL` não tem default hardcoded; vazio gera `not_configured` e nenhuma requisição. O operador deve apontar explicitamente para um catálogo compatível ([`source_intel.py`](defi_recon/phase1/source_intel.py)).
6. A diferença entre `resolve_rpc_program_cascade` e `attach_source_intel` é uma separação de execução documentada, não uma promessa de loop uniforme ([`source_intel.py`](defi_recon/phase1/source_intel.py)).
7. O executor resolve primeiro um `simulation_script` explícito, depois procura `scripts/<protocol>_<architecture>.py` na raiz do repositório e, por fim, usa o template seguro por arquitetura. O repositório inclui `scripts/pumpfun_launchpad.py` como fixture determinística de referência: ela valida o contrato local com valores sintéticos e não representa exploração real. Os demais protocolos continuam inconclusivos sem sequência fornecida; não há simulação on-chain automática ([`simulation_templates.py:10`](defi_recon/phase2/simulation_templates.py#L10), [`fork_sim.py:29`](defi_recon/phase2/fork_sim.py#L29), [`scripts/pumpfun_launchpad.py`](scripts/pumpfun_launchpad.py)).
8. `confirmed` permanece aceito apenas como estado legado/deprecated para
   compatibilidade de consumidores antigos. O fluxo principal emite
   `economic_impact_confirmed`, e ambos exigem invariante, reprodução,
   `net_usd > 0` e `artificial_conditions=False` em uma transição explícita;
   o scorer não emite `confirmed` ([`state.py`](defi_recon/phase2/state.py),
   [`scorer.py`](defi_recon/phase2/scorer.py)).
9. Placeholders e IDs não-base58 são tratados como `invalid_program_id` e não entram no cascade; portanto um arquivo antigo contendo `PROGRAM_ID_*_AQUI` pode permanecer como candidato não resolvido, mas não deve ser usado como program ID de consulta ([`cli.py:47`](defi_recon/cli.py#L47), [`discovery.py:251`](defi_recon/phase1/discovery.py#L251)).
10. Não foi encontrado no código um mecanismo de verificação on-chain de exploração real; observações RPC, notícias, auditorias e GitHub são registrados como evidência/contexto e passam por gates distintos.
11. TODO/FIXME: não foi encontrado um índice de TODO/FIXME que altere o fluxo nos módulos centrais inspecionados. Os artefatos `*_todo.jsonl` são pendências operacionais, não marcadores de implementação incompleta.

## 10. Mapa de testes

### Cobertura diretamente relevante

`tests/test_adversarial_pipeline.py` é a matriz adversarial principal. Ela cobre gates e contradições, valores não finitos, validator/contas/script, configuração inválida, hipótese estruturada, manual-only, hipóteses não sendo evidência, provenance de finding, GitHub rate/fallback, terceiro não direct, duplicatas, cascata configurável, IDL ausente/404/timeout, auth Solscan, placeholders, consistência recon→finding, simulação local, economic impact, state machine, serialização e templates por arquitetura ([`tests/test_adversarial_pipeline.py:27`](tests/test_adversarial_pipeline.py#L27)–[`tests/test_adversarial_pipeline.py:991`](tests/test_adversarial_pipeline.py#L991)).

`tests/test_override_cli.py` cobre contrato JSON do `override add`, idempotência, rejeição de EVM/base58 inválido, parser de pool, determinismo de ID, provenance do override e uso durante recon ([`tests/test_override_cli.py:22`](tests/test_override_cli.py#L22)).

`tests/test_pipeline.py` cobre descoberta de incidentes/eventos/RPC, enrichment GitHub/IDL/Solscan, fallback/rate, overrides, filas/precision, pools, CLI, hipóteses, simulação, economia, verificação, duplicatas, temporal, scheduler, métricas, storage, provedores e determinismo ([`tests/test_pipeline.py:54`](tests/test_pipeline.py#L54)–[`tests/test_pipeline.py:1460`](tests/test_pipeline.py#L1460)).

`tests/test_config_alignment.py` cobre a inclusão de nomes do `.env.example` em
`load_env`, precedência env/YAML/default, rejeição fail-closed de fontes
desconhecidas e uso da ordem configurada no runtime.

`tests/test_postgres_integration.py` cobre paridade JSONL/SQLite/Postgres quando
`DATABASE_URL` e `psycopg2` estão disponíveis; caso contrário o teste faz skip
explícito, sem simular uma integração real.

`tests/test_fork_smoke.py` cobre o executor local com resultado mockado
verificado e o fallback sem validator, preservando o estado candidato e
`simulation_not_verified`.

### Lacunas de teste observáveis

- Não foi encontrado teste que execute uma exploração real ou uma transação em mainnet; os testes de fork são locais/mocados e a suíte não é prova on-chain.
- A cobertura é extensa para os gates e cascata, mas não substitui revisão de integração com endpoints reais Solscan/Otter/IDL, disponibilidade dos binários locais ou layouts reais de todos os pools.
- `PostgresStorage` tem implementação, mas a suíte indicada verifica principalmente paridade JSONL/SQLite; não foi encontrado teste de integração PostgreSQL real.
- A integração Postgres real é condicional ao ambiente: sem `DATABASE_URL` ou
  `psycopg2`, o teste é explicitamente pulado; isso não é evidência de que um
  servidor Postgres esteja disponível.
- A suíte cobre freshness temporal inválida e payload desconhecido de provedor
  como `unverified`; isso não substitui testes contra todos os schemas reais de
  provedores externos.

Este documento descreve também a implementação incremental do executor local e seus testes; não descreve verificação on-chain.
