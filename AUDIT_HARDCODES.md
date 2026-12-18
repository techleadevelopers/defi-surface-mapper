# Auditoria de hardcodes, placeholders e stubs no runtime

Auditoria somente-leitura realizada em 2026-12-18. Nenhum código, teste ou
arquivo de configuração foi alterado nesta auditoria. Ocorrências repetidas
com o mesmo contrato são agrupadas.

## Tabela

| arquivo:linha | campo/valor | hardcoded? | classificação | evidência (código) | impacto no finding |
|---|---|---:|---|---|---|
| defi_recon/phase2/simulation_templates/amm.py:1-15; bridge.py:1-10; launchpad.py:1-10; lending_cdp.py:1-10; lst.py:1-10 | status=inconclusive, reproduction=false, invariant_violated=false, PnL/fees=None | Sim, deliberado | LEGÍTIMO | Templates de operador escrevem somente resultado inconclusivo e exigem sequência específica. | Não promovem; impedem promoção até haver script real. |
| scripts/pumpfun_launchpad.py:1-40 | placeholder Pump.fun; status=inconclusive, reference_only=true, data_source=synthetic_fixture | Sim, deliberado | LEGÍTIMO | O próprio script declara que a sequência real requer pesquisa; não inventa instruções, invariant ou economics. | Candidate/inconclusive; não afirma exploit nem impacto econômico. |
| scripts/fixtures/lending_cdp/reference_common.py:10-27 e scripts/fixtures/lending_cdp/*.py:4-11 | valores fixos de verified, reprodução, caps, PnL, fees, net e observed | Sim | LEGÍTIMO | base() marca reference_only=true e data_source=synthetic_fixture; fixtures são de contrato local. | Testam gates; a política econômica bloqueia confirmação sintética. |
| defi_recon/phase2/fork_sim.py:23-24; config.yaml:68-71 | timeout 60s, memória 512 MB, donation/flash-loan defaults | Sim/configurável | LEGÍTIMO para limites; LEGÍTIMO como defaults de cenário | Timeout/memória são limites de segurança. donation_sol/flash_loan_size_sol são declarados no YAML, mas não são consumidos pelo executor. | Limites não promovem; os dois últimos não influenciam resultado real atualmente. |
| defi_recon/phase2/fork_sim.py:149-177 | schema estrito; status verified/inconclusive; booleanos; números finitos | Sim, regra de schema | LEGÍTIMO | Resultado malformado, string booleana ou NaN fica inconclusive. | Evita promoção por declaração malformada. |
| defi_recon/phase2/fork_sim.py:376-391 | comparação declared versus observed para caps/reproduction/invariant | Não | LEGÍTIMO | Contradições são anexadas a observed.contradictions. | Chega ao scorer e bloqueia promoção. |
| defi_recon/phase2/fork_sim.py:394-427 | net_usd do JSON copiado e economic também copiado | Não | GAP | sim.get("net_usd") é preservado; não há comparação com pnl_usd-fees_costs_usd. | Finding pode expor simulation.net_usd divergente do economic_impact.net_usd recalculado. |
| defi_recon/phase2/fork_sim.py:51-64 e :276-299 | data_source inferido pelo case/caminho do script | Sim | GAP | Script externo sem data_source vira operator_script; data_source escrito pelo JSON do script não é adotado como origem final. | Fixture sintética fora de scripts/ pode ser tratada como operador e chegar à confirmação. |
| defi_recon/phase2/economic.py:20-38 | fallback de pnl_usd/fees_costs_usd para finding/candidate | Sim, fallback | GAP | Se a simulação não possui os valores, aceita finding.pnl_usd, finding.fees_costs_usd ou candidate.economic_impact. | Economics declarada no caso pode produzir net sem execução completa quando a função é chamada diretamente. |
| defi_recon/phase2/economic.py:57 e :76-80 | data_source ausente é confiável; bloqueio compara somente synthetic_fixture | Sim | GAP | independent_passed = not data_source or ...; condição econômica também aceita not data_source. | Simulação sem origem pode confirmar sem independent validation; fixture não marcada não falha fechada. |
| defi_recon/phase2/economic.py:93 | reference_only apenas copiado para saída | Sim, default booleano | GAP | reference_only não participa da condição de economic_impact_confirmed. | Resultado reference_only com operator_script pode promover se demais campos forem positivos. |
| defi_recon/phase2/cap_check.py:35-47 | fallback para risk_surface.caps_per_tx/cooldown | Sim, fallback | GAP | Sem simulation, caps_per_tx=false e cooldown=false retornam False. | Chamador sem simulação pode declarar caps bypassados por risk surface estático. O CLI atual passa simulação, mas a API isolada não é fail-closed. |
| defi_recon/phase2/cap_check.py:7-20 e :35-40 | caps só bypassam com observed/evidence/independent passed | Não | LEGÍTIMO | Exige mapa observed, evidence não vazia, independent_validation.passed e chave observável. | caps_bypassed declarado sem prova retorna None e bloqueia. |
| defi_recon/phase2/scorer.py:184-200 | observed_state_missing/simulation_evidence_missing | Não | LEGÍTIMO, com ressalva | Exige observação/evidence quando sim.data_source existe e independent validation passada. | Protege scripts classificados; depende do GAP de classificação de origem. |
| defi_recon/phase2/scorer.py:250-260 e state.py:31-56 | transições com invariant, reprodução, net positivo e artificial_conditions | Não | LEGÍTIMO | transition_state exige evidências explícitas; scorer chama após gates técnicos/econômicos. | Declared isolado não basta no fluxo normal. |
| defi_recon/cli.py:835-839 e phase2/verification.py:261-324 | verify_finding após finalize_finding | Não | GAP | Finding é finalizado antes; verification apenas recebe lista, sem recomputar state/exploitable/economic_impact. | Contradição descoberta depois pode ficar anexada a finding já promovido. |
| defi_recon/models.py:161, :174, :184-190 | SimulationResult.fork=local, status=inconclusive, data_source=None | Sim, defaults | GAP de API | Status inconclusive é seguro, mas fork=local/data_source=None são permissivos para construção manual. | Caller pode montar status verified com reprodução/invariant sem executor; combinado com economics fallback, pode promover. |
| defi_recon/phase1/source_intel.py:1315-1322 | architecture=financial e risk_surface de inferência | Sim | GAP | Resolver apenas identity escreve arquitetura financeira e risk surface textual, sem arquitetura observada do protocolo. | Placeholder vaza para ReconRecord, score, rota e finding. |
| defi_recon/phase1/architecture.py:28-36 | classificação por substring em label, program_id e símbolo | Sim, heurística | GAP de precisão | Procura amm/swap/lending/etc. no texto concatenado, inclusive program_id; não exige decode/IDL. | Pode inferir arquitetura errada e alterar risk surface/queue/precision. |
| defi_recon/phase1/precision.py:10-13, :118-154, :220-255 | pesos, score e thresholds | Sim, parcialmente configurável | LEGÍTIMO | Score é priorização; gates independentes usam evidence, programas, mints, hipótese e simulação. | Não confirma exploit sozinho. |
| defi_recon/phase1/precision.py:218-227 | structured_enrichment/manual_override em evidence quality | Sim, regra | LEGÍTIMO | Entram em inferred, não direct; direct exige evidence utilizável/origem independente. | Pode elevar score, mas não falsifica evidence_basis.direct. |
| defi_recon/phase1/queue.py:11-55 e :64-81 | risk_score, verify/research/inventory, threshold 60, override verify | Sim/configurável | LEGÍTIMO | Roteamento é calculado; override é decisão explícita e não bypassa gates do finding. | Fila organiza trabalho, não confirma exploit. |
| defi_recon/cli.py:361 | verify_ready=sum(queue == verify) | Não | LEGÍTIMO | Contagem direta dos registros; não é None/fixa. | Representa a quantidade pronta para verify. |
| defi_recon/cli.py:847-852 | from-recon aplica overrides e filtra queue=verify | Não | LEGÍTIMO | selected contém somente queue == verify; override explícito ocorre antes. | research/inventory não entram sem override. |
| defi_recon/evidence.py:36-45; phase1/precision.py:160-180; phase2/scorer.py:30-88 | status de sucesso mais payload útil para direct | Não | LEGÍTIMO | Falhas, hipótese, reprodução, fallback e payload vazio são excluídos. | Evita placeholder/HTTP 200 vazio como evidência direta. |
| defi_recon/phase1/entity_resolver.py:10, :31-99, :102-162 | Raydium program id, offsets/layout e consultas RPC | Sim, conhecimento específico | LEGÍTIMO | ID/offsets são usados só na decodificação Raydium; falha retorna unresolved/unavailable. | Dados derivam de RPC; layout não é aplicado genericamente. |
| defi_recon/phase1/risk_surface.py:56-105 | campos ausentes None/empty e stale_pricing derivado | Sim, regra | LEGÍTIMO | Docstring diz “Never invents data”; deriva stale apenas de cache window explícita. | Ausência não vira vulnerabilidade confirmada. |
| config.yaml:3-14 | fallback_order e continue_on_rate_limit=true | Parcial | GAP | fallback_order é usado; continue_on_rate_limit não aparece no runtime. | Chave documentada pode dar falsa sensação de controle de rate limit. |
| .env.example:58, :66-77 | FORK_CLONE_ACCOUNTS, DRY_RUN, LOG_LEVEL, TEMPORAL_* e PRECISION_* | Sim | GAP | Nomes são carregados por cli.load_env, mas não são consumidos pelo runtime encontrado; precision usa cfg/YAML. | Alterar variáveis não altera o comportamento esperado; pode impedir promoção legítima ou mascarar configuração. |
| config.yaml:70-71 | donation_sol e flash_loan_size_sol | Sim | GAP de configuração morta | Não há leitura desses campos em defi_recon; executor usa valores escritos pelo script. | Ajustar cenário no YAML não altera reprodução/economics reais. |
| defi_recon/storage.py:129-138 versus :207-215 | limpeza de documented_vulnerabilities | Não | GAP de paridade | SQLite limpa a tabela auxiliar ao substituir recon/findings; Postgres não limpa. | Postgres pode manter vulnerabilidades documentadas obsoletas em relatórios/metrics. |
| defi_recon/storage.py:19-37, :40-80, :82-160, :163-237 | payload completo nos backends | Não | LEGÍTIMO, exceto paridade acima | _payload usa to_dict e os backends persistem JSON; cache possui TTL. | Campos reference_only/data_source/observed/evidence são preservados no payload principal. |
| tests/test_pipeline.py:770-795 e tests/test_fork_smoke.py:20-100 | mocks que escrevem verified/reproduction/invariant/economics | Sim, teste | LEGÍTIMO | São scripts locais com observed/evidence/independent validation; não são produção. | Cobrem contrato, não alegam sequência real. |
| tests/test_fork_smoke.py:207-244 e scripts/fixtures/lending_cdp/* | fixtures sintéticas positivas | Sim, teste | LEGÍTIMO | PumpFun e lending fixtures são synthetic_fixture/reference_only. | Testam que sintético não confirma. |
| tests/test_pipeline.py:811-827 | assess_economic_impact sem data_source/observed/evidence | Sim, fixture mínima | GAP de cobertura | Teste espera confirmação com simulation dict sem origem, observação ou independent validation. | Normaliza o caminho permissivo de economic.py; falta teste fail-closed para origem ausente. |
| tests/test_pipeline.py:678-699 e tests/test_override_cli.py:193-207 | research/inventory não processados | Não | LEGÍTIMO | Há testes explícitos para seleção somente verify e queue research. | Cobertura adequada desse gate. |
| tests/ | rebaixamento após contradição descoberta por verify_finding | Não encontrado | GAP de cobertura | Existem testes de contradição no scorer, mas não foi encontrado teste finalize promoted -> verify_finding contradictory -> state rebaixado. | O GAP da segunda etapa pode regressar sem teste. |

## Resumo

### Quantidade de GAPs

Foram identificados **16 GAPs** na tabela. Eles incluem riscos de promoção,
gaps de boundary/API, configuração morta e paridade de storage. Fixtures
sintéticas, defaults de segurança e thresholds documentados não foram contados.

### Três GAPs mais críticos

1. **Verificação independente não reavalia estado** — cli.py:835-839 e
   verification.py:261-324. Contradições posteriores ficam em annotations e não
   necessariamente removem economic_impact_confirmed.
2. **Origem ausente é aceita como confiável** — economic.py:57 e :76-80.
   data_source=None desativa independent validation e não bloqueia confirmação.
3. **Arquitetura financial sem prova de arquitetura** — source_intel.py:1315-1322.
   Resolver identidade escreve architecture=financial e risk surface inferido.

### Fixtures legítimas documentadas

- Templates de architecture: inconclusive até script específico.
- scripts/pumpfun_launchpad.py: reference_only/synthetic_fixture, sem PnL e sem
  reprodução.
- scripts/fixtures/lending_cdp/*: reference_only/synthetic_fixture.
- Mocks de tests/: contrato local, não evidência de produção.
- Timeout/memória, schema estrito e thresholds de precision/queue: segurança e
  priorização, não evidência de exploit.

### O que impede o resultado REAL

1. donation_sol/flash_loan_size_sol estão mortos no runtime.
2. Variáveis .env.example de precision, temporal, dry-run, clone e log são
   expostas/carregadas, mas não efetivas no caminho auditado.
3. Templates exigem script específico; sem pesquisa/IDL/source, não há sequência
   real.
4. architecture=financial e risk_surface inferidos podem parecer dados reais.
5. simulation.net_usd declarado e economic_impact.net_usd recalculado podem
   divergir.
6. Postgres pode manter documentação antiga.

### O que pode promover indevidamente

- data_source=None em economic.py;
- reference_only=true sem gate de promoção;
- fallback de PnL/fees do candidate/finding;
- check_caps sem simulation usando apenas risk_surface;
- contradição descoberta depois de finalize_finding.

No fluxo principal, run_simulation normalmente injeta data_source, o scorer
exige observed/evidence/independent validation e synthetic_fixture é bloqueado.
Os itens acima são gaps de boundary/API e de rechecagem, não afirmação de que
toda execução atual promove indevidamente.

### O que pode impedir promoção legítima

- Knobs de .env.example não alteram o runtime.
- Arquitetura financial inferida pode levar o caso à rota/gates errados.
- Script real sem observed/evidence/independent validation fica inconclusive,
  comportamento correto e fail-closed.
- continue_on_rate_limit não tem efeito.
- Documentação obsoleta em Postgres pode contaminar relatórios.

## Verificações solicitadas

- net_usd central: economic.py:38 calcula pnl-fees; economic.py:29-37 valida
  finitude.
- Sintético: executor classifica scripts do repositório como synthetic_fixture,
  mas economic.py aceita origem ausente.
- caps_bypassed: declaração sem prova retorna None com simulação; fallback de
  risk surface é permissivo sem simulação.
- Estado: state.py exige evidência, mas verification.py ocorre após finalização.
- Slot fixo: não encontrado no runtime; discovery usa slots de RPC/eventos.
  O 100.0 de precision.py:135 é curva de freshness, não slot.
- IDs/mints/pools: resolver usa RPC e preserva ausência como vazio; maps/overrides
  são entradas operacionais inferidas. Não foi encontrado endereço placeholder
  no runtime fora de fixtures/testes.
- verify --from-recon filtra queue=verify em cli.py:851; override explícito
  ocorre antes e o recon correspondente persiste queue=verify.
- Duplicatas: recon/verify deduplicam; há cobertura em test_override_cli.py:160-190.

## git diff --check

Executado após a criação deste relatório; não apresentou whitespace error.
