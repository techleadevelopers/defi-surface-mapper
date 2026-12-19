# RELATORIO_BENCHMARK_SANCTUM

Benchmark de fechamento do ciclo adversarial Sanctum. Este relatório registra
somente dados observados pelo pipeline; ausência de artefato permanece C.

| Modo | IDL | Source | Accounts | PDAs | Hypotheses | Attack plans | Fork state | Transactions | Before/after | Independent validation | N | State | Simulation |
|---|---|---|---|---|---:|---:|---|---|---|---|---:|---|---|
| IA=true | available | available | não resolvidas | não resolvidas | 5 | 0 | ausente | 0 | ausente | ausente | 0 | candidate | synthetic_simulation |
| IA=false | available | available | não resolvidas | não resolvidas | 5 | 0 | ausente | 0 | ausente | ausente | 0 | candidate | synthetic_simulation |

## Resultado

`N=0` é válido e foi preservado. Nenhuma transação foi executada neste
benchmark porque o adapter ainda não recebeu contas concretas/PDA materializada,
liquidez local e validator Sanctum ativo.

Bloqueios atuais:

- `accounts_unresolved`
- `pdas_unresolved`
- `operator_sequence_required`
- `fork_state_missing`
- `before_after_missing`
- `independent_validation_missing`

## Regra de fechamento

`operator_sequence_required` só pode ser removido quando adapter, planos
materializados, fork, transações, snapshots before/after, validação independente
e `real_verification` estiverem simultaneamente comprovados. Até lá, o finding
permanece `candidate`, `fallback_used=C`.

O benchmark não fabrica contas, PDAs, transações, PnL ou evidência. Quando uma
execução real ocorrer, `exploit_results` deverá registrar cada tentativa,
inclusive as que falharem; `N=0` continuará sendo um resultado válido quando as
tentativas e seus motivos estiverem documentados.
