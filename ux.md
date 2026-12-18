1. Por baixo: o que o override add faz vs. o que o enrichment faz
O comando individual (override add) tem um papel estreito e deliberado: ele não faz OSINT. Ele só registra o que o operador/usuário deu:

--program-id <base58> → identidade do programa

--mint <base58> → identidade do token

--pool <account> → parser do pool → extrai mints[] + programs[] (owner) + architecture: amm

--repo <url> → opcional, só um hint de repositório

--architecture, --risk-surface, --protocol → metadados declarados

E marca evidence_basis: inferred, origin: manual_override. Ou seja: o que o usuário digitou não é evidência — é ponto de partida. O OSINT (Solscan Verification, Otter PDA, IDL catalog, Metaplex, GitHub batch) roda depois, no recon, e é ele que promove para evidence_basis: direct quando acha fonte independente.

Isso é o design correto e é o que o README chama de "nome nunca prova ownership". O frontend não deve tentar "confirmar" nada — ele só coleta a identidade e mostra o que o runtime descobriu.

2. Como o frontend deveria expor isso pro usuário final
A pergunta real é: o usuário final cola um program id e espera ver o quê? Minha recomendação é um fluxo em 2 estágios visíveis na UI, espelhando o runtime:

Estágio 1 — "Add Solana Entity" (form de entrada)
Campos, na ordem que faz sentido pro usuário:

Campo	Obrigatório	UI	Observação
Tipo	sim	radio: Program / Mint / Pool account	Define qual validação base58 e qual parser roda
Identificador	sim	input base58	Validação client-side: 32–44 chars, sem 0/O/I/l. Rejeita 0x... com mensagem clara ("isso é endereço EVM; cole um program id/mint/pool Solana base58")
Protocolo	opcional	input texto	Nome limpo; se vazio, o runtime infere pelo enrichment
Architecture	opcional	select (amm, lending_cdp, stake_pool, bridge, launchpad, unknown)	Se Pool, o parser pode preencher amm automaticamente
Repo (opcional)	opcional	input URL	Deixar claro na UI: "hint para OSINT; não é confirmação" — o enrichment valida se é oficial (owner/org) ou terceiro (inferred)
Risk surface (opcional)	opcional	textarea JSON ou tags	Só se o operador souber; o runtime extrai o resto
O botão "Add" chama override add --json e imediatamente renderiza o entity_status que volta (o contrato JSON do PATCH A: id, protocol, program_ids, mints, architecture, resolution, resolution_source, evidence_basis{direct,inferred}, evidence_origins, precision_score, precision_breakdown, confidence, gates_passed, blocking_reasons, risk_surface, state, queue, scheduler_priority).

Estágio 2 — o que a UI mostra logo após o "Add"
Esse é o ponto que mais importa pra experiência. O usuário colou um program id; ele precisa entender em 1 olhada o que o runtime sabe e o que falta. Sugestão de layout em 3 blocos:

Bloco A — Identidade resolvida

protocol, program_ids[], mints[], architecture

resolution (resolved/unresolved) + resolution_source (qual fonte resolveu: solscan_verification, 
otter_verify_pda
, idl_catalog, manual_override, unresolved)

Se Pool: mostrar mints[] (base + quote) e programs[] (owner) que o parser extraiu

Bloco B — Evidência (o coração)

evidence_basis.direct[] vs evidence_basis.inferred[] — visualmente separados, com cor diferente (verde = direct, cinza = inferred). O usuário precisa ver que manual_override é inferred, não confirmação.

evidence_origins — de onde veio cada coisa (Solscan Verified? Otter PDA? IDL? repo oficial? repo terceiro?)

resolution_evidence — se ainda for None, mostrar explicitamente: "Nenhuma fonte independente respondeu ainda — rode o recon ou verifique as credenciais Solscan/IDL"

precision_score + precision_breakdown — barra de progresso com os gates (evidence_quality, verifiability, etc.), cada um com ✓/✗ e o motivo

Bloco C — Estado e bloqueios

state (candidate / verified_invariant / economic_impact_confirmed / rejected / inconclusive) — badge

blocking_reasons[] — lista clicável: cada gate falho com link para "o que é" e "o que falta" (ex.: simulation_not_verified → "rode fork local"; evidence_quality → "nenhuma fonte independente; verifique Solscan/Otter/IDL")

queue e scheduler_priority — só relevante se o usuário for operador

O detalhe de UX que faz diferença
O usuário final não deveria precisar rodar recon e verify manualmente. A UI deveria, após o Add, oferecer um botão "Run analysis" que:

chama recon --input <arquivo com o override> --manual-overrides ... --json

mostra o entity_status atualizado (agora com search_evidence das fontes tentadas)

oferece "Verify (local fork)" que chama verify --from-recon --json e mostra findings com state, blocking_reasons, verification_gates, economic_impact

Ou seja: o form é a porta de entrada, mas o usuário nunca vê os comandos. O backend/CLI é a fonte da verdade; o frontend é uma camada de renderização do entity_status e dos findings.

Sobre o --repo opcional
Vale um cuidado especial na UI porque é onde o usuário pode "envenenar" a evidência sem querer. Recomendo:

Label: "Repositório (opcional) — usado como hint de OSINT"

Help text: "Se você informar um repo, o runtime verifica se é oficial (owner/org/nome). Repo de terceiro não conta como evidência direta."

Se o usuário informar um repo que o enrichment classificar como terceiro, a UI deve mostrar evidence_origins com o repo marcado como inferred e não promover evidence_quality. Isso é o comportamento fail-closed do README, e a UI precisa ser honesta sobre isso — não esconder.

Fluxo resumido (o que o usuário vê)
text
[Form: tipo + base58 + protocolo/arch/repo opcionais]
        │  override add --json
        ▼
[entity_status: identity + evidence (direct/inferred) + gates + blocking]
        │  botão "Run analysis" → recon --json
        ▼
[entity_status atualizado: search_evidence, resolution_evidence, origins]
        │  botão "Verify (local fork)" → verify --json
        ▼
[findings: state, blocking_reasons, economic_impact, verification_gates]