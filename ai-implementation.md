FASE 1 — RECON
  ├─ regra (determinístico): eventos on-chain, getProgramAccounts, dedupe, provenance
  ├─ IA (local, batch, saída JSON): 
  │    - incidente (texto) → nome do protocolo (para resolver program id)
  │    - código/IDL → architecture + risk surface candidato
  │    - título de notícia → cluster de incidentes (dedupe)
  │    - hipótese específica do código lido
  └─ validação por regra/on-chain DEPOIS da IA:
       program id existe? mint existe? architecture bate com conta? 
       (se não bate, descarta ou marca inferred)
        │
        ▼
  recon.jsonl (candidatos com source, provenance, confidence, evidence_basis)
        │
FASE 2 — VERIFY (sem IA na decisão)
  hypothesis → static → fork → cap check → scorer → findings
  (a IA pode ter gerado a hipótese na Fase 1; a confirmação é regra/on-chain)