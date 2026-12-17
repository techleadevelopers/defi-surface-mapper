#!/usr/bin/env python3
"""
hunt_solana_ids.py — Local fixture template
Busca em massa PROGRAM IDS e MINTS Solana via GitHub code search
(sem clonar repos), com filtro temporal por commit e validação read-only.

MEMORIA PROPRIA: solana_ids.txt (uma linha por repo "perfil/repo")
 - Repo ja listado e PULADO.
 - Ao analisar repo novo, grava "perfil/repo" (append+flush).
 - Dedupe de arquivo DENTRO da execucao: PROCESSED_THIS_RUN.

SAIDA:
 - <out>/program_live.jsonl / program_dead.jsonl
 - <out>/mint_live.jsonl    / mint_dead.jsonl
 - <out>/_cursor.json
"""
from __future__ import annotations
import argparse, json, os, re, sys, time, math, socket, threading
import requests
from datetime import datetime, timezone

try:
    import base58
    HAVE_BASE58 = True
except ImportError:
    HAVE_BASE58 = False

# =========================================================================
# THROTTLE (code search = 10 req/min autenticado)
# =========================================================================
_MIN_INTERVAL = 6.5
_last_ts = 0.0
_lock = threading.Lock()

def _throttle():
    global _last_ts
    with _lock:
        now = time.time()
        wait = _MIN_INTERVAL - (now - _last_ts)
        if wait > 0:
            time.sleep(wait)
        _last_ts = time.time()

# =========================================================================
# REGRAS DE EXTRACAO — SOLANA program id / mint
# =========================================================================
RULES = {}
PRIORITY = {}

def R(name, pat, flags=re.I, prio=50):
    RULES[name] = re.compile(pat, flags)
    PRIORITY[name] = prio

# ── 1) PROGRAM ID explicito (nome de variavel) ───────────────────────────
R("program_id_named",
  r'(?i)\b(?:PROGRAM_ID|PROGRAMID|PROGRAM_ID_PUBKEY|SOLANA_PROGRAM_ID|'
  r'DEPLOY_PROGRAM_ID|IDL_ADDRESS|ANCHOR_PROGRAM_ID|VAULT_PROGRAM_ID|'
  r'POOL_PROGRAM_ID|MARKET_PROGRAM_ID)["\'\s:=]{1,8}([1-9A-HJ-NP-Za-km-z]{32,44})',
  prio=1)

# ── 2) Program ID em declaração Anchor / solana ──────────────────────────
R("program_id_anchor",
  r'(?i)(?:declare_id!\s*\(\s*["\']|Program ID:\s*|programId\s*[:=]\s*["\'])'
  r'([1-9A-HJ-NP-Za-km-z]{32,44})',
  prio=2)

# ── 3) Program ID em .json IDL / anchor ──────────────────────────────────
R("program_id_idl",
  r'"address"\s*:\s*"([1-9A-HJ-NP-Za-km-z]{32,44})"',
  prio=3)

# ── 4) Program id genérico base58 (32-44 chars) próximo a "program" ──────
R("program_id_context",
  r'(?i)(?:program(?:_| )?id|programId|program_address)[^\n]{0,40}?([1-9A-HJ-NP-Za-km-z]{32,44})',
  prio=5)

# ── 5) MINT explicito (nome de variavel) ─────────────────────────────────
R("mint_named",
  r'(?i)\b(?:MINT|MINT_ADDRESS|MINT_PUBKEY|TOKEN_MINT|TOKEN_ADDRESS|'
  r'SPL_MINT|SOL_MINT|BASE_MINT|QUOTE_MINT|MINT_ID)["\'\s:=]{1,8}([1-9A-HJ-NP-Za-km-z]{32,44})',
  prio=10)

# ── 6) Mint em contexto "mint" / "token" ─────────────────────────────────
R("mint_context",
  r'(?i)(?:mint(?:_| )?address|mintAddress|token\s*[:=]\s*["\']|'
  r'mint\s*[:=]\s*["\'])([1-9A-HJ-NP-Za-km-z]{32,44})',
  prio=12)

# ── 7) Token-2022 / account data (pubkey genérica) ───────────────────────
R("pubkey_generic",
  r'\b([1-9A-HJ-NP-Za-km-z]{32,44})\b',
  prio=30)

# =========================================================================
# PLACEHOLDER
# =========================================================================
FAKE_WORDS = ["YOUR_", "REPLACE", "EXAMPLE", "TEST", "DEMO", "XXXX", "your_",
              "placeholder", "changeme", "dummy", "here", "localhost",
              "127.0.0.1", "sample", "insert", "SEU_", "SUA_", "TROQUE",
              "SUBSTITUA", "INSIRA", "COLOQUE"]

PLACEHOLDER_PATTERNS = [
    r'\$\{', r'\{\{', r'\}\}',
    r'<[A-Za-z_][A-Za-z0-9_ \-]*>',
    r'encodeURIComponent', r'process\.env', r'env\(', r'os\.environ', r'getenv',
    r'\$\{?[A-Za-z_][A-Za-z0-9_]*\}?',
    r'\[REDACTED\]', r'\*{3,}', r'x{6,}',
    r'your[-_]', r'my[-_]',
    r'\bTARGET\b', r'\bHOST\b', r'\bPORT\b',
    r'test test test', r'abandon abandon',
    r'0{32,}', r'1{32,}',
]
PLACEHOLDER_RE = re.compile("|".join(PLACEHOLDER_PATTERNS), re.I)

# IDs publicos conhecidos (wrapped SOL, sistema, etc.) que nao sao "vulneraveis"
KNOWN_PUBLIC_IDS = {
    "11111111111111111111111111111111",              # System Program
    "So11111111111111111111111111111111111111112",   # Wrapped SOL
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",   # Token Program
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",   # Token-2022
    "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",   # Associated Token
    "BPFLoaderUpgradeab1e11111111111111111111111",   # Upgradeable Loader
    "BPFLoader2111111111111111111111111111111111",   # Loader
    "ComputeBudget111111111111111111111111111111",   # Compute Budget
    "SysvarRent111111111111111111111111111111111",   # Rent
    "SysvarC1ock11111111111111111111111111111111",   # Clock
    "SysvarRecentB1ockHashes11111111111111111111",   # Recent Blockhashes
    "SysvarFees111111111111111111111111111111111",   # Fees
    "Sysvar1nstructions1111111111111111111111111",   # Instructions
    "SysvarS1otHashes111111111111111111111111111",   # Slot Hashes
    "SysvarStakeHistory1111111111111111111111111",   # Stake History
    "MetaLexxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",  # placeholder
}

def placeholder_reason(s: str) -> str:
    if not s:
        return "vazio"
    if s in KNOWN_PUBLIC_IDS:
        return "id publico conhecido (nao e vuln)"
    if PLACEHOLDER_RE.search(s):
        return "template/env var"
    low = s.lower()
    for w in ("substitua", "troque", "insira", "coloque", "aqui", "sua_", "seu_"):
        if w in low:
            return f"texto pt-br '{w}'"
    if len(set(s)) < 4:
        return "baixa diversidade"
    # base58 plausivel: nao pode ter 0, O, I, l
    if re.search(r'[0OIl]', s):
        return "caractere base58 invalido (0/O/I/l)"
    return ""

def is_low_entropy(s: str) -> bool:
    if len(s) < 32:
        return True
    if len(set(s)) < 8:
        return True
    prob = [float(s.count(c)) / len(s) for c in set(s)]
    entropy = -sum([p * math.log(p) / math.log(2.0) for p in prob])
    return entropy < 2.8

# =========================================================================
# CLASSIFICACAO
# =========================================================================
def classify(name):
    if name.startswith("program_id"):
        return "program"
    if name in ("mint_named", "mint_context"):
        return "mint"
    if name == "pubkey_generic":
        return "pubkey"
    return "misc"

# =========================================================================
# MEMORIA DE REPOS: solana_ids.txt
# =========================================================================
KNOWN_REPOS = set()

def load_known_repos(filepath):
    global KNOWN_REPOS
    KNOWN_REPOS = set()
    if os.path.exists(filepath):
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                for line in f:
                    r = line.strip()
                    if r and not r.startswith("#"):
                        KNOWN_REPOS.add(r)
            print(f"[+] solana_ids.txt: {len(KNOWN_REPOS)} repos ja analisados (serao PULADOS).")
        except Exception as e:
            print(f"[!] Erro ao ler solana_ids.txt: {e}")
    else:
        print(f"[+] solana_ids.txt nao existe ainda ({filepath}); sera criado.")

def remember_repo(filepath, repo):
    if not repo or repo in KNOWN_REPOS:
        return False
    try:
        with open(filepath, "a", encoding="utf-8") as f:
            f.write(repo + "\n")
            f.flush()
    except Exception:
        pass
    KNOWN_REPOS.add(repo)
    return True

# =========================================================================
# CURSOR
# =========================================================================
def load_cursor(path):
    if os.path.exists(path):
        try:
            return json.load(open(path, "r", encoding="utf-8"))
        except Exception:
            return {}
    return {}

def save_cursor(path, cursor):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cursor, f, ensure_ascii=False, indent=1)
    except Exception:
        pass

def get_qstate(cursor, key):
    st = cursor.get(key)
    if isinstance(st, int):
        return {"frontier": 1, "last_min_page": max(1, st), "done": False}
    if isinstance(st, dict):
        return {"frontier": int(st.get("frontier", 1)),
                "last_min_page": int(st.get("last_min_page", 1)),
                "done": bool(st.get("done", False))}
    return {"frontier": 1, "last_min_page": 1, "done": False}

def set_qstate(cursor, path, key, frontier, last_min_page, done=False):
    cursor[key] = {"frontier": int(frontier),
                   "last_min_page": int(last_min_page),
                   "done": bool(done)}
    save_cursor(path, cursor)

# =========================================================================
# VALIDACAO READ-ONLY (RPC Solana)
# =========================================================================
RPC_URL = os.environ.get("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com")

def rpc_call(method, params, timeout=15):
    try:
        r = requests.post(RPC_URL, json={"jsonrpc": "2.0", "id": 1,
                                         "method": method, "params": params},
                          timeout=timeout)
        r.raise_for_status()
        return r.json()
    except Exception:
        return None

def solana_balance(pubkey: str) -> int | None:
    j = rpc_call("getBalance", [pubkey])
    if not j:
        return None
    return (j.get("result") or {}).get("value")

def account_info(pubkey: str) -> dict | None:
    j = rpc_call("getAccountInfo", [pubkey, {"encoding": "base58"}])
    if not j:
        return None
    return (j.get("result") or {}).get("value")

def is_executable_program(account: dict | None) -> bool:
    if not account:
        return False
    return bool(account.get("executable"))

def validate_program(pid: str):
    acc = account_info(pid)
    if acc is None:
        return False, "RPC unavailable"
    if not acc:
        return False, "account nao existe (dead)"
    if is_executable_program(acc):
        owner = acc.get("owner", "")
        return True, f"PROGRAM executavel | owner={owner[:20]}"
    return False, f"conta existe mas nao e programa executavel (owner={acc.get('owner','')[:20]})"

def validate_mint(mint: str):
    acc = account_info(mint)
    if acc is None:
        return False, "RPC unavailable"
    if not acc:
        return False, "mint account nao existe (dead)"
    owner = acc.get("owner", "")
    if "Tokenkeg" in owner or "TokenzQd" in owner:
        data = acc.get("data")
        return True, f"MINT valido | owner={owner[:24]}"
    return False, f"conta existe mas owner nao e Token program (owner={owner[:24]})"

def validate_target(kind, value):
    if kind == "program":
        return validate_program(value)
    if kind == "mint":
        return validate_mint(value)
    return True, "pubkey formato valido"

# =========================================================================
# QUERIES — Solana program id / mint
# =========================================================================
QUERIES = [
    # Program ID
    '"declare_id!"',
    '"PROGRAM_ID" solana',
    '"programId" solana',
    '"anchor" "declare_id"',
    '"anchor.toml"',
    '"solana program deploy"',
    '"program_id" "Pubkey"',
    '"IDL" "address" "metadata"',
    '"#[program]"',
    '"program-id" "solana"',

    # Mint
    '"MINT_ADDRESS" solana',
    '"token mint" solana',
    '"mintAuthority"',
    '"mint_authority"',
    '"spl-token" "mint"',
    '"@solana/spl-token" "mint"',
    '"createMint"',
    '"getMint"',
    '"token-2022"',
    '"TOKEN_2022"',

    # Genéricos com contexto Solana
    '"solana" "pubkey" "program"',
    '"solana" "program id"',
    '"solana" "mint address"',
    '"keypair" "mint" "solana"',
]

SHARDS = ["", 'language:rust', 'language:typescript', 'language:javascript',
          'language:python', 'language:json', 'language:toml', 'language:yaml',
          'fork:false']

def build_shard_query(q, shard):
    return q if not shard else f'{q} {shard}'

def save_hit(path, rec):
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        f.flush()
        try: os.fsync(f.fileno())
        except Exception: pass

# =========================================================================
# GITHUB SEARCH
# =========================================================================
def gh_search(tokens, query, page):
    for _ in range(len(tokens)):
        token = tokens.pop(0); tokens.append(token)
        try:
            _throttle()
            r = requests.get("https://api.github.com/search/code",
                             headers={"Authorization": f"token {token}",
                                      "Accept": "application/vnd.github.v3.text-match+json"},
                             params={"q": query, "per_page": 100, "page": page},
                             timeout=30)
            if r.status_code == 200:
                return r.json()
            if r.status_code == 422:
                return {"__422__": True, "items": [], "total_count": 0}
            if r.status_code in (403, 429):
                reset = int(r.headers.get("X-RateLimit-Reset", time.time()+60))
                wait = max(1, reset - int(time.time()) + 2)
                if wait > 90:
                    print(f"\n  [rate] GitHub pediu {wait}s. Token {token[:8]}... exausto.")
                    return None
                print(f"\n  [rate] Rate Limit. Dormindo {wait}s (token {token[:8]}...)")
                for i in range(wait, 0, -1):
                    if i % 15 == 0 or i <= 5:
                        print(f"  [rate] Faltam {i}s...", end="\r", flush=True)
                    time.sleep(1)
                continue
        except Exception as e:
            print(f"\n  [err] {type(e).__name__}: {e}")
            time.sleep(5)
    print(f"\n  [x] Todos os tokens em rate limit. Pulando query.")
    return None

# =========================================================================
# PROCESSAMENTO DE ITEM
# =========================================================================
def process_item(it, args, skipped_placeholder):
    repo = (it.get("repository") or {}).get("full_name", "")
    path = it.get("path", "")
    frags = "\n".join(m.get("fragment", "") for m in it.get("text_matches", []))
    if not frags:
        return skipped_placeholder

    found = {}
    for name, rx in RULES.items():
        for m in rx.finditer(frags):
            v = (m.group(1) if m.lastindex else m.group(0)).strip()
            if not v or len(v) < 32:
                continue
            reason = placeholder_reason(v)
            if reason:
                skipped_placeholder += 1
                continue
            if is_low_entropy(v):
                continue
            # pubkey generica: so aceita com contexto solana no fragmento
            if name == "pubkey_generic" and "solana" not in frags.lower():
                continue
            found.setdefault(name, set()).add(v[:64])

    if not found:
        return skipped_placeholder

    ordered = sorted(found.items(), key=lambda kv: PRIORITY.get(kv[0], 99))
    print(f"\n  [ARQUIVO] {repo}/{path}")
    for name, vals in ordered:
        cat = classify(name)
        for v in sorted(vals):
            ok, detail = validate_target(cat, v)
            rec = {"repo": repo, "path": path, "type": name, "kind": cat,
                   "value": v, "at": datetime.now(timezone.utc).isoformat()}
            if ok:
                print(f"  [LIVE] {cat} | {name} -> {detail}")
                rec["validation"] = detail
                save_hit(os.path.join(args.out, f"{cat}_live.jsonl"), rec)
            else:
                print(f"  [DEAD] {cat} | {name} -> {detail}")
                rec["status"] = detail
                save_hit(os.path.join(args.out, f"{cat}_dead.jsonl"), rec)
    return skipped_placeholder

# =========================================================================
# PROBE
# =========================================================================
def probe_last_page(tokens, q_full):
    d = gh_search(tokens, q_full, 1)
    if not d or d.get("__422__"):
        return 1, 0
    total = int(d.get("total_count", 0))
    if total == 0:
        return 1, 0
    last = min(10, max(1, (total + 99) // 100))
    if last <= 1:
        return 1, total
    d2 = gh_search(tokens, q_full, last)
    if d2 and d2.get("items"):
        return last, total
    return max(1, last - 1), total

# =========================================================================
# LOOP PRINCIPAL
# =========================================================================
def main():
    env_token = os.environ.get("GITHUB_TOKEN", "")
    if not env_token:
        print("[!] Defina GITHUB_TOKEN. Ex: $env:GITHUB_TOKEN='ghp_...'", file=sys.stderr)
        return 1
    tokens = [t.strip() for t in env_token.split(",") if t.strip()]

    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="solana_id_findings")
    ap.add_argument("--new-budget", type=int, default=300)
    ap.add_argument("--max-pages", type=int, default=10)
    ap.add_argument("--exclude-list", default="solana_ids.txt")
    ap.add_argument("--time-budget", type=int, default=3600)
    ap.add_argument("--shards", default="none")
    ap.add_argument("--direction", choices=["down", "up"], default="down")
    ap.add_argument("--retry-done", action="store_true")
    # filtro temporal (GitHub code search: created/updated/committer-date)
    ap.add_argument("--since", default="", help="YYYY-MM-DD (created:>=)")
    ap.add_argument("--until", default="", help="YYYY-MM-DD (created:<=)")
    ap.add_argument("--month", default="", help="YYYY-MM (created:YYYY-MM-01..-31)")
    args = ap.parse_args()

    date_q = ""
    if args.month:
        # cria range do mes
        y, m = args.month.split("-")
        import calendar
        last = calendar.monthrange(int(y), int(m))[1]
        date_q = f' created:{y}-{m}-01..{y}-{m}-{last:02d}'
    elif args.since or args.until:
        parts = []
        if args.since: parts.append(f"created:>={args.since}")
        if args.until: parts.append(f"created:<={args.until}")
        date_q = " " + " ".join(parts)

    if args.shards == "none":
        active_shards = [""]
    elif args.shards == "all":
        active_shards = SHARDS
    else:
        active_shards = [s.strip() for s in args.shards.split(",") if s.strip()]

    load_known_repos(args.exclude_list)
    os.makedirs(args.out, exist_ok=True)
    cursor_file = os.path.join(args.out, "_cursor.json")
    cursor = load_cursor(cursor_file)

    PROCESSED_THIS_RUN = set()
    start = time.time()
    skipped_known = skipped_placeholder = total_new = 0

    print(f"[+] {len(tokens)} token(s) — {len(QUERIES)} queries x {len(active_shards)} shards")
    print(f"[+] date_filter='{date_q.strip()}'")
    print(f"[+] MEMORIA: {args.exclude_list} (perfil/repo) — repo ja listado e PULADO")
    print(f"[+] RPC: {RPC_URL}")

    for q in QUERIES:
        if time.time() - start > args.time_budget:
            print("\n[!] Tempo maximo atingido."); break
        for shard in active_shards:
            if time.time() - start > args.time_budget:
                break
            q_full = build_shard_query(q + date_q, shard)
            st = get_qstate(cursor, q_full)
            if st["done"] and not args.retry_done:
                continue

            frontier = max(1, min(args.max_pages, st["frontier"]))
            last_min = max(1, min(args.max_pages, st["last_min_page"]))

            if frontier <= 1 and last_min <= 1:
                last_page, total = probe_last_page(tokens, q_full)
                if total == 0:
                    set_qstate(cursor, cursor_file, q_full, 1, 1, done=True)
                    continue
                frontier = last_page if args.direction == "up" else 1
                last_min = 1 if args.direction == "up" else last_page
                set_qstate(cursor, cursor_file, q_full, frontier, last_min)
                print(f"\n[gh] {q_full}  total={total}  pag {frontier}..{last_min}")

            print(f"[gh] {q_full}  frontier={frontier} ate={last_min}")
            new_seen = 0
            while (frontier >= last_min) if args.direction == "up" else (frontier <= last_min):
                if time.time() - start > args.time_budget:
                    break
                if new_seen >= args.new_budget:
                    break
                print(f"  [*] pag {frontier} | novos {new_seen}/{args.new_budget}", end="\r")
                data = gh_search(tokens, q_full, frontier)
                if data is None:
                    print(f"\n  [!] falha pag {frontier}, parando shard."); break
                if data.get("__422__") or not data.get("items"):
                    print(f"\n  [-] pag {frontier} vazia/limite.")
                    frontier = frontier - 1 if args.direction == "up" else frontier + 1
                    set_qstate(cursor, cursor_file, q_full, frontier, last_min)
                    continue

                items = data["items"]
                page_new = page_skipped = 0
                for it in items:
                    repo = (it.get("repository") or {}).get("full_name", "")
                    path = it.get("path", "")
                    repo_path = f"{repo}/{path}"

                    if repo in KNOWN_REPOS:
                        skipped_known += 1; page_skipped += 1
                        continue
                    if repo_path in PROCESSED_THIS_RUN:
                        skipped_known += 1; page_skipped += 1
                        continue
                    PROCESSED_THIS_RUN.add(repo_path)

                    if remember_repo(args.exclude_list, repo):
                        print(f"\n  [solana_ids.txt] + {repo}")

                    page_new += 1; new_seen += 1; total_new += 1
                    skipped_placeholder = process_item(it, args, skipped_placeholder)
                    if new_seen >= args.new_budget:
                        break

                print(f"\n  [+] pag {frontier}: {len(items)} itens | novos {page_new} | pulados {page_skipped}")
                frontier = frontier - 1 if args.direction == "up" else frontier + 1
                done = (frontier < last_min) if args.direction == "up" else (frontier > last_min)
                set_qstate(cursor, cursor_file, q_full, frontier, last_min, done=done)
                if done:
                    print(f"  [-] shard completo -> done (use --retry-done para refazer).")
                    break

    print(f"\n[+] Finalizado. Novos: {total_new} | pulados: {skipped_known} | placeholders: {skipped_placeholder}")
    print(f"[+] Saida: {args.out} | memoria: {args.exclude_list} + {cursor_file}")

if __name__ == "__main__":
    main()