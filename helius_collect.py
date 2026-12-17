#!/usr/bin/env python3
"""
hunt_helius.py — Local fixture template (ASCII)
Mesmo padrao do hunt_solana_ids, mas foco SO em HELIUS.

FONTE (uma das duas):
 - HELIUS_API_KEY  -> WebSocket wss://mainnet.helius-rpc.com/?api-key=...
 - HELIUS_WEBHOOK_FILE -> JSONL de eventos Helius (uma linha por evento)

O QUE FAZ:
 - conecta/lê os eventos Helius
 - grava cada evento CRU em <out>/helius_events.jsonl
 - memória: helius_events.txt (evita reprocessar o mesmo arquivo/repo)
 - sem GitHub, sem extrair mint/program, sem validar (so coleta)

Uso:
  python hunt_helius.py --webhook-file eventos.jsonl --out helius_findings
  python hunt_helius.py --ws --seconds 120 --out helius_findings
"""
from __future__ import annotations
import argparse, json, os, sys, time, threading
from datetime import datetime, timezone

try:
    import websocket  # pip install websocket-client
    HAVE_WS = True
except ImportError:
    HAVE_WS = False

HELIUS_KEY = os.environ.get("HELIUS_API_KEY", "")
HELIUS_WEBHOOK_FILE = os.environ.get("HELIUS_WEBHOOK_FILE", "")

# =========================================================================
# HELPERS
# =========================================================================
def now_iso():
    return datetime.now(timezone.utc).isoformat()

def ensure_dir(p):
    os.makedirs(p, exist_ok=True)

def save_event(path, rec):
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        f.flush()
        try: os.fsync(f.fileno())
        except Exception: pass

# =========================================================================
# MEMORIA: helius_events.txt (evita reprocessar)
# =========================================================================
SEEN = set()

def load_seen(filepath):
    global SEEN
    SEEN = set()
    if os.path.exists(filepath):
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                for line in f:
                    s = line.strip()
                    if s and not s.startswith("#"):
                        SEEN.add(s)
            print(f"[+] helius_events.txt: {len(SEEN)} ja vistos.", flush=True)
        except Exception as e:
            print(f"[!] erro helius_events.txt: {e}", flush=True)
    else:
        print(f"[+] helius_events.txt nao existe; sera criado.", flush=True)

def remember(filepath, key):
    if not key or key in SEEN:
        return False
    try:
        with open(filepath, "a", encoding="utf-8") as f:
            f.write(key + "\n"); f.flush()
    except Exception:
        pass
    SEEN.add(key)
    return True

# =========================================================================
# COLETA: HELIUS_WEBHOOK_FILE (JSONL)
# =========================================================================
def collect_webhook_file(src, out_file, mem_file, counter):
    if not src:
        print("[!] HELIUS_WEBHOOK_FILE vazio", flush=True)
        return
    if not os.path.exists(src):
        print(f"[!] webhook file nao existe: {src}", flush=True)
        return
    print(f"[+] lendo webhook file: {src}", flush=True)
    n = 0
    with open(src, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            # chave de memoria: assinatura/tx ou hash do raw
            sig = None
            if isinstance(obj, dict):
                sig = obj.get("signature") or obj.get("transaction", {}).get("signatures", [None])[0]
            key = f"file:{sig}" if sig else f"file:{abs(hash(line))}"
            if key in SEEN:
                counter["skipped"] += 1
                continue
            remember(mem_file, key)
            save_event(out_file, {"collected_at": now_iso(), "source": "webhook_file",
                                  "event": obj})
            n += 1
            counter["collected"] += 1
    print(f"[+] webhook file: {n} eventos novos", flush=True)

# =========================================================================
# COLETA: HELIUS_API_KEY (WebSocket logsSubscribe)
# =========================================================================
def collect_ws(out_file, mem_file, seconds, program_id, counter):
    if not HAVE_WS:
        print("[!] websocket-client nao instalado (pip install websocket-client)", flush=True)
        return
    if not HELIUS_KEY:
        print("[!] HELIUS_API_KEY vazio", flush=True)
        return
    ws_url = f"wss://mainnet.helius-rpc.com/?api-key={HELIUS_KEY}"
    print(f"[+] ws: {ws_url[:50]}...", flush=True)

    def on_message(ws, message):
        try:
            obj = json.loads(message)
        except Exception:
            return
        sig = None
        if isinstance(obj, dict):
            sig = (obj.get("params", {}).get("result", {}).get("value", {}) or {}).get("signature")
        key = f"ws:{sig}" if sig else f"ws:{abs(hash(message))}"
        if key in SEEN:
            counter["skipped"] += 1
            return
        remember(mem_file, key)
        save_event(out_file, {"collected_at": now_iso(), "source": "ws", "event": obj})
        counter["collected"] += 1
        print(f"  [ws] evento {counter['collected']} gravado", flush=True)

    def on_error(ws, err):
        print(f"  [ws err] {err}", flush=True)

    ws = websocket.WebSocketApp(ws_url, on_message=on_message, on_error=on_error)
    t = threading.Thread(target=ws.run_forever, daemon=True)
    t.start()
    time.sleep(2)
    sub = {"jsonrpc": "2.0", "id": 1, "method": "logsSubscribe",
           "params": [program_id, {"commitment": "confirmed"}]}
    try:
        ws.send(json.dumps(sub))
        print("[+] logsSubscribe enviado", flush=True)
    except Exception as e:
        print(f"[!] subscribe err: {e}", flush=True)
    time.sleep(seconds)
    ws.close()
    print("[+] ws fechado", flush=True)

# =========================================================================
# MAIN
# =========================================================================
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="helius_findings")
    ap.add_argument("--webhook-file", default=HELIUS_WEBHOOK_FILE)
    ap.add_argument("--ws", action="store_true")
    ap.add_argument("--seconds", type=int, default=120)
    ap.add_argument("--program-id", default="all",
                    help="filtro logsSubscribe (default: all)")
    ap.add_argument("--mem", default="helius_events.txt")
    args = ap.parse_args()

    ensure_dir(args.out)
    out_file = os.path.join(args.out, "helius_events.jsonl")
    counter = {"collected": 0, "skipped": 0}

    print(f"[+] out: {out_file}", flush=True)
    print(f"[+] HELIUS_API_KEY set? {bool(HELIUS_KEY)}", flush=True)
    print(f"[+] HELIUS_WEBHOOK_FILE: {args.webhook_file or '(vazio)'}", flush=True)

    load_seen(args.mem)

    if args.webhook_file:
        collect_webhook_file(args.webhook_file, out_file, args.mem, counter)

    if args.ws:
        collect_ws(out_file, args.mem, args.seconds, args.program_id, counter)

    if not args.webhook_file and not args.ws:
        print("[!] nada a fazer: passe --webhook-file ou --ws (com HELIUS_API_KEY)", flush=True)

    print(f"\n[+] finalizado: coletados={counter['collected']} pulados={counter['skipped']}", flush=True)
    print(f"[+] saida: {out_file} | memoria: {args.mem}", flush=True)

if __name__ == "__main__":
    main()