"""
╔══════════════════════════════════════════════════════╗
║           DNS TUNNEL  —  SERVER                     ║
║  Listens on 127.0.0.1:5353                          ║
║  Receives encoded DNS queries, decodes the data,    ║
║  runs detection heuristics, prints everything.       ║
║                                                      ║
║  Usage:  python dns_tunnel_server.py                ║
╚══════════════════════════════════════════════════════╝
"""

import socket, struct, base64, math, re, os
from collections import defaultdict

# ── colour (Windows-safe) ─────────────────────────────────────────
try:
    import ctypes
    ctypes.windll.kernel32.SetConsoleMode(
        ctypes.windll.kernel32.GetStdHandle(-11), 7)
except Exception:
    pass

R   = "\033[0m";  BOLD = "\033[1m"
RED = "\033[91m"; GRN  = "\033[92m"; YLW = "\033[93m"
CYN = "\033[96m"; MAG  = "\033[95m"; GRY = "\033[90m"

def b(s):         return f"{BOLD}{s}{R}"
def c(col, s):    return f"{col}{s}{R}"

# ══════════════════════════════════════════════════════════════════
#  CONFIG
# ══════════════════════════════════════════════════════════════════
HOST          = "127.0.0.1"
PORT          = 5353
TUNNEL_DOMAIN = "tunnel.lab"

# ══════════════════════════════════════════════════════════════════
#  DECODE helpers
# ══════════════════════════════════════════════════════════════════
def decode_b32(b32: str) -> bytes:
    b32 = b32.upper()
    b32 += "=" * ((8 - len(b32) % 8) % 8)
    return base64.b32decode(b32)

def parse_labels(pkt: bytes) -> list:
    """Extract QNAME labels from raw DNS wire-format packet."""
    labels, off = [], 12
    while off < len(pkt):
        n = pkt[off]
        if n == 0 or n & 0xC0 == 0xC0:
            break
        labels.append(pkt[off+1 : off+1+n].decode("ascii", errors="replace"))
        off += 1 + n
    return labels

# ══════════════════════════════════════════════════════════════════
#  DNS RESPONSE  (send ACK back to client)
# ══════════════════════════════════════════════════════════════════
def build_response(txid: int, fqdn: str) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    q = b""
    for label in fqdn.rstrip(".").split("."):
        enc = label.encode()
        q  += bytes([len(enc)]) + enc
    q  += b"\x00" + struct.pack("!HH", 1, 1)
    ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton("10.0.0.1")
    return hdr + q + ans

# ══════════════════════════════════════════════════════════════════
#  DETECTION ENGINE
# ══════════════════════════════════════════════════════════════════
B32_CHARS = set("abcdefghijklmnopqrstuvwxyz234567")

def entropy(s: str) -> float:
    if not s: return 0.0
    f = defaultdict(int)
    for ch in s: f[ch] += 1
    n = len(s)
    return -sum((v/n) * math.log2(v/n) for v in f.values())

def b32_ratio(s: str) -> float:
    return sum(1 for ch in s.lower() if ch in B32_CHARS) / len(s) if s else 0.0

def detect(fqdn: str):
    """Returns (verdict, [reasons]).  NORMAL | SUSPECT | TUNNEL"""
    labels = fqdn.rstrip(".").split(".")
    score, reasons = 0, []

    if len(fqdn) > 80:
        score += 20; reasons.append(f"long FQDN ({len(fqdn)} chars)")
    if len(labels) > 5:
        score += 15; reasons.append(f"many labels ({len(labels)})")
    for i, lbl in enumerate(labels):
        e  = entropy(lbl)
        br = b32_ratio(lbl)
        if e > 3.5:
            score += 20; reasons.append(f"high entropy label[{i}] H={e:.2f}")
        if br > 0.93 and len(lbl) > 8:
            score += 25; reasons.append(f"base32 label[{i}] ratio={br:.2f}")
    if re.match(r'^[0-9a-f]{4}\.[0-9a-f]{4}\.', fqdn):
        score += 40; reasons.append("hex seq-number prefix")

    if   score >= 55: verdict = "TUNNEL"
    elif score >= 20: verdict = "SUSPECT"
    else:             verdict = "NORMAL"
    return verdict, reasons

# ══════════════════════════════════════════════════════════════════
#  MAIN SERVER LOOP
# ══════════════════════════════════════════════════════════════════
def run_server():
    os.system("cls" if os.name == "nt" else "clear")

    print(f"""
{b(c(MAG, '╔══════════════════════════════════════════════════════╗'))}
{b(c(MAG, '║           DNS TUNNEL SERVER                         ║'))}
{b(c(MAG, '╚══════════════════════════════════════════════════════╝'))}
  {c(GRY, 'Listening on')}  {c(CYN, f'{HOST}:{PORT}')}
  {c(GRY, 'Domain     ')}  {c(CYN, TUNNEL_DOMAIN)}
  {c(GRY, 'Waiting for client connections…')}
  {c(GRY, 'Press Ctrl+C to stop.')}
""")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    print(c(GRN, f"  ✓ Server started.  Waiting for DNS queries on port {PORT}...\n"))

    # per-source reassembly sessions:  { src_ip: { "chunks": {idx: bytes}, "total": int } }
    sessions = {}
    domain_parts = TUNNEL_DOMAIN.split(".")

    try:
        while True:
            data, addr = sock.recvfrom(4096)
            src = addr[0]

            labels = parse_labels(data)
            fqdn   = ".".join(labels)
            txid   = struct.unpack("!H", data[:2])[0]
            verdict, reasons = detect(fqdn)

            col_map = {"TUNNEL": RED, "SUSPECT": YLW, "NORMAL": GRN}
            vcol = col_map.get(verdict, GRY)

            print(f"{'─'*56}")
            print(f"  {b(c(MAG, 'QUERY RECEIVED'))}  from {c(CYN, src)}  ({len(data)} bytes)")
            print(f"  {c(GRY,'FQDN    :')} {fqdn}")
            print(f"  {c(GRY,'HEX     :')} {' '.join(f'{x:02X}' for x in data[:18])}…")
            print(f"  {c(GRY,'DETECT  :')} {c(vcol, b(verdict))}  —  {', '.join(reasons) if reasons else 'nothing unusual'}")

            # ── is it a tunnel query for our domain? ──
            low = [l.lower() for l in labels]
            is_tunnel = (
                len(low) >= len(domain_parts) + 3
                and low[-len(domain_parts):] == domain_parts
            )

            if is_tunnel:
                data_lbls = low[:len(low) - len(domain_parts)]
                try:
                    seq_total = int(data_lbls[0], 16)
                    seq_idx   = int(data_lbls[1], 16)
                    b32_raw   = "".join(data_lbls[2:]).upper()
                    chunk     = decode_b32(b32_raw)
                except Exception as e:
                    print(f"  {c(RED,'PARSE ERR :')} {e}")
                    sock.sendto(build_response(txid, fqdn), addr)
                    continue

                print(f"  {c(GRY,'EXTRACT :')} chunk {seq_idx+1}/{seq_total}  →  {len(chunk)} bytes  hex={chunk.hex()}")

                sess = sessions.setdefault(src, {"chunks": {}, "total": seq_total})
                sess["chunks"][seq_idx] = chunk
                got = len(sess["chunks"])
                print(f"  {c(GRY,'PROGRESS:')} {got}/{seq_total} chunks received")

                if got == seq_total:
                    full = b"".join(sess["chunks"][i] for i in sorted(sess["chunks"]))
                    del sessions[src]

                    print(f"\n  {b(c(GRN, '┌' + '─'*50))}")
                    print(f"  {c(GRN, '│')}  {b('MESSAGE REASSEMBLED')}  ({len(full)} bytes from {src})")
                    print(f"  {c(GRN, '│')}")
                    print(f"  {c(GRN, '│')}  {b('TEXT :')} {c(CYN, full.decode('utf-8', errors='replace'))}")
                    print(f"  {c(GRN, '│')}  {b('HEX  :')} {full.hex()}")
                    print(f"  {b(c(GRN, '└' + '─'*50))}\n")

            # ── send ACK ──
            sock.sendto(build_response(txid, fqdn), addr)

    except KeyboardInterrupt:
        print(f"\n  {c(YLW, 'Server stopped.')}\n")
    finally:
        sock.close()

if __name__ == "__main__":
    run_server()
