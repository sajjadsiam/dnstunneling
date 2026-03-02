"""
╔══════════════════════════════════════════════════════════════════╗
║              DNS TUNNELING  —  COMPLETE DEMONSTRATION           ║
╚══════════════════════════════════════════════════════════════════╝

  Runs entirely on localhost (no internet, no install, no root).
  Shows every step of DNS tunneling from first principles:

    1. Encode  — plaintext → base32 → DNS-safe subdomain labels
    2. Packetize — labels → raw DNS wire-format UDP packets
    3. Send    — client fires queries to 127.0.0.1:5353
    4. Receive — server captures each packet, parses wire format
    5. Decode  — extract labels → base32 decode → reassemble
    6. Detect  — run detection heuristics on every query seen

  Usage:  python dns_tunnel_demo.py
"""

import socket, struct, base64, math, time, threading, random, os, sys
from collections import defaultdict

# ── colour helpers ────────────────────────────────────────────────
try:
    import ctypes; ctypes.windll.kernel32.SetConsoleMode(
        ctypes.windll.kernel32.GetStdHandle(-11), 7)
except Exception: pass

R="\033[0m"; BOLD="\033[1m"; RED="\033[91m"; GRN="\033[92m"
YLW="\033[93m"; CYN="\033[96m"; BLU="\033[94m"; GRY="\033[90m"; MAG="\033[95m"

def b(s): return f"{BOLD}{s}{R}"
def c(col, s): return f"{col}{s}{R}"

def banner(title, color=BLU):
    w = 66
    print(f"\n{color}{'═'*w}{R}")
    print(f"{color}  {title}{R}")
    print(f"{color}{'─'*w}{R}")

def step(n, title):
    print(f"\n{b(c(CYN, f'  ┌─ STEP {n}: {title}'))}")

def show(label, value, color=GRN):
    print(f"  │  {c(GRY, f'{label:<18}')} {c(color, str(value))}")

def arrow(msg):
    print(f"  │  {c(YLW, '  ↓  ')} {msg}")

def done(msg):
    print(f"  └─ {c(GRN, '✓')} {b(msg)}")

def warn(msg):
    print(f"  {c(YLW, '[DETECT]')} {msg}")

def divider():
    print(f"\n{c(GRY, '  ' + '─'*64)}")

# ══════════════════════════════════════════════════════════════════
#  CONSTANTS
# ══════════════════════════════════════════════════════════════════
HOST          = "127.0.0.1"
PORT          = 5353
TUNNEL_DOMAIN = "tunnel.lab"
CHUNK_CHARS   = 45          # base32 chars per DNS label  (≤63)
QUERIES_PER_MSG = 3         # data labels packed per query

# ══════════════════════════════════════════════════════════════════
#  STEP 1 — ENCODING
#  plaintext → base32 → split into DNS label chunks
# ══════════════════════════════════════════════════════════════════

def encode(data: bytes) -> str:
    """Base32-encode bytes, strip padding '=' so result is DNS-safe."""
    return base64.b32encode(data).decode().rstrip("=")

def decode(b32: str) -> bytes:
    """Restore base32 padding and decode."""
    b32 = b32.upper()
    b32 += "=" * ((8 - len(b32) % 8) % 8)
    return base64.b32decode(b32)

def to_labels(b32: str) -> list[str]:
    """Split base32 string into ≤CHUNK_CHARS character label pieces."""
    return [b32[i:i+CHUNK_CHARS].lower()
            for i in range(0, len(b32), CHUNK_CHARS)]

def labels_to_fqdns(labels: list[str]) -> list[str]:
    """
    Pack labels into DNS query names.
    Format:  <total_hex>.<idx_hex>.<label>.<label>.<label>.<tunnel_domain>
    """
    groups = [labels[i:i+QUERIES_PER_MSG]
              for i in range(0, len(labels), QUERIES_PER_MSG)]
    total  = len(groups)
    return [
        ".".join([f"{total:04x}", f"{i:04x}"] + g) + f".{TUNNEL_DOMAIN}"
        for i, g in enumerate(groups)
    ]

# ══════════════════════════════════════════════════════════════════
#  STEP 2 — DNS WIRE FORMAT
#  Build / parse raw DNS UDP packets from scratch
# ══════════════════════════════════════════════════════════════════

def build_query(fqdn: str) -> tuple[bytes, int]:
    """
    DNS query wire format:
      ┌──────────┬───────┬────────┬────────┬────────┬────────┐
      │ TxID(2B) │Flags  │ QDcnt  │ ANcnt  │ NScnt  │ ARcnt  │
      │          │0x0100 │   1    │   0    │   0    │   0    │
      └──────────┴───────┴────────┴────────┴────────┴────────┘
      QNAME: length-prefixed labels, terminated by 0x00
      QTYPE: 0x0001 (A record)
      QCLASS: 0x0001 (IN)
    """
    txid   = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname  = b""
    for label in fqdn.rstrip(".").split("."):
        enc    = label.encode("ascii")
        qname += bytes([len(enc)]) + enc
    qname += b"\x00" + struct.pack("!HH", 1, 1)   # QTYPE=A, QCLASS=IN
    return header + qname, txid

def build_response(txid: int, fqdn: str) -> bytes:
    """
    Minimal DNS A-record response (ACK to the client).
    Returns 10.0.0.1 as a placeholder IP.
    """
    hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    q   = b""
    for label in fqdn.rstrip(".").split("."):
        enc = label.encode()
        q  += bytes([len(enc)]) + enc
    q   += b"\x00" + struct.pack("!HH", 1, 1)
    ans  = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton("10.0.0.1")
    return hdr + q + ans

def parse_labels(pkt: bytes) -> list[str]:
    """Extract QNAME labels from a raw DNS packet."""
    labels, off = [], 12
    while off < len(pkt):
        n = pkt[off]
        if n == 0 or n & 0xC0 == 0xC0:
            break
        labels.append(pkt[off+1:off+1+n].decode("ascii", errors="replace"))
        off += 1 + n
    return labels

def hex_dump(data: bytes, prefix="") -> str:
    """Return a compact two-line hex dump (first 32 bytes)."""
    chunk = data[:32]
    hx  = " ".join(f"{b:02X}" for b in chunk)
    asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    return f"{prefix}{hx}{'…' if len(data)>32 else ''}\n{prefix}{'   '*1}{c(GRY, asc)}"

# ══════════════════════════════════════════════════════════════════
#  STEP 5 — DETECTION ENGINE
#  Heuristics that IDS tools use to spot DNS tunneling
# ══════════════════════════════════════════════════════════════════

B32_CHARS = set("abcdefghijklmnopqrstuvwxyz234567")

def entropy(s: str) -> float:
    if not s: return 0.0
    f = defaultdict(int)
    for c in s: f[c] += 1
    n = len(s)
    return -sum((v/n)*math.log2(v/n) for v in f.values())

def b32_ratio(s: str) -> float:
    return sum(1 for c in s.lower() if c in B32_CHARS) / len(s) if s else 0.0

def detect(fqdn: str) -> tuple[str, list[str]]:
    """
    Returns (verdict, [reasons]).
    Verdict: NORMAL | SUSPECT | TUNNEL
    """
    import re
    labels  = fqdn.rstrip(".").split(".")
    score   = 0
    reasons = []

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
            score += 25; reasons.append(f"base32-like label[{i}] ratio={br:.2f}")

    if re.match(r'^[0-9a-f]{4}\.[0-9a-f]{4}\.', fqdn):
        score += 40; reasons.append("hex sequence-number prefix (seq_total.seq_idx)")

    if score >= 55:  verdict = "TUNNEL"
    elif score >= 20: verdict = "SUSPECT"
    else:            verdict = "NORMAL"

    return verdict, reasons

# ══════════════════════════════════════════════════════════════════
#  SERVER  (runs on a background thread)
# ══════════════════════════════════════════════════════════════════

class Server(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.sessions: dict[str, dict] = {}
        self.received: list[dict]      = []
        self.ready    = threading.Event()
        self._stop    = threading.Event()

    def stop(self): self._stop.set()

    def run(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(0.3)
        sock.bind((HOST, PORT))
        self.ready.set()

        domain_parts = TUNNEL_DOMAIN.split(".")

        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue

            src    = addr[0]
            labels = parse_labels(data)
            fqdn   = ".".join(labels)
            txid   = struct.unpack("!H", data[:2])[0]

            # ── detection ──
            verdict, reasons = detect(fqdn)

            col_map = {"TUNNEL": RED, "SUSPECT": YLW, "NORMAL": GRN}
            vcol    = col_map.get(verdict, GRY)

            print(f"\n  {c(MAG,'[SERVER]')} received packet  ({len(data)} bytes)")
            print(f"  {c(GRY,'  FQDN   :')} {fqdn}")
            print(f"  {c(GRY,'  HEX    :')} {' '.join(f'{b:02X}' for b in data[:20])}…")
            print(f"  {c(GRY,'  DETECT :')} {c(vcol, verdict)}  —  {', '.join(reasons) if reasons else 'nothing unusual'}")

            # ── is it a tunnel query? ──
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
                    chunk     = decode(b32_raw)
                except Exception as e:
                    print(f"  {c(RED,'  PARSE ERROR:')} {e}")
                    sock.sendto(build_response(txid, fqdn), addr)
                    continue

                print(f"  {c(GRY,'  EXTRACT:')} seq {seq_idx+1}/{seq_total}  →  {len(chunk)} bytes  hex={chunk.hex()}")

                sess = self.sessions.setdefault(src, {"chunks": {}, "total": seq_total})
                sess["chunks"][seq_idx] = chunk
                got  = len(sess["chunks"])
                print(f"  {c(GRY,'  SESSION:')} {got}/{seq_total} chunks collected")

                if got == seq_total:
                    full = b"".join(sess["chunks"][i] for i in sorted(sess["chunks"]))
                    del self.sessions[src]
                    self.received.append({"src": src, "data": full})
                    print(f"\n{c(GRN, '  ┌' + '─'*60)}")
                    print(f"{c(GRN,'  │')} {b('REASSEMBLY COMPLETE')}  {len(full)} bytes from {src}")
                    print(f"{c(GRN,'  │')} TEXT : {full.decode('utf-8', errors='replace')}")
                    print(f"{c(GRN,'  │')} HEX  : {full.hex()}")
                    print(f"{c(GRN,'  └' + '─'*60)}")

            sock.sendto(build_response(txid, fqdn), addr)

        sock.close()

# ══════════════════════════════════════════════════════════════════
#  MAIN DEMONSTRATION
# ══════════════════════════════════════════════════════════════════

MESSAGES = [
    b"Hello, DNS tunnel!",
    b"hostname=PC01;user=admin;os=Windows",
    b"EXFIL: secret data packet 001",
]

def run_demo():
    os.system("cls" if os.name == "nt" else "clear")

    print(f"""
{b(c(BLU,'╔══════════════════════════════════════════════════════════════════╗'))}
{b(c(BLU,'║          DNS TUNNELING  —  STEP-BY-STEP DEMONSTRATION          ║'))}
{b(c(BLU,'║                                                                 ║'))}
{b(c(BLU,'║  Shows exactly how data is hidden inside DNS queries            ║'))}
{b(c(BLU,'╚══════════════════════════════════════════════════════════════════╝'))}

  {c(GRY,'Architecture:')}

  {c(CYN,'CLIENT')}  ──DNS queries──▶  {c(MAG,'SERVER')}  (port {PORT}, domain {TUNNEL_DOMAIN})
          ◀──A responses──
                  │
          {c(YLW,'DETECT')}  (runs on every query)

  {c(GRY,'No internet needed. Runs on loopback 127.0.0.1.')}
""")

    input(f"  {c(YLW,'Press Enter to start the demonstration…')}")

    # ── start server ──────────────────────────────────────────────
    srv = Server()
    srv.start()
    srv.ready.wait()
    print(f"\n  {c(GRN,'[SERVER]')} listening on {HOST}:{PORT}  domain={TUNNEL_DOMAIN}\n")

    for msg_num, payload in enumerate(MESSAGES):
        divider()
        print(f"\n{b(c(MAG, f'  MESSAGE {msg_num+1} of {len(MESSAGES)}'))}")
        print(f"  {c(GRY,'Payload:')} {payload.decode()}")

        # ── STEP 1: encode ────────────────────────────────────────
        step(1, "ENCODE  plaintext → base32")
        show("plaintext",  payload.decode())
        show("bytes",      f"{len(payload)} B   hex= {payload[:12].hex()}…")
        b32    = encode(payload)
        labels = to_labels(b32)
        arrow("base32 encode  (each output char is A-Z 2-7, DNS-safe)")
        show("base32",     b32)
        show("length",     f"{len(b32)} chars  (no = padding, DNS-safe)")
        arrow(f"split into {CHUNK_CHARS}-char label chunks")
        for i, lbl in enumerate(labels):
            show(f"  label[{i}]", lbl)
        done("Encoding complete")

        # ── STEP 2: build DNS queries ──────────────────────────────
        step(2, "PACKETIZE  labels → DNS wire-format UDP packets")
        fqdns = labels_to_fqdns(labels)
        show("queries needed", len(fqdns))
        show("format",
             f"<total_hex>.<idx_hex>.<b32>.<b32>…  .{TUNNEL_DOMAIN}")
        for i, fqdn in enumerate(fqdns):
            pkt, txid = build_query(fqdn)
            print(f"\n  │  {c(CYN, f'Query [{i+1}/{len(fqdns)}]')}")
            show("  FQDN",    fqdn, CYN)
            show("  FQDN len", f"{len(fqdn)} chars")
            show("  TxID",    f"0x{txid:04X}")
            show("  pkt size", f"{len(pkt)} bytes")
            print(hex_dump(pkt, "  │    "))
        done("All queries built")

        # ── STEP 3 + 4: send & receive ────────────────────────────
        step(3, f"SEND  →  SERVER RECEIVES  (UDP 127.0.0.1:{PORT})")
        print(f"  │")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3.0)

        for i, fqdn in enumerate(fqdns):
            pkt, txid = build_query(fqdn)
            sock.sendto(pkt, (HOST, PORT))
            print(f"  │  {c(CYN,f'→ sent query [{i+1}/{len(fqdns)}]')}  TxID=0x{txid:04X}  {len(pkt)}B")
            try:
                resp, _ = sock.recvfrom(4096)
                rcode   = struct.unpack("!H", resp[2:4])[0] & 0x0F
                print(f"  │  {c(GRN,f'← ACK received')}              RCODE={'NOERROR' if rcode==0 else rcode}  {len(resp)}B")
            except socket.timeout:
                print(f"  │  {c(YLW,'← timeout')}")
            time.sleep(0.1)

        sock.close()
        done("Transfer complete")

        time.sleep(0.3)   # let server print its output

        # ── STEP 5: detection ─────────────────────────────────────
        step(5, "DETECT  heuristics an IDS would apply")
        for fqdn in fqdns:
            verdict, reasons = detect(fqdn)
            col_map = {"TUNNEL": RED, "SUSPECT": YLW, "NORMAL": GRN}
            vcol = col_map.get(verdict, GRY)
            show("FQDN",    fqdn[:72], GRY)
            show("verdict",  verdict, vcol)
            show("entropy",  f"{entropy('.'.join(fqdn.split('.')[:3])):.2f} bits/char")
            show("b32 ratio",f"{b32_ratio(fqdn.split('.')[2]):.2f}")
            for r in reasons:
                print(f"  │     {c(YLW,'⚑')} {r}")
        done("Detection analysis done")

        divider()
        input(f"\n  {c(YLW,'Press Enter for next message…')}" if msg_num < len(MESSAGES)-1
              else f"\n  {c(YLW,'Press Enter to see final summary…')}")

    # ── summary ───────────────────────────────────────────────────
    time.sleep(0.2)
    banner("DEMONSTRATION COMPLETE  —  SUMMARY", GRN)

    print(f"""
  {b('How DNS tunneling works (in 5 lines):')}

  1. {c(CYN,'Encode')}   — data is base32-encoded (only A-Z, 2-7: valid DNS chars)
  2. {c(CYN,'Split')}    — encoded string is cut into ≤63-char label chunks
  3. {c(CYN,'Query')}    — labels become subdomains:  <seq>.<b32>.tunnel.lab
  4. {c(CYN,'Receive')}  — attacker's name server logs every subdomain queried
  5. {c(CYN,'Reassemble')}— strip domain, decode base32, concatenate chunks → data

  {b('Why it works:')}
  {c(GRY,'• DNS (port 53 UDP) is almost never blocked outbound')}
  {c(GRY,'• Subdomains can carry ~220 bytes per query')}
  {c(GRY,'• Looks like normal recursive DNS traffic to a firewall')}
  {c(GRY,'• No TCP connection, no direct IP contact with attacker')}

  {b('How defenders detect it:')}
  {c(GRY,'• High Shannon entropy in subdomain labels       (H > 3.5)')}
  {c(GRY,'• Long FQDNs  (> 80 chars)')}
  {c(GRY,'• High base32-character density  (> 93% of label chars)')}
  {c(GRY,'• Hex sequence-number prefix pattern  (XXXX.XXXX.*)')}
  {c(GRY,'• Per-source query rate spikes')}

  {b('Messages received by server this session:')}""")

    # wait a moment for server to finish printing
    time.sleep(0.3)
    for i, m in enumerate(srv.received):
        print(f"  {c(GRN,f'  [{i+1}]')} {m['data'].decode('utf-8', errors='replace')}")

    srv.stop()
    print(f"\n  {c(GRN,'Done.')}  Server stopped.\n")

if __name__ == "__main__":
    run_demo()
