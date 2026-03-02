"""
╔══════════════════════════════════════════════════════╗
║           DNS TUNNEL  —  CLIENT                     ║
║  Encodes your message into DNS queries and sends    ║
║  them to the server at 127.0.0.1:5353               ║
║                                                      ║
║  Usage:                                              ║
║    python dns_tunnel_client.py                       ║
║    python dns_tunnel_client.py "your message here"   ║
╚══════════════════════════════════════════════════════╝
"""

import socket, struct, base64, time, random, sys, os

# ── colour (Windows-safe) ─────────────────────────────────────────
try:
    import ctypes
    ctypes.windll.kernel32.SetConsoleMode(
        ctypes.windll.kernel32.GetStdHandle(-11), 7)
except Exception:
    pass

R   = "\033[0m";  BOLD = "\033[1m"
RED = "\033[91m"; GRN  = "\033[92m"; YLW = "\033[93m"
CYN = "\033[96m"; MAG  = "\033[95m"; GRY = "\033[90m"; BLU = "\033[94m"

def b(s):       return f"{BOLD}{s}{R}"
def c(col, s):  return f"{col}{s}{R}"

def step(n, title):
    print(f"\n{b(c(CYN, f'  ┌─ STEP {n}: {title}'))}")

def show(label, value, col=GRN):
    print(f"  │  {c(GRY, f'{label:<18}')} {c(col, str(value))}")

def arrow(msg):
    print(f"  │  {c(YLW, '  ↓  ')} {msg}")

def done(msg):
    print(f"  └─ {c(GRN, '✓')} {b(msg)}")

# ══════════════════════════════════════════════════════════════════
#  CONFIG
# ══════════════════════════════════════════════════════════════════
HOST          = "127.0.0.1"
PORT          = 5353
TUNNEL_DOMAIN = "tunnel.lab"
CHUNK_CHARS   = 45      # base32 chars per DNS label  (max 63)
LABELS_PER_Q  = 3       # how many data labels to pack into one query

# ══════════════════════════════════════════════════════════════════
#  STEP 1 — ENCODE
# ══════════════════════════════════════════════════════════════════
def encode(data: bytes) -> str:
    """Encode bytes → base32, strip '=' padding (all chars DNS-safe)."""
    return base64.b32encode(data).decode().rstrip("=")

def to_labels(b32: str) -> list:
    """Split base32 string into ≤CHUNK_CHARS label pieces."""
    return [b32[i:i+CHUNK_CHARS].lower()
            for i in range(0, len(b32), CHUNK_CHARS)]

def labels_to_fqdns(labels: list) -> list:
    """
    Pack labels into DNS FQDNs.
    Format:  <total_hex>.<idx_hex>.<lbl>.<lbl>….<tunnel_domain>
    e.g.    0001.0000.jbswy3dpfqqeitsteb2hk3tomvwcc.tunnel.lab
    """
    groups = [labels[i:i+LABELS_PER_Q]
              for i in range(0, len(labels), LABELS_PER_Q)]
    total  = len(groups)
    return [
        ".".join([f"{total:04x}", f"{i:04x}"] + g) + f".{TUNNEL_DOMAIN}"
        for i, g in enumerate(groups)
    ]

# ══════════════════════════════════════════════════════════════════
#  STEP 2 — DNS WIRE FORMAT
# ══════════════════════════════════════════════════════════════════
def build_query(fqdn: str):
    """Build a raw DNS A-query packet for fqdn.  Returns (bytes, txid)."""
    txid   = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname  = b""
    for label in fqdn.rstrip(".").split("."):
        enc    = label.encode("ascii")
        qname += bytes([len(enc)]) + enc
    qname += b"\x00" + struct.pack("!HH", 1, 1)   # QTYPE=A, QCLASS=IN
    return header + qname, txid

def hex_dump(data: bytes) -> str:
    chunk = data[:32]
    hx  = " ".join(f"{x:02X}" for x in chunk)
    asc = "".join(chr(x) if 32 <= x < 127 else "." for x in chunk)
    tail = "…" if len(data) > 32 else ""
    return f"  │    {hx}{tail}\n  │    {c(GRY, asc)}"

# ══════════════════════════════════════════════════════════════════
#  MAIN CLIENT
# ══════════════════════════════════════════════════════════════════
def send_message(message: str):
    payload = message.encode("utf-8")

    print(f"""
{b(c(BLU,'╔══════════════════════════════════════════════════════╗'))}
{b(c(BLU,'║           DNS TUNNEL CLIENT                         ║'))}
{b(c(BLU,'╚══════════════════════════════════════════════════════╝'))}
  {c(GRY,'Server  :')}  {c(CYN, f'{HOST}:{PORT}')}
  {c(GRY,'Domain  :')}  {c(CYN, TUNNEL_DOMAIN)}
  {c(GRY,'Payload :')}  {c(YLW, message)}  ({len(payload)} bytes)
""")

    # ── STEP 1: Encode ────────────────────────────────────────────
    step(1, "ENCODE  plaintext → base32 → DNS labels")
    show("plaintext",  message)
    show("bytes",      f"{len(payload)} B   hex= {payload[:10].hex()}…")

    b32    = encode(payload)
    labels = to_labels(b32)

    arrow("base32 encode  (A-Z and 2-7 only — all valid DNS chars)")
    show("base32",     b32)
    show("length",     f"{len(b32)} chars  (no padding)")
    arrow(f"split into {CHUNK_CHARS}-char label chunks")
    for i, lbl in enumerate(labels):
        show(f"  label[{i}]", lbl, CYN)
    done("Encoding complete")

    # ── STEP 2: Build DNS packets ─────────────────────────────────
    step(2, "PACKETIZE  labels → DNS wire-format UDP packets")
    fqdns = labels_to_fqdns(labels)
    show("queries needed", len(fqdns))
    show("format",
         f"<total_hex>.<idx_hex>.<b32_labels>.<domain>")
    for i, fqdn in enumerate(fqdns):
        pkt, txid = build_query(fqdn)
        print(f"\n  │  {c(CYN, f'Query [{i+1}/{len(fqdns)}]')}")
        show("  FQDN",     fqdn, CYN)
        show("  FQDN len", f"{len(fqdn)} chars")
        show("  TxID",     f"0x{txid:04X}")
        show("  pkt size", f"{len(pkt)} bytes")
        print(hex_dump(pkt))
    done("All queries built")

    # ── STEP 3: Send ──────────────────────────────────────────────
    step(3, f"SEND  →  {HOST}:{PORT}  (UDP)")
    print(f"  │")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3.0)
    all_ok = True

    for i, fqdn in enumerate(fqdns):
        pkt, txid = build_query(fqdn)
        sock.sendto(pkt, (HOST, PORT))
        print(f"  │  {c(CYN, f'→ sent [{i+1}/{len(fqdns)}]')}  FQDN= {fqdn}  TxID=0x{txid:04X}  {len(pkt)}B")
        try:
            resp, _ = sock.recvfrom(4096)
            rcode   = struct.unpack("!H", resp[2:4])[0] & 0x0F
            status  = "NOERROR" if rcode == 0 else f"RCODE={rcode}"
            print(f"  │  {c(GRN, f'← ACK    [{i+1}/{len(fqdns)}]')}  {status}  {len(resp)}B  {c(GRN, '✓')}")
        except socket.timeout:
            print(f"  │  {c(RED, '← TIMEOUT — is the server running?')}")
            all_ok = False
        time.sleep(0.05)

    sock.close()

    if all_ok:
        done(f"All {len(fqdns)} queries sent and acknowledged")
    else:
        print(f"  └─ {c(YLW, '⚠')} Some queries timed out.  Make sure the server is running.")

    print(f"""
  {b(c(GRY, 'What just happened:'))}
  {c(GRY, f'1. Your message was base32-encoded:')  }  {b(b32[:40])}{"…" if len(b32)>40 else ""}
  {c(GRY, f'2. Encoded data was split into DNS labels (≤{CHUNK_CHARS} chars each)')}
  {c(GRY, f'3. Labels became subdomains sent as DNS A-queries')}
  {c(GRY, f'4. The server received each query and reassembled the message')}
  {c(GRY, f'5. Any DNS resolver logging those queries would capture the data')}
""")

def run_client():
    os.system("cls" if os.name == "nt" else "clear")

    if len(sys.argv) > 1:
        # message passed as command-line argument
        message = " ".join(sys.argv[1:])
        send_message(message)
    else:
        # interactive loop
        print(f"""
{b(c(BLU,'╔══════════════════════════════════════════════════════╗'))}
{b(c(BLU,'║           DNS TUNNEL CLIENT                         ║'))}
{b(c(BLU,'╚══════════════════════════════════════════════════════╝'))}
  {c(GRY,'Type a message to send through the DNS tunnel.')}
  {c(GRY,'The server must be running: python dns_tunnel_server.py')}
  {c(GRY,'Type  exit  or press Ctrl+C to quit.')}
""")
        while True:
            try:
                msg = input(f"  {c(YLW, 'message')} {c(GRY, '>')} ").strip()
                if not msg:
                    continue
                if msg.lower() in ("exit", "quit", "q"):
                    print(f"\n  {c(GRN, 'Bye.')}\n")
                    break
                send_message(msg)
                print(f"  {c(GRY, '─'*52)}")
            except KeyboardInterrupt:
                print(f"\n  {c(GRN, 'Bye.')}\n")
                break

if __name__ == "__main__":
    run_client()
