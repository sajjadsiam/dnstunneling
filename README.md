# DNS Tunneling Demo

A hands-on demonstration of DNS tunneling — how data is hidden inside DNS queries.  
Runs entirely on localhost. No internet, no root, no extra packages.

---

## Files

| File | Description |
|------|-------------|
| `dns_tunnel_server.py` | Listens for DNS queries, decodes data, runs detection |
| `dns_tunnel_client.py` | Encodes a message into DNS queries and sends it |
| `dns_tunnel_demo.py`   | All-in-one step-by-step walkthrough (no separate server needed) |

---

## Quick Start

**Step 1 — Open two terminals**

Terminal 1 (server):
```
python dns_tunnel_server.py
```

Terminal 2 (client):
```
python dns_tunnel_client.py "your secret message"
```

Or run the interactive client (type multiple messages):
```
python dns_tunnel_client.py
```

Or run the full step-by-step demo:
```
python dns_tunnel_demo.py
```

---

## How It Works

```
CLIENT                          SERVER
  │                               │
  │  1. base32-encode payload     │
  │  2. split → DNS label chunks  │
  │  3. build DNS A-query packet  │
  │ ──── UDP query ────────────▶  │  4. parse wire format
  │                               │  5. extract + decode base32
  │ ◀─── A response (ACK) ─────── │  6. reassemble message
  │                               │  7. run detection heuristics
```

**Query format:**
```
<total_hex>.<idx_hex>.<base32_data_labels>.tunnel.lab
e.g.  0001.0000.jbswy3dpfqqeitsteb2hk3tomvwcc.tunnel.lab
```

---

## Detection Heuristics (shown live)

| Signal | Threshold |
|--------|-----------|
| Shannon entropy of label | > 3.5 bits/char |
| Base32 character density | > 93% |
| FQDN length | > 80 chars |
| Number of labels | > 5 |
| Hex seq-number prefix | `XXXX.XXXX.*` pattern |

---

## Requirements

- Python 3.8+ (stdlib only — no pip installs needed)
- Port 5353 free on localhost
