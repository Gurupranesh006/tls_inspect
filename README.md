# tls_inspect

TLS Certificate & Cipher Inspector — read-only diagnostics for authorized
penetration testing and security assessments.

## Purpose

`tls_inspect` connects to a target host over TLS and reports:

- **Certificate details** — subject CN, issuer, serial number, validity dates
- **Expiry status** — days remaining, expired, or expiring-soon warnings
- **Subject Alternative Names** (DNS, IP, email, URI)
- **Negotiated protocol** (TLS 1.2, TLS 1.3, etc.)
- **Negotiated cipher** (name, version, key bits)
- **Weak protocol detection** — flags SSLv2/3 and TLS 1.0/1.1
- **Weak cipher detection** — flags export ciphers, RC4, DES, and sub-128-bit keys
- **Certificate chain validation** — hostname match, trust verification

## Authorized Use

**This tool is for authorized testing only.** Do not run it against targets
without explicit written permission from the owner. It performs read-only
diagnostics — no exploitation, no payload delivery, no data exfiltration.

## Install

No external dependencies — uses Python stdlib only (`ssl`, `socket`,
`argparse`, `datetime`, `ipaddress`).

```bash
# Clone the repo
git clone https://github.com/Gurupranesh006/tls_inspect.git
cd tls_inspect

# Run directly (Python 3.10+)
python3 tls_inspect.py -t example.com
```

## Usage

```
usage: tls_inspect [-h] -t TARGET [-p PORT] [--json] [--no-prompt]

TLS Certificate & Cipher Inspector (authorized use only)

options:
  -h, --help            show this help message and exit
  -t TARGET, --target TARGET
                        Target hostname or IP address (required)
  -p PORT, --port PORT  Target port (default: 443)
  --json                Output results as JSON instead of human-readable
  --no-prompt           Skip authorization prompt (for scripting; use
                        responsibly)
```

### Examples

```bash
# Basic inspection (will prompt for authorization)
python3 tls_inspect.py -t example.com

# Non-interactive, JSON output
python3 tls_inspect.py -t example.com --no-prompt --json

# Custom port
python3 tls_inspect.py -t example.com -p 8443
```

## How It Works

1. Resolves the target hostname to an IP address (or accepts an IP directly).
2. Opens a TCP connection to the target port (default 443).
3. Performs a TLS handshake using Python's `ssl` module with system CA
   certificates for verification.
4. Extracts the peer certificate (DER and parsed fields) and negotiated
   protocol/cipher parameters.
5. Checks for weak protocols (SSLv2/3, TLS 1.0/1.1) and weak ciphers
   (RC4, DES, export-grade, sub-128-bit keys).
6. Verifies the certificate chain and hostname match.
7. Prints a formatted report and exits with code 0 (clean), 1 (error), or
   2 (weaknesses detected).

All operations are **read-only** — no data is sent to the target beyond the
TLS ClientHello and certificate verification handshake.

## Exit Codes

| Code | Meaning                        |
|------|--------------------------------|
| 0    | Inspection complete, no issues |
| 1    | Connection or TLS error        |
| 2    | Weak protocol or cipher found  |

## Status

v1.0 — Initial release. MIT licensed.
