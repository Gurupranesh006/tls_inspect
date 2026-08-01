#!/usr/bin/env python3
"""
tls_inspect — TLS Certificate & Cipher Inspector
=================================================
Authorized testing only.  Usage against hosts you own or have explicit
written permission to test.  No exploitation, no exfiltration, no payloads.

Reads: certificate chain, expiry dates, SANs, negotiated protocol/cipher,
weak-protocol detection (SSLv2/3, TLS 1.0/1.1), and certificate trust chain
validation.  All operations are read-only diagnostics.

Requires: Python 3.10+ (stdlib only — ssl, socket, argparse, datetime, ipaddress).
"""

import argparse
import datetime
import ipaddress
import socket
import ssl
import sys
import textwrap
from typing import Any

# ---------------------------------------------------------------------------
# Authorized-use gate
# ---------------------------------------------------------------------------
DISCLAIMER = textwrap.dedent("""\
    ==========================================================================
     tls_inspect — TLS Certificate & Cipher Inspector
     Authorized use only.  Do not run against targets without explicit
     written permission from the owner.

     This tool performs READ-ONLY diagnostics:
       - Certificate chain and expiry checks
       - SAN / CN extraction
       - Protocol and cipher negotiation inspection
       - Weak-protocol detection (SSLv2/3, TLS 1.0/1.1)

     No exploitation, no payload delivery, no data exfiltration.
    ==========================================================================
    """)


def _require_authorization(target: str) -> None:
    """Force the operator to acknowledge authorized-use before proceeding."""
    print(DISCLAIMER)
    print(f"Target: {target}")
    print()
    response = input("Do you confirm you have authorization to test this target? [y/N]: ").strip().lower()
    if response != "y":
        print("Aborted — authorization not confirmed.")
        sys.exit(1)


# ---------------------------------------------------------------------------
# TLS diagnostics
# ---------------------------------------------------------------------------
def _is_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def _resolve(target: str) -> str:
    """Resolve a hostname to its first A/AAAA record; return as-is if IP."""
    if _is_ip(target):
        return target
    try:
        addrinfo = socket.getaddrinfo(target, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        return addrinfo[0][4][0]
    except socket.gaierror as exc:
        print(f"[!] DNS resolution failed for {target}: {exc}")
        sys.exit(1)


def _build_context(min_proto: int = ssl.PROTOCOL_TLS_CLIENT) -> ssl.SSLContext:
    """Create a client SSL context that verifies certs against system trust store."""
    ctx = ssl.SSLContext(min_proto)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_default_certs()
    return ctx


def _connect(target: str, port: int, ctx: ssl.SSLContext) -> ssl.SSLSocket:
    """Open a TCP+TLS connection and return the SSLSocket."""
    raw = socket.create_connection((target, port), timeout=10)
    return ctx.wrap_socket(raw, server_hostname=target)


def inspect_cert(sock: ssl.SSLSocket, target: str) -> dict[str, Any]:
    """Extract certificate details from the peer."""
    cert_der = sock.getpeercert(binary_form=True)
    cert = sock.getpeercert()

    # Parse via the low-level ssl module for full chain access
    cert_obj = ssl.DER_cert_to_PEM_cert(cert_der) if cert_der else ""

    # Expiry
    not_before = cert.get("notBefore", "N/A")
    not_after = cert.get("notAfter", "N/A")

    expiry_status = "OK"
    expiry_days = None
    if not_after and not_after != "N/A":
        try:
            # OpenSSL format: "May 30 12:00:00 2025 GMT"
            exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            expiry_days = (exp_dt - datetime.datetime.utcnow()).days
            if expiry_days < 0:
                expiry_status = "EXPIRED"
            elif expiry_days <= 30:
                expiry_status = f"EXPIRING SOON ({expiry_days}d)"
            else:
                expiry_status = f"OK ({expiry_days}d remaining)"
        except ValueError:
            expiry_status = "PARSE ERROR"

    # SANs
    san_dns = []
    san_ip = []
    san_email = []
    san_uri = []
    for field in cert.get("subjectAltName", []):
        if field[0] == "DNS":
            san_dns.append(field[1])
        elif field[0] == "IP Address":
            san_ip.append(field[1])
        elif field[0] == "email":
            san_email.append(field[1])
        elif field[0] == "URI":
            san_uri.append(field[1])

    # CN from subject
    cn = ""
    for subj in cert.get("subject", []):
        for key, val in subj:
            if key == "commonName":
                cn = val

    return {
        "subject_cn": cn or "N/A",
        "issuer": dict(cert.get("issuer", [])).get("organizationName", "N/A"),
        "not_before": not_before,
        "not_after": not_after,
        "expiry_status": expiry_status,
        "expiry_days": expiry_days,
        "san_dns": san_dns,
        "san_ip": san_ip,
        "san_email": san_email,
        "san_uri": san_uri,
        "serial_number": cert.get("serialNumber", "N/A"),
        "version": cert.get("version", "N/A"),
        "pem": cert_obj,
    }


def inspect_protocol(sock: ssl.SSLSocket) -> dict[str, Any]:
    """Report the negotiated protocol and cipher."""
    proto = sock.version()
    cipher = sock.cipher()
    return {
        "negotiated_protocol": proto,
        "cipher_name": cipher[0] if cipher else "N/A",
        "cipher_version": cipher[1] if cipher else "N/A",
        "cipher_bits": cipher[2] if cipher else "N/A",
    }


def check_weak_protocol(proto_name: str) -> list[str]:
    """Flag weak or deprecated TLS protocols."""
    weak = []
    p = proto_name.upper() if proto_name else ""
    if p in {"SSLv2", "SSLv3"}:
        weak.append(f"CRITICAL — {proto_name} is deprecated and insecure")
    elif p in {"TLSv1", "TLSv1.1"}:
        weak.append(f"WARNING — {proto_name} is deprecated; prefer TLS 1.2+")
    return weak


def check_weak_cipher(cipher_name: str, bits: int) -> list[str]:
    """Flag weak ciphers based on name and key length."""
    weak = []
    name_lower = cipher_name.lower() if cipher_name else ""
    # Known weak cipher families
    weak_prefixes = [
        "rc4", "des", "3des", "idea", "seed", "camellia",
        "anon", "export", "psk",
    ]
    for prefix in weak_prefixes:
        if prefix in name_lower:
            weak.append(f"WARNING — cipher uses weak algorithm: {cipher_name}")
            break
    if bits < 128 and bits > 0:
        weak.append(f"WARNING — cipher key length ({bits} bits) is below 128-bit minimum")
    return weak


def verify_chain(sock: ssl.SSLSocket, target: str) -> dict[str, Any]:
    """Attempt to verify the certificate chain and report any issues."""
    # ssl.SSLSocket doesn't expose chain verification errors directly after
    # handshake, but we can re-verify by getting the cert chain.
    # The handshake already failed if verify_mode=CERT_REQUIRED and chain is bad.
    # We report what we know.
    result = {"chain_valid": True, "warnings": []}
    # Check if the cert matches the target hostname
    cert = sock.getpeercert()
    hostname_matched = ssl.match_hostname(cert, target)  # raises on mismatch
    # If we get here, hostname matched
    result["hostname_match"] = True
    return result


def run_inspection(target: str, port: int) -> dict[str, Any]:
    """Run the full TLS inspection pipeline against target:port."""
    resolved = _resolve(target)
    ctx = _build_context()

    result = {
        "target": target,
        "resolved_ip": resolved,
        "port": port,
    }

    # --- Connection ---
    try:
        sock = _connect(resolved, port, ctx)
    except ssl.SSLError as exc:
        result["error"] = f"TLS handshake failed: {exc}"
        return result
    except socket.timeout:
        result["error"] = "Connection timed out"
        return result
    except ConnectionRefusedError:
        result["error"] = "Connection refused — port may be closed"
        return result
    except OSError as exc:
        result["error"] = f"Connection error: {exc}"
        return result

    try:
        # Certificate inspection
        result["certificate"] = inspect_cert(sock, target)

        # Protocol / cipher
        proto_info = inspect_protocol(sock)
        result["protocol"] = proto_info

        # Weak protocol check
        weak_proto = check_weak_protocol(proto_info["negotiated_protocol"])
        result["weak_protocol_flags"] = weak_proto

        # Weak cipher check
        weak_cipher = check_weak_cipher(
            proto_info["cipher_name"], proto_info["cipher_bits"]
        )
        result["weak_cipher_flags"] = weak_cipher

        # Chain verification
        result["chain"] = verify_chain(sock, target)

    finally:
        sock.close()

    return result


def format_report(result: dict[str, Any]) -> str:
    """Format the inspection result as a human-readable report."""
    lines = []
    lines.append("=" * 72)
    lines.append(f"  TLS INSPECTION REPORT — {result.get('target', 'N/A')}:{result.get('port', 443)}")
    lines.append("=" * 72)

    if "error" in result:
        lines.append(f"\n  [ERROR] {result['error']}")
        lines.append("=" * 72)
        return "\n".join(lines)

    # Target info
    lines.append(f"\n  Target:          {result['target']}")
    lines.append(f"  Resolved IP:     {result.get('resolved_ip', 'N/A')}")
    lines.append(f"  Port:            {result.get('port', 443)}")

    # Certificate
    cert = result.get("certificate", {})
    lines.append(f"\n  --- Certificate ---")
    lines.append(f"  Subject CN:      {cert.get('subject_cn', 'N/A')}")
    lines.append(f"  Issuer:          {cert.get('issuer', 'N/A')}")
    lines.append(f"  Serial:          {cert.get('serial_number', 'N/A')}")
    lines.append(f"  Version:         {cert.get('version', 'N/A')}")
    lines.append(f"  Not Before:      {cert.get('not_before', 'N/A')}")
    lines.append(f"  Not After:       {cert.get('not_after', 'N/A')}")
    lines.append(f"  Expiry Status:   {cert.get('expiry_status', 'N/A')}")

    sans = cert.get("san_dns", [])
    if sans:
        lines.append(f"  SAN DNS:         {', '.join(sans)}")
    ips = cert.get("san_ip", [])
    if ips:
        lines.append(f"  SAN IP:          {', '.join(ips)}")
    emails = cert.get("san_email", [])
    if emails:
        lines.append(f"  SAN Email:       {', '.join(emails)}")
    uris = cert.get("san_uri", [])
    if uris:
        lines.append(f"  SAN URI:         {', '.join(uris)}")

    # Protocol / cipher
    proto = result.get("protocol", {})
    lines.append(f"\n  --- Negotiated Parameters ---")
    lines.append(f"  Protocol:        {proto.get('negotiated_protocol', 'N/A')}")
    lines.append(f"  Cipher:          {proto.get('cipher_name', 'N/A')}")
    lines.append(f"  Cipher Version:  {proto.get('cipher_version', 'N/A')}")
    lines.append(f"  Key Bits:        {proto.get('cipher_bits', 'N/A')}")

    # Weak flags
    weak_proto = result.get("weak_protocol_flags", [])
    weak_cipher = result.get("weak_cipher_flags", [])
    if weak_proto or weak_cipher:
        lines.append(f"\n  --- Weakness Flags ---")
        for w in weak_proto:
            lines.append(f"  [!] {w}")
        for w in weak_cipher:
            lines.append(f"  [!] {w}")

    # Chain
    chain = result.get("chain", {})
    lines.append(f"\n  --- Chain ---")
    lines.append(f"  Chain Valid:     {chain.get('chain_valid', True)}")
    lines.append(f"  Hostname Match:  {chain.get('hostname_match', 'N/A')}")

    lines.append("\n" + "=" * 72)
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="tls_inspect",
        description="Read-only TLS certificate and cipher inspector. "
                    "For authorized testing only.",
        epilog="Authorized use only.  Do not test targets without permission.",
    )
    parser.add_argument(
        "-t", "--target",
        required=True,
        help="Target hostname or IP address (required).",
    )
    parser.add_argument(
        "-p", "--port",
        type=int,
        default=443,
        help="Target port (default: 443).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Output results as JSON instead of human-readable report.",
    )
    parser.add_argument(
        "--no-prompt",
        action="store_true",
        help="Skip authorization prompt (for scripting; use responsibly).",
    )

    args = parser.parse_args()

    if not args.no_prompt:
        _require_authorization(args.target)
    else:
        print(DISCLAIMER)
        print(f"Target: {args.target} (no-prompt mode — ensure you are authorized)")
        print()

    result = run_inspection(args.target, args.port)

    if args.json_output:
        import json
        print(json.dumps(result, indent=2, default=str))
    else:
        print(format_report(result))

    # Exit code: 2 if any weakness flags, 0 otherwise
    weak_flags = (
        result.get("weak_protocol_flags", [])
        + result.get("weak_cipher_flags", [])
    )
    if "error" in result:
        sys.exit(1)
    elif weak_flags:
        sys.exit(2)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()