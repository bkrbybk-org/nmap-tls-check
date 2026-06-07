#!/usr/bin/env python3
"""
Parse Nmap ssl-enum-ciphers normal output (stored in output.txt)
and export TLS versions + cipher suites to tls_ciphers.csv.

This version also captures unresolved host lines like:
  Failed to resolve "xxx.co.th".
and writes a CSV row with the hostname but empty TLS/cipher fields.
"""

import csv
import re
from pathlib import Path

INPUT_FILE = "nmap-origin-output.txt"
OUTPUT_FILE = "origin-tls-cipher-summary.csv"

RE_HOST = re.compile(r"^Nmap scan report for (?P<host>\S+)\s+\((?P<ip>[\d.]+)\)\s*$")
RE_PORT = re.compile(r"^(?P<port>\d+)/tcp\s+open\s+(?P<service>\S+)\s*$")
RE_TLS = re.compile(r"^\|\s+(?P<tls>TLSv\d+(?:\.\d+)?):\s*$")
RE_CIPHERS_HDR = re.compile(r"^\|\s+ciphers:\s*$")
RE_CIPHER_LINE = re.compile(
    r"""^\|\s+\s+(?P<cipher>\S+)\s+
        \((?P<detail>[^)]*)\)\s*-\s*(?P<grade>[A-F])\s*$
    """,
    re.VERBOSE,
)
# Matches: Failed to resolve "xxx.co.th".
RE_FAILED_RESOLVE = re.compile(r'^Failed to resolve "(?P<host>[^"]+)"\.\s*$')

def parse_nmap_ssl_enum(text: str):
    """
    Returns list of dict rows with:
      host, ip, port, service, tls_version, cipher, detail, grade

    Also adds rows for "Failed to resolve" lines with empty TLS/cipher fields.
    """
    rows = []

    host = ip = None
    port = service = None
    tls = None
    in_ciphers = False

    for raw in text.splitlines():
        line = raw.rstrip("\n")

        # Failed-to-resolve line -> add an empty TLS/cipher row for that hostname
        m_failed = RE_FAILED_RESOLVE.match(line)
        if m_failed:
            failed_host = m_failed.group("host")
            rows.append(
                {
                    "host": failed_host,
                    "ip": "",
                    "port": "",
                    "service": "",
                    "tls_version": "",
                    "cipher": "",
                    "detail": "",
                    "grade": "",
                }
            )
            # continue scanning other lines
            continue

        # Host line (with IP)
        m = RE_HOST.match(line)
        if m:
            host = m.group("host")
            ip = m.group("ip")
            port = service = tls = None
            in_ciphers = False
            continue

        # Port line
        m = RE_PORT.match(line)
        if m:
            port = m.group("port")
            service = m.group("service")
            tls = None
            in_ciphers = False
            continue

        # TLS version line
        m = RE_TLS.match(line)
        if m:
            tls = m.group("tls")
            in_ciphers = False
            continue

        # ciphers header
        if RE_CIPHERS_HDR.match(line):
            in_ciphers = True
            continue

        # cipher line
        if in_ciphers and tls and host:
            m = RE_CIPHER_LINE.match(line)
            if m:
                rows.append(
                    {
                        "host": host,
                        "ip": ip or "",
                        "port": port or "",
                        "service": service or "",
                        "tls_version": tls,
                        "cipher": m.group("cipher"),
                        "detail": m.group("detail"),
                        "grade": m.group("grade"),
                    }
                )
                continue

        # stop capturing when leaving cipher block
        if line.startswith("|") and re.search(
            r"^\|\s+(compressors|cipher preference|warnings|least strength):",
            line,
        ):
            in_ciphers = False

    return rows


def main():
    input_path = Path(INPUT_FILE)
    output_path = Path(OUTPUT_FILE)

    if not input_path.exists():
        print(f"Error: {INPUT_FILE} not found.")
        return

    text = input_path.read_text(encoding="utf-8", errors="replace")
    rows = parse_nmap_ssl_enum(text)

    fieldnames = [
        "host",
        "ip",
        "port",
        "service",
        "tls_version",
        "cipher",
        "detail",
        "grade",
    ]

    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Done. Extracted {len(rows)} rows to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
