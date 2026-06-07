#!/usr/bin/env bash
# tls-scan-curl-kali.sh
# Usage: ./tls-scan-curl-kali.sh hosts.txt [output.csv]
#
# Output CSV columns:
# URL,Port,TLS Version,Cipher Suite,Elliptic Curve/Group,HTTP Status,Server,Diagnostic

set -euo pipefail

INPUT_FILE="${1:-}"
OUTPUT_FILE="${2:-tls_results.csv}"

if [ -z "$INPUT_FILE" ] || [ ! -f "$INPUT_FILE" ]; then
  echo "Usage: $0 <file_with_hostnames> [output.csv]"
  exit 1
fi

trim() { sed -E 's/^[[:space:]]+|[[:space:]]+$//g'; }
esc() { printf "%s" "$1" | sed 's/"/""/g'; }

echo "URL,Port,TLS Version,Cipher Suite,Elliptic Curve/Group,HTTP Status,Server,Diagnostic" > "$OUTPUT_FILE"

while IFS= read -r rawline || [ -n "${rawline:-}" ]; do
  line="$(printf "%s" "$rawline" | trim)"
  [ -z "$line" ] && continue
  [[ "$line" =~ ^# ]] && continue

  # Strip protocol + path if present
  hostport="$(printf "%s" "$line" | sed -E 's|^https?://||' | sed -E 's|/.*$||')"

  host="$hostport"
  port="443"
  if [[ "$hostport" == *:* ]]; then
    host="${hostport%:*}"
    port="${hostport##*:}"
  fi

  echo "Checking $host:$port..."

  # Get TLS details via verbose output, discard body
  curl_out="$(curl -sS -v --connect-timeout 10 --max-time 25 -o /dev/null "https://$host:$port/" 2>&1)" || true

  # Get HTTP response code + Server header reliably (no verbose parsing)
  # -L follows redirects; --max-redirs limits loops
  # -D - writes response headers to stdout, -o /dev/null discards body
  headers="$(curl -sS -L --max-redirs 10 --connect-timeout 10 --max-time 25 -D - -o /dev/null "https://$host:$port/" 2>/dev/null || true)"

  # HTTP status code: take the LAST HTTP/* status line (after redirects)
  http_status="$(printf "%s" "$headers" | grep -E '^HTTP/' | tail -n 1 | awk '{print $2}' | trim || true)"

  # Server header: take the LAST Server: header (after redirects)
  server_hdr="$(printf "%s" "$headers" | grep -i '^Server:' | tail -n 1 | sed -E 's/^[Ss]erver:[[:space:]]*//' | trim || true)"

  # TLS summary line from curl verbose
  tls_line="$(printf "%s" "$curl_out" | grep -E "SSL connection using|TLS connection using" | head -n 1 || true)"

  tls_version=""
  cipher_suite=""
  elliptic_curve=""
  diagnostic=""

  if [ -n "$tls_line" ]; then
    clean_line="$(printf "%s" "$tls_line" | sed -E 's/^\*+[[:space:]]*//')"

    # Split on " / " into parts
    IFS=$'\n' read -r -d '' -a parts < <(printf "%s" "$clean_line" | awk -F' / ' '{for(i=1;i<=NF;i++) print $i}' && printf '\0')

    first_part="${parts[0]:-}"

    # TLS version token after "using"
    tls_version="$(printf "%s" "$first_part" | awk '{for(i=1;i<=NF;i++) if(tolower($i)=="using"){print $(i+1); exit}}' | trim || true)"

    # Cipher usually part 2
    cipher_suite="$(printf "%s" "${parts[1]:-}" | trim)"

    # Curve/group usually part 3
    elliptic_curve="$(printf "%s" "${parts[2]:-}" | trim)"

    # Treat blanks/undef as missing
    if printf "%s" "$elliptic_curve" | grep -qiE '^\[?blank\]?$|^undef$'; then
      elliptic_curve=""
    fi
  fi

  # Curve/group fallbacks
  if [ -z "$elliptic_curve" ]; then
    elliptic_curve="$(printf "%s" "$curl_out" | grep -i -m1 "Server Temp Key" \
      | awk -F': ' '{print $2}' | awk -F',' '{print $1}' | trim || true)"
  fi

  if [ -z "$elliptic_curve" ]; then
    elliptic_curve="$(printf "%s" "$curl_out" | grep -i -m1 "Negotiated TLS1.3 group" \
      | awk -F': ' '{print $2}' | trim || true)"
  fi

  # TLS version fallback (grab first TLSvX.Y seen)
  if [ -z "$tls_version" ]; then
    tls_version="$(printf "%s" "$curl_out" | grep -oE "TLSv[0-9]\.[0-9]" | head -n 1 | trim || true)"
  fi

  # Cipher fallback: try a few patterns if TLS line not found
  if [ -z "$cipher_suite" ]; then
    cipher_suite="$(printf "%s" "$curl_out" \
      | grep -oE "TLS_[A-Z0-9_]+|AEAD-[A-Z0-9_-]+|ECDHE-[A-Z0-9_-]+|[A-Z0-9_-]+-AES[0-9]+-GCM-SHA[0-9]+|CHACHA20-POLY1305" \
      | head -n 1 | trim || true)"
  fi

  # Diagnostic: if still no TLS/cipher, capture relevant error lines
  if [ -z "$tls_line" ]; then
    diag_lines="$(printf "%s" "$curl_out" | grep -Ei "curl:|failed|error|timeout|refused|no route|could not resolve|SSL|TLS|handshake" | tail -n 15 || true)"
    diag_single="$(printf "%s" "$diag_lines" | tr '\n' '|' | sed 's/|$//')"
    diagnostic="${diag_single:-No TLS handshake summary found}"
  else
    diagnostic="OK"
  fi

  # Defaults
  tls_version="${tls_version:-Could not retrieve TLS version}"
  cipher_suite="${cipher_suite:-Could not retrieve cipher suite}"
  elliptic_curve="${elliptic_curve:-Could not retrieve elliptic curve or not applicable}"
  http_status="${http_status:-Could not retrieve HTTP status}"
  server_hdr="${server_hdr:-Could not retrieve Server header}"

  printf '"%s","%s","%s","%s","%s","%s","%s","%s"\n' \
    "$(esc "$host")" "$(esc "$port")" "$(esc "$tls_version")" "$(esc "$cipher_suite")" "$(esc "$elliptic_curve")" \
    "$(esc "$http_status")" "$(esc "$server_hdr")" "$(esc "$diagnostic")" \
    >> "$OUTPUT_FILE"

done < "$INPUT_FILE"

echo ""
echo "Results saved to $OUTPUT_FILE"
