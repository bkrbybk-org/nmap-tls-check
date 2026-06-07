#!/bin/bash
# tls-scan-openssl.sh
# Usage: ./tls-scan-openssl.sh hosts.txt [output.csv]

set -u

INPUT_FILE="${1:-}"
OUTPUT_FILE="${2:-tls_results.csv}"

if [ -z "$INPUT_FILE" ] || [ ! -f "$INPUT_FILE" ]; then
  echo "Usage: $0 <file_with_hostnames> [output.csv]"
  exit 1
fi

# CSV header
echo "URL,Port,TLS Version,Cipher Suite,Elliptic Curve,Cert Not Before,Cert Not After,Verify" > "$OUTPUT_FILE"

trim() { sed -E 's/^[[:space:]]+|[[:space:]]+$//g'; }

# Read file line-by-line
while IFS= read -r line; do
  # Skip empty lines and comments
  line="$(echo "$line" | trim)"
  [ -z "$line" ] && continue
  [[ "$line" =~ ^# ]] && continue

  # Strip protocol if present
  hostport="$(echo "$line" | sed -E 's|^https?://||' | sed -E 's|/.*$||')"

  host="$hostport"
  port="443"
  if [[ "$hostport" == *:* ]]; then
    host="${hostport%:*}"
    port="${hostport##*:}"
  fi

  echo "Checking $host:$port..."

  # Run openssl s_client. -servername enables SNI (important).
  # -brief gives a compact summary (OpenSSL >=1.1.1). If unsupported, it still works; we parse what we can.
  out="$(echo | openssl s_client -servername "$host" -connect "$host:$port" -tls1_3 -brief 2>&1)"
  rc=$?

  # If TLS 1.3 handshake fails, fall back to "best effort" (negotiate any version)
  if [ $rc -ne 0 ] || ! echo "$out" | grep -qi "Protocol"; then
    out="$(echo | openssl s_client -servername "$host" -connect "$host:$port" -brief 2>&1)"
  fi

  # Extract protocol / cipher / temp key (group)
  tls_version="$(echo "$out" | awk -F': ' 'tolower($1)=="protocol"{print $2; exit}' | trim)"
  cipher_suite="$(echo "$out" | awk -F': ' 'tolower($1)=="ciphersuite"{print $2; exit}' | trim)"

  # OpenSSL often prints one of these:
  # "Server Temp Key: X25519, 253 bits"
  # or in -brief mode: "Temp Key: X25519, 253 bits"
  elliptic_curve="$(
    echo "$out" | awk -F': ' '
      tolower($1) ~ /(server temp key|temp key)/ {print $2; exit}
    ' | awk -F',' '{print $1}' | trim
  )"

  # Verify result:
  # e.g., "Verification: OK" or "Verify return code: 0 (ok)"
  verify="$(echo "$out" | awk -F': ' 'tolower($1)=="verification"{print $2; exit}' | trim)"
  if [ -z "$verify" ]; then
    verify="$(echo "$out" | grep -i "Verify return code" | head -n 1 | trim)"
  fi

  # Certificate dates: grab the leaf cert and parse with openssl x509
  cert_dates="$(
    echo | openssl s_client -servername "$host" -connect "$host:$port" 2>/dev/null \
      | openssl x509 -noout -startdate -enddate 2>/dev/null
  )"
  not_before="$(echo "$cert_dates" | awk -F'=' '/notBefore=/{print $2}' | trim)"
  not_after="$(echo "$cert_dates" | awk -F'=' '/notAfter=/{print $2}' | trim)"

  # Defaults
  tls_version="${tls_version:-Could not retrieve TLS version}"
  cipher_suite="${cipher_suite:-Could not retrieve cipher suite}"
  elliptic_curve="${elliptic_curve:-Could not retrieve elliptic curve or not applicable}"
  not_before="${not_before:-Could not retrieve}"
  not_after="${not_after:-Could not retrieve}"
  verify="${verify:-Could not retrieve verify status}"

  # CSV row (quoted for safety)
  echo "\"$host\",\"$port\",\"$tls_version\",\"$cipher_suite\",\"$elliptic_curve\",\"$not_before\",\"$not_after\",\"$verify\"" >> "$OUTPUT_FILE"

done < "$INPUT_FILE"

echo ""
echo "Results saved to $OUTPUT_FILE"
