#!/bin/bash

if [ -z "$1" ]; then
  echo "Usage: $0 <file_with_hostnames>"
  exit 1
fi

OUTPUT_FILE="curl_tls_results.csv"

# Write CSV header
echo "URL,TLS Version,Cipher Suite,Elliptic Curve" > "$OUTPUT_FILE"

while IFS= read -r host; do
  [ -z "$host" ] && continue

  # Remove protocol if included
  host=$(echo "$host" | sed -E 's|^https?://||' | xargs)

  echo "Checking $host..."

  output=$(curl -sS -v --connect-timeout 10 --max-time 20 -o /dev/null "https://$host/" 2>&1)

  tls_line=$(echo "$output" | grep -E "SSL connection using|TLS connection using" | head -n 1)

  tls_version=$(echo "$tls_line" | sed -E 's/.*connection using ([^ ]+).*/\1/')
  cipher_suite=$(echo "$tls_line" | sed -E 's/.*connection using [^ ]+ \/ ([^\/ ]+).*/\1/')

  elliptic_curve=$(echo "$output" | grep -i "Server Temp Key" | head -n 1 \
      | awk -F': ' '{print $2}' | awk -F',' '{print $1}' | xargs)

  # Default values if empty
  tls_version=${tls_version:-Could not retrieve TLS version}
  cipher_suite=${cipher_suite:-Could not retrieve cipher suite}
  elliptic_curve=${elliptic_curve:-Could not retrieve elliptic curve or not applicable}

  # Escape commas safely by wrapping fields in quotes
  echo "\"$host\",\"$tls_version\",\"$cipher_suite\",\"$elliptic_curve\"" >> "$OUTPUT_FILE"

done < "$1"

echo ""
echo "Results saved to $OUTPUT_FILE"
