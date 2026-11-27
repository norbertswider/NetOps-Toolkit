#!/usr/bin/env bash
# Quick DNS, Email Security (SPF/DMARC), HTTP, and SSL/TLS diagnostic script
# Usage: ./dns-mail-check.sh example.com

set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <domain>"
  exit 1
fi

DOMAIN="$1"

echo "=========================================="
echo " Diagnostic Report for: $DOMAIN"
echo "=========================================="

echo -e "\n[1] Name Servers (NS):"
dig +short NS "$DOMAIN" || true

echo -e "\n[2] A / AAAA Records:"
dig +short A "$DOMAIN" || true
dig +short AAAA "$DOMAIN" || true

echo -e "\n[3] Mail Exchangers (MX):"
dig +short MX "$DOMAIN" || true

echo -e "\n[4] TXT / SPF Records:"
dig +short TXT "$DOMAIN" || true

echo -e "\n[5] DMARC Record (_dmarc.$DOMAIN):"
dig +short TXT "_dmarc.$DOMAIN" || true

echo -e "\n[6] DNSSEC (DS / DNSKEY):"
dig +short DS "$DOMAIN" || true

echo -e "\n[7] HTTP/HTTPS Headers (HEAD):"
curl -sI --max-time 5 "https://$DOMAIN" | head -n 10 || echo "HTTPS connection failed."

echo -e "\n[8] SSL/TLS Certificate Dates & Issuer:"
echo | openssl s_client -servername "$DOMAIN" -connect "$DOMAIN:443" 2>/dev/null \
  | openssl x509 -noout -issuer -subject -dates 2>/dev/null \
  || echo "Unable to fetch SSL certificate."

echo -e "\nDone."
