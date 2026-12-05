#!/usr/bin/env bash
# pqc_check.sh (v2.3) - per-site (SNI) TLS posture check for the post-quantum transition.
#
# For each domain it records:
#   - PQC hybrid key exchange groups accepted on TLS 1.3 (X25519MLKEM768 and others)
#   - the classical group negotiated when no PQC is used (X25519, P-256, ...)
#   - TLS versions accepted (1.3, 1.2, 1.1, 1.0)
#   - legacy TLS 1.2 ciphers still accepted
#   - certificate inventory: public key type/size or curve, signature algorithm,
#     issuer and expiry
#
# Use ONLY on assets you own or are explicitly authorised to test.
#
# Usage:
#   ./pqc_check.sh sites.txt [results.csv]
#
# sites.txt: one target per line (comments starting with # and blank lines ignored):
#   <ip> <site_name>     connect to <ip>, send <site_name> as SNI
#   <site_name>          the IP is resolved from DNS
#
# Environment variables:
#   TIMEOUT  seconds per probe (default: 10)
#   PORT     TCP port (default: 443)
#   OPENSSL  openssl binary to use (default: openssl; PQC probes need 3.5+)
#
# "untestable" means the LOCAL openssl cannot offer that group, version or cipher.
# It never means the server rejects it.

set -uo pipefail

SITES_FILE="${1:?usage: $0 sites.txt [results.csv]}"
OUT_CSV="${2:-pqc_results_$(date -u +%Y%m%dT%H%M%SZ).csv}"
TIMEOUT="${TIMEOUT:-10}"
PORT="${PORT:-443}"
OPENSSL="${OPENSSL:-openssl}"

# Hybrid key exchange groups (TLS 1.3). X25519MLKEM768 is the PASS criterion.
PQC_GROUPS=(
  "X25519MLKEM768"
  "SecP256r1MLKEM768"
  "SecP384r1MLKEM1024"
)

# TLS versions to probe: "label:openssl flag"
TLS_VERSIONS=(
  "1.3:-tls1_3"
  "1.2:-tls1_2"
  "1.1:-tls1_1"
  "1.0:-tls1"
)

LEGACY_CIPHERS=(
  "ECDHE-ECDSA-AES128-SHA"
  "ECDHE-ECDSA-AES256-SHA"
  "ECDHE-RSA-AES128-SHA"
  "ECDHE-RSA-AES256-SHA"
  "AES128-SHA"
  "AES256-SHA"
  "DES-CBC3-SHA"
)

# timeout is GNU coreutils; macOS usually has it as gtimeout (brew install coreutils)
if command -v timeout >/dev/null 2>&1; then
  TO=timeout
elif command -v gtimeout >/dev/null 2>&1; then
  TO=gtimeout
else
  echo "ERROR: timeout/gtimeout not found" >&2; exit 1
fi

command -v "$OPENSSL" >/dev/null 2>&1 || { echo "ERROR: $OPENSSL not found" >&2; exit 1; }
[[ -f "$SITES_FILE" ]] || { echo "ERROR: file not found: $SITES_FILE" >&2; exit 1; }

OPENSSL_VER="$("$OPENSSL" version)"
# PQC groups need OpenSSL >= 3.5. Compare major.minor numerically so 3.7+, 4.x and later pass;
# anything else (older OpenSSL, LibreSSL, unparseable output) gets a warning.
pqc_capable=0
if [[ "$OPENSSL_VER" =~ ^OpenSSL[[:space:]]+([0-9]+)\.([0-9]+) ]]; then
  ossl_major=$((10#${BASH_REMATCH[1]}))
  ossl_minor=$((10#${BASH_REMATCH[2]}))
  if (( ossl_major > 3 || (ossl_major == 3 && ossl_minor >= 5) )); then
    pqc_capable=1
  fi
fi
if (( ! pqc_capable )); then
  echo "WARNING: $OPENSSL_VER may not support the PQC groups (need OpenSSL 3.5+). Unsupported groups are reported as untestable." >&2
fi

resolve_target() {
  local host="$1"
  if command -v dig >/dev/null 2>&1; then
    dig +short A "$host" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -n1
  elif command -v getent >/dev/null 2>&1; then
    getent ahostsv4 "$host" | awk '{print $1; exit}'
  fi
}

# join: prints args joined by ';' or "none"
join_or_none() {
  local out="" x
  for x in "$@"; do out="${out:+$out;}$x"; done
  echo "${out:-none}"
}

sanitize() { printf '%s' "$1" | tr ',\n' ';;'; }

# s_client wrapper: s_client_run <ip> <site> [extra openssl args...]
s_client_run() {
  local ip="$1" site="$2"; shift 2
  echo | $TO "$TIMEOUT" "$OPENSSL" s_client -connect "$ip:$PORT" -servername "$site" "$@" 2>&1
}

# Did the handshake complete? (a cipher other than NONE was negotiated)
handshake_ok() {
  grep -qE 'Cipher is [A-Za-z0-9_-]+' <<<"$1" && ! grep -q 'Cipher is (NONE)' <<<"$1"
}

# Local openssl cannot offer this option at all
local_unsupported() {
  grep -qiE 'cannot be set|SSL_CONF_cmd|no protocols available|Error with command|unknown option|no cipher match' <<<"$1"
}

# A legacy cipher can only be probed if the LOCAL openssl is able to offer it.
can_offer_cipher() {
  "$OPENSSL" ciphers -s -tls1_2 "$1:@SECLEVEL=0" >/dev/null 2>&1
}

# Plain TCP reachability of ip:port (bash /dev/tcp), so "unreachable" is never reported as "clean".
tcp_open() {
  $TO "$TIMEOUT" bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$1" "$2" >/dev/null 2>&1
}

# probe_proto <ip> <site> <openssl flag> <protocol regex> <cipher-list flag or empty>
# Prints yes / no / untestable. Pre-check: if the LOCAL openssl cannot offer any cipher for
# that version it is "untestable" (never "no"). The negotiated protocol is read from the
# "Protocol : TLSv1.x" session line, because the "New, TLSvX" line shows the cipher's minimum version.
probe_proto() {
  local out
  if [[ "$3" != "-tls1_3" ]] && ! "$OPENSSL" ciphers -s "$3" "ALL:@SECLEVEL=0" 2>/dev/null | grep -q .; then
    echo "untestable"; return
  fi
  if [[ "$3" == "-tls1_3" ]]; then out="$(s_client_run "$1" "$2" "$3")"
  else out="$(s_client_run "$1" "$2" "$3" -cipher 'ALL:@SECLEVEL=0')"; fi
  if handshake_ok "$out" && grep -qE "^ *Protocol( version)? *: *$4 *\$" <<<"$out"; then echo "yes"
  elif local_unsupported "$out"; then echo "untestable"
  else echo "no"; fi
}

echo "ip,site,port,checked_at_utc,pqc_status,pqc_groups_accepted,pqc_groups_untestable,classical_group_negotiated,tls_versions_accepted,tls_versions_untestable,tls12_legacy_accepted,tls12_legacy_untestable,cert_pubkey,cert_sigalg,cert_issuer,cert_not_after" > "$OUT_CSV"

while read -r f1 f2 _; do
  [[ -z "${f1:-}" || "$f1" == \#* ]] && continue

  given_ip=""; raw_line="$f1"
  if [[ -n "${f2:-}" ]]; then given_ip="$f1"; raw_line="$f2"; fi

  site="${raw_line#http://}"
  site="${site#https://}"
  site="${site%%/*}"
  site="${site%%:*}"
  [[ -z "$site" ]] && continue

  if [[ -n "$given_ip" ]]; then ip="$given_ip"
  else resolved_ip="$(resolve_target "$site" || true)"; ip="${resolved_ip:-$site}"; fi
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  if ! tcp_open "$ip" "$PORT"; then
    printf '%s,%s,%s,%s,UNREACHABLE,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown\n' \
      "$ip" "$site" "$PORT" "$ts" >> "$OUT_CSV"
    echo "[UNREACHABLE] $site via $ip:$PORT"
    continue
  fi

  # 1. Certificate inventory for this SNI
  leaf="$(s_client_run "$ip" "$site" 2>/dev/null | "$OPENSSL" x509 2>/dev/null)"
  issuer="none"; not_after="none"; cert_pubkey="none"; cert_sigalg="none"
  if [[ -n "$leaf" ]]; then
    meta="$("$OPENSSL" x509 -noout -issuer -enddate <<<"$leaf" 2>/dev/null)"
    issuer="$(grep '^issuer=' <<<"$meta" | sed 's/^issuer=//')"
    not_after="$(grep '^notAfter=' <<<"$meta" | sed 's/^notAfter=//')"
    text="$("$OPENSSL" x509 -noout -text <<<"$leaf" 2>/dev/null)"
    cert_sigalg="$(awk '/Signature Algorithm:/ {print $3; exit}' <<<"$text")"
    keyalg="$(awk -F': *' '/Public Key Algorithm:/ {print $2; exit}' <<<"$text")"
    bits="$(grep -oE 'Public-Key: \([0-9]+ bit\)' <<<"$text" | grep -oE '[0-9]+' | head -n1)"
    curve="$(awk -F': *' '/ASN1 OID:/ {print $2; exit}' <<<"$text")"
    case "$keyalg" in
      rsaEncryption)  cert_pubkey="RSA-${bits:-?}" ;;
      id-ecPublicKey) cert_pubkey="EC-${curve:-?}" ;;
      "")             cert_pubkey="none" ;;
      *)              cert_pubkey="${keyalg}${bits:+-$bits}" ;;
    esac
    issuer="$(sanitize "${issuer:-none}")"
    not_after="${not_after:-none}"
    cert_sigalg="${cert_sigalg:-none}"
  fi

  # 2. TLS versions accepted
  v_ok=(); v_untest=()
  for entry in "${TLS_VERSIONS[@]}"; do
    label="${entry%%:*}"; flag="${entry#*:}"
    case "$label" in
      1.3) re='TLSv1\.3' ;;
      1.2) re='TLSv1\.2' ;;
      1.1) re='TLSv1\.1' ;;
      1.0) re='TLSv1(\.0)?' ;;
    esac
    case "$(probe_proto "$ip" "$site" "$flag" "$re")" in
      yes) v_ok+=("$label") ;;
      untestable) v_untest+=("$label") ;;
    esac
  done
  tls_versions="$(join_or_none "${v_ok[@]+"${v_ok[@]}"}")"
  tls_untest="$(join_or_none "${v_untest[@]+"${v_untest[@]}"}")"

  # 3. Classical group negotiated on TLS 1.3 when PQC is not offered
  out="$(s_client_run "$ip" "$site" -tls1_3 -groups X25519:secp256r1:secp384r1)"
  classical="$(sed -n 's/.*Negotiated TLS1.3 group: *//p' <<<"$out" | head -n1)"
  [[ -z "$classical" ]] && classical="$(sed -n 's/^Server Temp Key: *//p' <<<"$out" | head -n1 \
      | awk -F', *' '{ if ($1 == "ECDH" || $1 == "DH") print $2; else print $1 }')"
  handshake_ok "$out" || classical=""
  classical="$(sanitize "${classical:-none}")"

  # 4. PQC hybrid groups, one probe per group (TLS 1.3 only)
  g_ok=(); g_untest=()
  for g in "${PQC_GROUPS[@]}"; do
    out="$(s_client_run "$ip" "$site" -tls1_3 -groups "$g")"
    if local_unsupported "$out"; then
      g_untest+=("$g")
    elif grep -qiE "(Negotiated TLS1.3 group|Server Temp Key): *$g" <<<"$out"; then
      g_ok+=("$g")
    fi
  done
  pqc_groups="$(join_or_none "${g_ok[@]+"${g_ok[@]}"}")"
  pqc_untest="$(join_or_none "${g_untest[@]+"${g_untest[@]}"}")"

  if [[ " ${g_ok[*]-} " == *" X25519MLKEM768 "* ]]; then
    pqc_status="PASS"
  elif [[ ${#g_ok[@]} -gt 0 ]]; then
    pqc_status="OTHER_HYBRID"
  elif [[ "$tls_versions" == "none" && "$classical" == "none" ]]; then
    pqc_status="UNREACHABLE"
  elif [[ ${#g_untest[@]} -eq ${#PQC_GROUPS[@]} ]]; then
    pqc_status="UNTESTABLE"
  else
    pqc_status="FAIL"
  fi

  # 5. Legacy TLS 1.2 ciphers still accepted
  c_ok=(); c_untest=()
  for c in "${LEGACY_CIPHERS[@]}"; do
    if ! can_offer_cipher "$c"; then
      c_untest+=("$c"); continue
    fi
    out="$(s_client_run "$ip" "$site" -tls1_2 -cipher "$c:@SECLEVEL=0")"
    grep -q "Cipher is $c" <<<"$out" && c_ok+=("$c")
  done
  legacy="$(join_or_none "${c_ok[@]+"${c_ok[@]}"}")"
  legacy_untest="$(join_or_none "${c_untest[@]+"${c_untest[@]}"}")"

  printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
    "$ip" "$site" "$PORT" "$ts" "$pqc_status" "$pqc_groups" "$pqc_untest" "$classical" \
    "$tls_versions" "$tls_untest" "$legacy" "$legacy_untest" \
    "$cert_pubkey" "$cert_sigalg" "$issuer" "$not_after" >> "$OUT_CSV"
  echo "[$pqc_status] $site via $ip pqc=$pqc_groups classical=$classical tls=$tls_versions legacy=$legacy cert=$cert_pubkey/$cert_sigalg until=$not_after"
done < "$SITES_FILE"

echo "Done. Evidence written to $OUT_CSV"
