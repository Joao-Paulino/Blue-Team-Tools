#!/usr/bin/env bash
# pqc_check.sh (v2.5) - per-site (SNI) TLS posture check for the post-quantum transition.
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
#   <ip> <site_name>     connect to <ip> (IPv4 or IPv6, e.g. 2001:db8::10 or [2001:db8::10]),
#                        send <site_name> as SNI
#   <site_name>          the IP is resolved from DNS (A and/or AAAA, see IP_FAMILY)
#
# Environment variables:
#   TIMEOUT    hard limit in seconds for each probe (default: 10). A probe still running
#              after TIMEOUT gets SIGTERM, then SIGKILL 2 seconds later.
#   SITE_TIMEOUT  maximum seconds spent on one address (default: 120). When it runs out
#              the remaining probes are skipped and marked "skipped".
#   MAX_PROBE_TIMEOUTS  probes that may time out on one address before the rest are
#              skipped (default: 2). A site whose first handshake times out is
#              reported TIMEOUT straight away.
#   DNS_TIMEOUT  hard limit in seconds for each DNS lookup (default: 5)
#   PORT       TCP port (default: 443)
#   OPENSSL    openssl binary to use (default: openssl; PQC probes need 3.5+)
#   IP_FAMILY  which DNS addresses to test for <site_name> lines (default: auto)
#                auto  IPv4 if the site has an A record, otherwise IPv6
#                4     IPv4 only
#                6     IPv6 only
#                both  one CSV row for IPv4 and one for IPv6
#              With 4, 6 or both, a family with no address gets a NO_ADDRESS row.
#
# "untestable" means the LOCAL openssl cannot offer that group, version or cipher.
# It never means the server rejects it.

set -uo pipefail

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

# resolve_target <host> <4|6>: prints the first address of that family, or nothing.
# dig +short also prints CNAME targets, so only lines shaped like an address are kept.
# getent ahostsv6 can return IPv4-mapped addresses (::ffff:a.b.c.d) for IPv4-only hosts:
# those are dropped so a host without AAAA is never reported as reachable over IPv6.
resolve_target() {
  local host="$1" fam="$2" dt="${DNS_TIMEOUT:-5}"
  if command -v dig >/dev/null 2>&1; then
    if [[ "$fam" == 4 ]]; then
      hard_timeout "$dt" dig +short A "$host" +time=2 +tries=1 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -n1
    else
      hard_timeout "$dt" dig +short AAAA "$host" +time=2 +tries=1 2>/dev/null | grep -iE '^[0-9a-f:.]*:[0-9a-f:.]*$' | grep -viE '^::ffff:' | head -n1
    fi
  elif command -v getent >/dev/null 2>&1; then
    if [[ "$fam" == 4 ]]; then
      hard_timeout "$dt" getent ahostsv4 "$host" | awk '{print $1; exit}'
    else
      hard_timeout "$dt" getent ahostsv6 "$host" | awk 'tolower($1) !~ /^::ffff:/ {print $1; exit}'
    fi
  fi
}

# hard_timeout <seconds> <command...>: runs the command with a hard limit. SIGTERM at
# <seconds>, then SIGKILL 2 seconds later if it is still alive (-k), so a process that
# ignores or never sees SIGTERM cannot block the run. Exit 124 or 137 means it timed out.
# TO and TO_KILL are set at startup; without them (sourced by the tests) the command runs as is.
hard_timeout() {
  local secs="$1"; shift
  if [[ -n "${TO:-}" ]]; then "$TO" ${TO_KILL:+-k "$TO_KILL"} "$secs" "$@"
  else "$@"; fi
}

# Strip [ ] from an IPv6 literal written as [2001:db8::1]
strip_brackets() { local a="${1#[}"; echo "${a%]}"; }

# host:port for openssl -connect; IPv6 literals need brackets ([2001:db8::1]:443)
connect_addr() {
  if [[ "$1" == *:* ]]; then echo "[$1]:$2"; else echo "$1:$2"; fi
}

# Address family of an IP literal (6 if it has a colon), for the CSV ip_family column
ip_family_of() {
  if [[ "$1" == *:* ]]; then echo 6
  elif [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then echo 4
  else echo unknown; fi
}

# targets_for <site>: prints one "<family> <ip or empty>" line per address to test,
# according to IP_FAMILY. An empty ip means that family has no address.
targets_for() {
  local site="$1" a4 a6
  case "$IP_FAMILY" in
    4)    echo "4 $(resolve_target "$site" 4)" ;;
    6)    echo "6 $(resolve_target "$site" 6)" ;;
    both) echo "4 $(resolve_target "$site" 4)"; echo "6 $(resolve_target "$site" 6)" ;;
    *)    a4="$(resolve_target "$site" 4)"
          if [[ -n "$a4" ]]; then echo "4 $a4"
          else
            a6="$(resolve_target "$site" 6)"
            # last resort (old behaviour): let openssl resolve the name itself
            if [[ -n "$a6" ]]; then echo "6 $a6"; else echo "auto $site"; fi
          fi ;;
  esac
}

# join: prints args joined by ';' or "none"
join_or_none() {
  local out="" x
  for x in "$@"; do out="${out:+$out;}$x"; done
  echo "${out:-none}"
}

# join_or_skipped <complete 0|1> [items...]: like join_or_none, but a check that did not
# finish (timeout or time budget) and found nothing is "skipped", not "none".
join_or_skipped() {
  local done="$1"; shift
  if (( ! done )) && [[ $# -eq 0 ]]; then echo "skipped"; else join_or_none "$@"; fi
}

# budget_left: true while the current address still has time and timeout allowance
budget_left() {
  (( n_timeouts < MAX_PROBE_TIMEOUTS && SECONDS - site_start < SITE_TIMEOUT ))
}

sanitize() { printf '%s' "$1" | tr ',\n' ';;'; }

# s_client wrapper: s_client_run <ip> <site> [extra openssl args...]
# When the probe hits TIMEOUT a PROBE_TIMED_OUT line is added to the output (see timed_out).
s_client_run() {
  local ip="$1" site="$2" rc; shift 2
  echo | hard_timeout "$TIMEOUT" "$OPENSSL" s_client -connect "$(connect_addr "$ip" "$PORT")" -servername "$site" "$@" 2>&1
  rc=${PIPESTATUS[1]}
  if [[ $rc -eq 124 || $rc -eq 137 ]]; then echo "PROBE_TIMED_OUT"; fi
}

# Did this s_client_run output come from a probe that hit TIMEOUT?
timed_out() { grep -q '^PROBE_TIMED_OUT$' <<<"$1"; }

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
  hard_timeout "$TIMEOUT" bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$1" "$2" >/dev/null 2>&1
}

# probe_proto <ip> <site> <openssl flag> <protocol regex> <cipher-list flag or empty>
# Prints yes / no / untestable / timeout. Pre-check: if the LOCAL openssl cannot offer any cipher for
# that version it is "untestable" (never "no"). The negotiated protocol is read from the
# "Protocol : TLSv1.x" session line, because the "New, TLSvX" line shows the cipher's minimum version.
probe_proto() {
  local out
  if [[ "$3" != "-tls1_3" ]] && ! "$OPENSSL" ciphers -s "$3" "ALL:@SECLEVEL=0" 2>/dev/null | grep -q .; then
    echo "untestable"; return
  fi
  if [[ "$3" == "-tls1_3" ]]; then out="$(s_client_run "$1" "$2" "$3")"
  else out="$(s_client_run "$1" "$2" "$3" -cipher 'ALL:@SECLEVEL=0')"; fi
  if timed_out "$out"; then echo "timeout"
  elif handshake_ok "$out" && grep -qE "^ *Protocol( version)? *: *$4 *\$" <<<"$out"; then echo "yes"
  elif local_unsupported "$out"; then echo "untestable"
  else echo "no"; fi
}

# Sourcing the script (as the tests do) loads the functions only.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return 0; fi

SITES_FILE="${1:?usage: $0 sites.txt [results.csv]}"
OUT_CSV="${2:-pqc_results_$(date -u +%Y%m%dT%H%M%SZ).csv}"
TIMEOUT="${TIMEOUT:-10}"
SITE_TIMEOUT="${SITE_TIMEOUT:-120}"
MAX_PROBE_TIMEOUTS="${MAX_PROBE_TIMEOUTS:-2}"
DNS_TIMEOUT="${DNS_TIMEOUT:-5}"
PORT="${PORT:-443}"
OPENSSL="${OPENSSL:-openssl}"
IP_FAMILY="${IP_FAMILY:-auto}"

case "$IP_FAMILY" in
  auto|4|6|both) ;;
  *) echo "ERROR: IP_FAMILY must be auto, 4, 6 or both (got: $IP_FAMILY)" >&2; exit 1 ;;
esac

# timeout is GNU coreutils; macOS usually has it as gtimeout (brew install coreutils)
if command -v timeout >/dev/null 2>&1; then
  TO=timeout
elif command -v gtimeout >/dev/null 2>&1; then
  TO=gtimeout
else
  echo "ERROR: timeout/gtimeout not found" >&2; exit 1
fi
# -k (kill after) turns the limit into a hard one; very old or BusyBox builds may lack it
TO_KILL=2
"$TO" -k 1 1 true >/dev/null 2>&1 || TO_KILL=""

for v in TIMEOUT SITE_TIMEOUT MAX_PROBE_TIMEOUTS DNS_TIMEOUT; do
  [[ "${!v}" =~ ^[0-9]+$ && "${!v}" -gt 0 ]] || { echo "ERROR: $v must be a positive whole number of seconds (got: ${!v})" >&2; exit 1; }
done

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

echo "ip,site,port,checked_at_utc,pqc_status,pqc_groups_accepted,pqc_groups_untestable,classical_group_negotiated,tls_versions_accepted,tls_versions_untestable,tls12_legacy_accepted,tls12_legacy_untestable,cert_pubkey,cert_sigalg,cert_issuer,cert_not_after,ip_family" > "$OUT_CSV"

# Progress counter: the number of target lines (not blank, not comments)
n_total="$(tr -d '\r' < "$SITES_FILE" | grep -cvE '^[[:space:]]*(#|$)')"
n_site=0

# "|| [[ -n $line ]]" keeps a last line that has no trailing newline;
# stripping \r accepts files saved with Windows (CRLF) line endings.
while IFS= read -r line || [[ -n "$line" ]]; do
  line="${line%$'\r'}"
  read -r f1 f2 _ <<<"$line"
  [[ -z "${f1:-}" || "$f1" == \#* ]] && continue
  n_site=$((n_site + 1))

  given_ip=""; raw_line="$f1"
  if [[ -n "${f2:-}" ]]; then given_ip="$f1"; raw_line="$f2"; fi

  site="${raw_line#http://}"
  site="${site#https://}"
  site="${site%%/*}"
  site="${site%%:*}"
  [[ -z "$site" ]] && continue

  echo "[$n_site/$n_total] $site ..."

  # One "<family> <ip>" line per address to test
  if [[ -n "$given_ip" ]]; then
    given_ip="$(strip_brackets "$given_ip")"
    targets="$(ip_family_of "$given_ip") $given_ip"
  else
    targets="$(targets_for "$site")"
  fi

  while read -r fam ip; do
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    [[ "$fam" == auto ]] && fam="unknown"

    if [[ -z "${ip:-}" ]]; then
      printf ',%s,%s,%s,NO_ADDRESS,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,%s\n' \
        "$site" "$PORT" "$ts" "$fam" >> "$OUT_CSV"
      echo "[NO_ADDRESS] $site has no IPv$fam address"
      continue
    fi

    if ! tcp_open "$ip" "$PORT"; then
      printf '%s,%s,%s,%s,UNREACHABLE,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,%s\n' \
        "$ip" "$site" "$PORT" "$ts" "$fam" >> "$OUT_CSV"
      echo "[UNREACHABLE] $site via $(connect_addr "$ip" "$PORT")"
      continue
    fi

    site_start=$SECONDS; n_timeouts=0

    # 1. First handshake, also the certificate inventory for this SNI. A server that accepts
    #    TCP but gives no TLS answer within TIMEOUT would stall every later probe: skip it.
    out="$(s_client_run "$ip" "$site")"
    if timed_out "$out"; then
      printf '%s,%s,%s,%s,TIMEOUT,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,unknown,%s\n' \
        "$ip" "$site" "$PORT" "$ts" "$fam" >> "$OUT_CSV"
      echo "[TIMEOUT] $site via $(connect_addr "$ip" "$PORT") no TLS answer within ${TIMEOUT}s, skipped"
      continue
    fi
    leaf="$("$OPENSSL" x509 2>/dev/null <<<"$out")"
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

    # The remaining probes run in order of importance (PQC first). A probe that times out,
    # or SITE_TIMEOUT running out, leaves its check incomplete; once MAX_PROBE_TIMEOUTS
    # probes timed out the rest are skipped. An incomplete check with nothing found is
    # reported "skipped" (what was found before the cut-off is still reported).

    # 2. PQC hybrid groups, one probe per group (TLS 1.3 only)
    g_ok=(); g_untest=(); g_done=1
    for g in "${PQC_GROUPS[@]}"; do
      budget_left || { g_done=0; break; }
      out="$(s_client_run "$ip" "$site" -tls1_3 -groups "$g")"
      if timed_out "$out"; then
        n_timeouts=$((n_timeouts + 1)); g_done=0
      elif local_unsupported "$out"; then
        g_untest+=("$g")
      elif grep -qiE "(Negotiated TLS1.3 group|Server Temp Key): *$g" <<<"$out"; then
        g_ok+=("$g")
      fi
    done
    pqc_groups="$(join_or_skipped "$g_done" "${g_ok[@]+"${g_ok[@]}"}")"
    pqc_untest="$(join_or_none "${g_untest[@]+"${g_untest[@]}"}")"

    # 3. Classical group negotiated on TLS 1.3 when PQC is not offered
    classical="skipped"
    if budget_left; then
      out="$(s_client_run "$ip" "$site" -tls1_3 -groups X25519:secp256r1:secp384r1)"
      if timed_out "$out"; then
        n_timeouts=$((n_timeouts + 1))
      else
        classical="$(sed -n 's/.*Negotiated TLS1.3 group: *//p' <<<"$out" | head -n1)"
        [[ -z "$classical" ]] && classical="$(sed -n 's/^Server Temp Key: *//p' <<<"$out" | head -n1 \
            | awk -F', *' '{ if ($1 == "ECDH" || $1 == "DH") print $2; else print $1 }')"
        handshake_ok "$out" || classical=""
        classical="$(sanitize "${classical:-none}")"
      fi
    fi

    # 4. TLS versions accepted
    v_ok=(); v_untest=(); v_done=1
    for entry in "${TLS_VERSIONS[@]}"; do
      budget_left || { v_done=0; break; }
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
        timeout) n_timeouts=$((n_timeouts + 1)); v_done=0 ;;
      esac
    done
    tls_versions="$(join_or_skipped "$v_done" "${v_ok[@]+"${v_ok[@]}"}")"
    tls_untest="$(join_or_none "${v_untest[@]+"${v_untest[@]}"}")"

    if [[ " ${g_ok[*]-} " == *" X25519MLKEM768 "* ]]; then
      pqc_status="PASS"
    elif [[ ${#g_ok[@]} -gt 0 ]]; then
      pqc_status="OTHER_HYBRID"
    elif (( ! g_done )); then
      pqc_status="TIMEOUT"
    elif [[ "$tls_versions" == "none" && "$classical" == "none" ]]; then
      pqc_status="UNREACHABLE"
    elif [[ ${#g_untest[@]} -eq ${#PQC_GROUPS[@]} ]]; then
      pqc_status="UNTESTABLE"
    else
      pqc_status="FAIL"
    fi

    # 5. Legacy TLS 1.2 ciphers still accepted
    c_ok=(); c_untest=(); c_done=1
    for c in "${LEGACY_CIPHERS[@]}"; do
      if ! can_offer_cipher "$c"; then
        c_untest+=("$c"); continue
      fi
      budget_left || { c_done=0; continue; }
      out="$(s_client_run "$ip" "$site" -tls1_2 -cipher "$c:@SECLEVEL=0")"
      if timed_out "$out"; then n_timeouts=$((n_timeouts + 1)); c_done=0
      elif grep -q "Cipher is $c" <<<"$out"; then c_ok+=("$c"); fi
    done
    legacy="$(join_or_skipped "$c_done" "${c_ok[@]+"${c_ok[@]}"}")"
    legacy_untest="$(join_or_none "${c_untest[@]+"${c_untest[@]}"}")"

    printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
      "$ip" "$site" "$PORT" "$ts" "$pqc_status" "$pqc_groups" "$pqc_untest" "$classical" \
      "$tls_versions" "$tls_untest" "$legacy" "$legacy_untest" \
      "$cert_pubkey" "$cert_sigalg" "$issuer" "$not_after" "$fam" >> "$OUT_CSV"
    slow=""
    (( n_timeouts > 0 )) && slow=" slow: $n_timeouts probe(s) timed out"
    echo "[$pqc_status] $site via $(connect_addr "$ip" "$PORT") pqc=$pqc_groups classical=$classical tls=$tls_versions legacy=$legacy cert=$cert_pubkey/$cert_sigalg until=$not_after ($((SECONDS - site_start))s)$slow"
  done <<<"$targets"
done < "$SITES_FILE"

echo "Done. Evidence written to $OUT_CSV"
