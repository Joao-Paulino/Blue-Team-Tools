#!/usr/bin/env bash
# tests/test_ipv6.sh - offline tests for IPv4/IPv6 resolution and addressing in pqc_check.sh.
#
# Usage: tests/test_ipv6.sh
#
# DNS is stubbed (fake dig/getent), so no network access is needed. The end-to-end part
# starts local openssl s_server instances on 127.0.0.1 and, when the machine has IPv6, on ::1.
# Without IPv6 on the machine the ::1 checks expect UNREACHABLE instead of a handshake.

set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/../pqc_check.sh"
WORK="$(mktemp -d)"
PIDS=()
cleanup() { for p in "${PIDS[@]+"${PIDS[@]}"}"; do kill "$p" 2>/dev/null; done; rm -rf "$WORK"; }
trap cleanup EXIT

pass=0; fail=0
check() { # check <description> <expected> <actual>
  if [[ "$2" == "$3" ]]; then pass=$((pass + 1)); echo "ok   - $1"
  else fail=$((fail + 1)); echo "FAIL - $1"; echo "       expected: [$2]"; echo "       actual:   [$3]"; fi
}

# ---------- fake DNS ----------
# dual.test   A 192.0.2.10   AAAA 2001:db8::10 (behind a CNAME)
# v4only.test A 192.0.2.20
# v6only.test                AAAA 2001:db8::30
# local.test  A 127.0.0.1    AAAA ::1  (used by the end-to-end test)
STUB="$WORK/stub"; mkdir -p "$STUB"
cat > "$STUB/dig" <<'DIG'
#!/usr/bin/env bash
type="$2"; host="$3"
case "$type:$host" in
  A:dual.test)      echo 192.0.2.10 ;;
  AAAA:dual.test)   echo edge.dual.test.; echo 2001:db8::10 ;;
  A:v4only.test)    echo 192.0.2.20 ;;
  AAAA:v6only.test) echo 2001:db8::30 ;;
  A:local.test)     echo 127.0.0.1 ;;
  AAAA:local.test)  echo ::1 ;;
esac
DIG
# glibc returns IPv4-mapped addresses from ahostsv6 for IPv4-only names
cat > "$STUB/getent" <<'GETENT'
#!/usr/bin/env bash
case "$1:$2" in
  ahostsv4:dual.test)   echo "192.0.2.10      STREAM dual.test" ;;
  ahostsv6:dual.test)   echo "2001:db8::10    STREAM dual.test" ;;
  ahostsv4:v4only.test) echo "192.0.2.20      STREAM v4only.test" ;;
  ahostsv6:v4only.test) echo "::ffff:192.0.2.20 STREAM v4only.test" ;;
  ahostsv6:v6only.test) echo "2001:db8::30    STREAM v6only.test" ;;
  *) exit 2 ;;
esac
GETENT
chmod +x "$STUB/dig" "$STUB/getent"

# ---------- unit tests (functions only, script is sourced) ----------
# shellcheck source=../pqc_check.sh
source "$SCRIPT"

echo "# helpers"
check "connect_addr IPv4"            "192.0.2.10:443"      "$(connect_addr 192.0.2.10 443)"
check "connect_addr IPv6 brackets"   "[2001:db8::10]:443"  "$(connect_addr 2001:db8::10 443)"
check "connect_addr hostname"        "example.org:8443"    "$(connect_addr example.org 8443)"
check "strip_brackets"               "2001:db8::10"        "$(strip_brackets '[2001:db8::10]')"
check "strip_brackets no-op"         "192.0.2.10"          "$(strip_brackets 192.0.2.10)"
check "ip_family_of IPv4"            "4"                   "$(ip_family_of 192.0.2.10)"
check "ip_family_of IPv6"            "6"                   "$(ip_family_of 2001:db8::10)"
check "ip_family_of hostname"        "unknown"             "$(ip_family_of example.org)"

echo "# resolve_target with dig"
PATH="$STUB:$PATH"
check "dig A"                        "192.0.2.10"          "$(resolve_target dual.test 4)"
check "dig AAAA skips CNAME"         "2001:db8::10"        "$(resolve_target dual.test 6)"
check "dig AAAA missing"             ""                    "$(resolve_target v4only.test 6)"
check "dig A missing"                ""                    "$(resolve_target v6only.test 4)"

echo "# resolve_target with getent only (no dig)"
NODIG="$WORK/nodig"; mkdir -p "$NODIG"
for t in bash awk grep head; do ln -s "$(command -v "$t")" "$NODIG/$t"; done
ln -s "$STUB/getent" "$NODIG/getent"
check "getent v4"                    "192.0.2.10"          "$(PATH="$NODIG" resolve_target dual.test 4)"
check "getent v6"                    "2001:db8::10"        "$(PATH="$NODIG" resolve_target dual.test 6)"
check "getent drops ::ffff: mapped"  ""                    "$(PATH="$NODIG" resolve_target v4only.test 6)"

echo "# targets_for per IP_FAMILY"
IP_FAMILY=auto; check "auto dual -> IPv4"          "4 192.0.2.10"    "$(targets_for dual.test)"
IP_FAMILY=auto; check "auto v6-only -> IPv6"       "6 2001:db8::30"  "$(targets_for v6only.test)"
IP_FAMILY=auto; check "auto nothing -> name"       "auto none.test"  "$(targets_for none.test)"
IP_FAMILY=4;    check "4 on v6-only -> no address" "4 "              "$(targets_for v6only.test)"
IP_FAMILY=6;    check "6 dual"                     "6 2001:db8::10"  "$(targets_for dual.test)"
IP_FAMILY=both; check "both dual"   "$(printf '4 192.0.2.10\n6 2001:db8::10')" "$(targets_for dual.test)"
IP_FAMILY=both; check "both v4-only" "$(printf '4 192.0.2.20\n6 ')"        "$(targets_for v4only.test)"

# ---------- end-to-end ----------
echo "# end-to-end against local s_server"
OPENSSL="${OPENSSL:-openssl}"
have_v6=no
# "Connection refused" on ::1 port 1 means the IPv6 stack and loopback exist
bash -c 'exec 3<>/dev/tcp/::1/1' 2>&1 | grep -q 'Connection refused' && have_v6=yes
echo "  IPv6 on this machine: $have_v6"

PORT_E2E=$(( 20000 + RANDOM % 20000 ))
for fam in 4 6; do
  "$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj "/CN=server-ipv$fam" -keyout "$WORK/k$fam.pem" -out "$WORK/c$fam.pem" >/dev/null 2>&1
done
"$OPENSSL" s_server -quiet -accept "127.0.0.1:$PORT_E2E" -cert "$WORK/c4.pem" -key "$WORK/k4.pem" >/dev/null 2>&1 </dev/null &
PIDS+=($!)
if [[ "$have_v6" == yes ]]; then
  "$OPENSSL" s_server -quiet -accept "[::1]:$PORT_E2E" -cert "$WORK/c6.pem" -key "$WORK/k6.pem" >/dev/null 2>&1 </dev/null &
  PIDS+=($!)
fi
for _ in $(seq 50); do bash -c "exec 3<>/dev/tcp/127.0.0.1/$PORT_E2E" 2>/dev/null && break; sleep 0.1; done

cat > "$WORK/sites.txt" <<SITES
local.test
[::1] literal6.test
127.0.0.1 literal4.test
v4only.test
SITES

run_e2e() { # run_e2e <IP_FAMILY> <csv>
  IP_FAMILY="$1" PORT="$PORT_E2E" TIMEOUT=3 OPENSSL="$OPENSSL" PATH="$STUB:$PATH" \
    bash "$SCRIPT" "$WORK/sites.txt" "$2" >/dev/null 2>&1
}
# field <csv> <row match regex> <column name>
field() {
  awk -F, -v re="$2" -v col="$3" 'NR==1 { for (i = 1; i <= NF; i++) h[$i] = i; next }
    $0 ~ re { print $h[col]; exit }' "$1"
}

run_e2e both "$WORK/both.csv"
csv="$WORK/both.csv"
check "header ends with ip_family"   "ip_family"  "$(head -n1 "$csv" | awk -F, '{print $NF}')"
check "all rows have 17 columns"     "17"         "$(awk -F, '{print NF}' "$csv" | sort -u)"
check "both: local.test v4 ip"       "127.0.0.1"  "$(field "$csv" '^127\.0\.0\.1,local\.test,' ip)"
check "both: local.test v4 issuer"   "CN = server-ipv4" "$(field "$csv" '^127\.0\.0\.1,local\.test,' cert_issuer)"
check "both: v4only.test v6 row"     "NO_ADDRESS" "$(field "$csv" ',v4only\.test,.*,6$' pqc_status)"
check "both: v4only.test v6 ip empty" ""          "$(field "$csv" ',v4only\.test,.*,6$' ip)"
check "literal [::1] -> ip ::1"      "::1"        "$(field "$csv" ',literal6\.test,' ip)"
check "literal [::1] -> family 6"    "6"          "$(field "$csv" ',literal6\.test,' ip_family)"
check "literal 127.0.0.1 -> family 4" "4"         "$(field "$csv" ',literal4\.test,' ip_family)"
if [[ "$have_v6" == yes ]]; then
  check "both: local.test v6 issuer" "CN = server-ipv6" "$(field "$csv" '^::1,local\.test,' cert_issuer)"
  check "literal [::1] handshake"    "CN = server-ipv6" "$(field "$csv" ',literal6\.test,' cert_issuer)"
else
  check "both: local.test v6 unreachable" "UNREACHABLE" "$(field "$csv" '^::1,local\.test,' pqc_status)"
  check "literal [::1] unreachable"  "UNREACHABLE"      "$(field "$csv" ',literal6\.test,' pqc_status)"
fi

run_e2e auto "$WORK/auto.csv"
check "auto: one row per site"       "4"          "$(tail -n +2 "$WORK/auto.csv" | wc -l | tr -d ' ')"
check "auto: local.test uses IPv4"   "4"          "$(field "$WORK/auto.csv" ',local\.test,' ip_family)"

echo
echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
