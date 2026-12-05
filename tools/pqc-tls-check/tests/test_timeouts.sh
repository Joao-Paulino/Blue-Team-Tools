#!/usr/bin/env bash
# tests/test_timeouts.sh - offline tests for slow and silent servers in pqc_check.sh.
#
# Usage: tests/test_timeouts.sh
#
# Needs python3 for the fake servers. No network access: everything listens on 127.0.0.1.
#   - a "tarpit" that accepts TCP and never answers TLS
#   - a "stall after first" proxy that forwards the first connection to a real s_server
#     and tarpits every later one (a server that slows down mid-scan)
#   - an openssl wrapper whose s_client ignores SIGTERM (needs the SIGKILL fallback)
#   - a dig that never answers
# Each case must finish within a bound derived from TIMEOUT, never hang.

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
check_le() { # check_le <description> <max> <actual>
  if (( $3 <= $2 )); then pass=$((pass + 1)); echo "ok   - $1 ($3s <= $2s)"
  else fail=$((fail + 1)); echo "FAIL - $1: took $3s, limit $2s"; fi
}
field() { # field <csv> <row match regex> <column name>
  awk -F, -v re="$2" -v col="$3" 'NR==1 { for (i = 1; i <= NF; i++) h[$i] = i; next }
    $0 ~ re { print $h[col]; exit }' "$1"
}

command -v python3 >/dev/null 2>&1 || { echo "SKIP: python3 not found"; exit 0; }
OPENSSL="${OPENSSL:-openssl}"
wait_port() { for _ in $(seq 50); do bash -c "exec 3<>/dev/tcp/127.0.0.1/$1" 2>/dev/null && return; sleep 0.1; done; }

# ---------- fake servers ----------
cat > "$WORK/servers.py" <<'PY'
import socket, sys, threading, time
mode, port = sys.argv[1], int(sys.argv[2])
backend = int(sys.argv[3]) if len(sys.argv) > 3 else 0
held = []
def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    finally:
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(64)
n = 0
while True:
    c, _ = srv.accept(); n += 1
    # connection 1 is wait_port below, 2 the script's TCP check, 3 its first TLS handshake
    if mode == "stall_after_first" and n <= 3:
        b = socket.create_connection(("127.0.0.1", backend))
        threading.Thread(target=pipe, args=(c, b), daemon=True).start()
        threading.Thread(target=pipe, args=(b, c), daemon=True).start()
    else:
        held.append(c)  # tarpit: keep it open, never answer
PY

base=$(( 20000 + RANDOM % 20000 ))
P_TARPIT=$base; P_STALL=$((base + 1)); P_TLS=$((base + 2)); P_STALL2=$((base + 3))

"$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj "/CN=slow-server" -keyout "$WORK/k.pem" -out "$WORK/c.pem" >/dev/null 2>&1
"$OPENSSL" s_server -quiet -accept "127.0.0.1:$P_TLS" -cert "$WORK/c.pem" -key "$WORK/k.pem" >/dev/null 2>&1 </dev/null &
PIDS+=($!)
python3 "$WORK/servers.py" tarpit "$P_TARPIT" &
PIDS+=($!)
wait_port "$P_TLS"
for p in "$P_STALL" "$P_STALL2"; do
  python3 "$WORK/servers.py" stall_after_first "$p" "$P_TLS" &
  PIDS+=($!)
done
wait_port "$P_TARPIT"; wait_port "$P_STALL"; wait_port "$P_STALL2"

run() { # run <port> <sites file> <csv> [VAR=value...]
  local port="$1" sites="$2" csv="$3"; shift 3
  env PORT="$port" TIMEOUT=2 OPENSSL="$OPENSSL" "$@" bash "$SCRIPT" "$sites" "$csv" >"$csv.log" 2>&1
}

echo "# server that accepts TCP and never answers TLS"
echo "127.0.0.1 tarpit.test" > "$WORK/tarpit.txt"
t0=$SECONDS; run "$P_TARPIT" "$WORK/tarpit.txt" "$WORK/tarpit.csv"; dt=$((SECONDS - t0))
check "tarpit -> TIMEOUT"              "TIMEOUT" "$(field "$WORK/tarpit.csv" ',tarpit\.test,' pqc_status)"
check "tarpit row has 17 columns"      "17"      "$(tail -n1 "$WORK/tarpit.csv" | awk -F, '{print NF}')"
check_le "tarpit skipped after one probe" 8 "$dt"
check "progress line printed"          "1"       "$(grep -c '^\[1/1\] tarpit.test' "$WORK/tarpit.csv.log")"

echo "# server that answers once, then stalls"
# With OpenSSL < 3.5 the PQC groups are untestable locally (no connection is made), so the
# status stays UNTESTABLE; with 3.5+ the PQC probes are the ones that time out.
if [[ "$("$OPENSSL" version)" =~ ^OpenSSL\ ([0-9]+)\.([0-9]+) ]] &&
   (( BASH_REMATCH[1] > 3 || (BASH_REMATCH[1] == 3 && BASH_REMATCH[2] >= 5) )); then
  want_status=TIMEOUT; want_groups=skipped
else
  want_status=UNTESTABLE; want_groups=none
fi
echo "127.0.0.1 stall.test" > "$WORK/stall.txt"
t0=$SECONDS; run "$P_STALL" "$WORK/stall.txt" "$WORK/stall.csv" MAX_PROBE_TIMEOUTS=2; dt=$((SECONDS - t0))
check "stall: cert still recorded"     "CN = slow-server" "$(field "$WORK/stall.csv" ',stall\.test,' cert_issuer)"
check "stall -> $want_status"          "$want_status" "$(field "$WORK/stall.csv" ',stall\.test,' pqc_status)"
check "stall: PQC groups $want_groups" "$want_groups" "$(field "$WORK/stall.csv" ',stall\.test,' pqc_groups_accepted)"
check "stall: classical skipped"       "skipped" "$(field "$WORK/stall.csv" ',stall\.test,' classical_group_negotiated)"
check "stall: TLS versions skipped"    "skipped" "$(field "$WORK/stall.csv" ',stall\.test,' tls_versions_accepted)"
check "stall: legacy skipped"          "skipped" "$(field "$WORK/stall.csv" ',stall\.test,' tls12_legacy_accepted)"
check_le "stall: stops after 2 timed-out probes" 12 "$dt"

echo "# SITE_TIMEOUT caps one address"
t0=$SECONDS; run "$P_STALL2" "$WORK/stall.txt" "$WORK/budget.csv" MAX_PROBE_TIMEOUTS=100 SITE_TIMEOUT=3; dt=$((SECONDS - t0))
check "budget: cert still recorded"    "CN = slow-server" "$(field "$WORK/budget.csv" ',stall\.test,' cert_issuer)"
check "budget -> $want_status"         "$want_status" "$(field "$WORK/budget.csv" ',stall\.test,' pqc_status)"
check_le "budget respected"            10 "$dt"

echo "# s_client that ignores SIGTERM"
cat > "$WORK/openssl" <<WRAP
#!/usr/bin/env bash
if [[ "\$1" == s_client ]]; then trap '' TERM; exec sleep 60; fi
exec "$(command -v "$OPENSSL")" "\$@"
WRAP
chmod +x "$WORK/openssl"
t0=$SECONDS; env PORT="$P_TLS" TIMEOUT=1 OPENSSL="$WORK/openssl" bash "$SCRIPT" "$WORK/tarpit.txt" "$WORK/term.csv" >/dev/null 2>&1
dt=$((SECONDS - t0))
check "SIGTERM ignored -> TIMEOUT"     "TIMEOUT" "$(field "$WORK/term.csv" ',tarpit\.test,' pqc_status)"
check_le "killed by the -k fallback"   8 "$dt"

echo "# DNS that never answers"
STUB="$WORK/stub"; mkdir -p "$STUB"
printf '#!/usr/bin/env bash\nexec sleep 60\n' > "$STUB/dig"; chmod +x "$STUB/dig"
echo "hang.test" > "$WORK/dns.txt"
t0=$SECONDS; run "$P_TARPIT" "$WORK/dns.txt" "$WORK/dns.csv" PATH="$STUB:$PATH" DNS_TIMEOUT=1; dt=$((SECONDS - t0))
check "DNS hang -> row written"        "1"       "$(tail -n +2 "$WORK/dns.csv" | wc -l | tr -d ' ')"
check_le "DNS lookups bounded"         12 "$dt"

echo "# invalid limits are refused"
env TIMEOUT=abc bash "$SCRIPT" "$WORK/tarpit.txt" "$WORK/bad.csv" >/dev/null 2>&1
check "TIMEOUT=abc exits 1"            "1"       "$?"

echo
echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
