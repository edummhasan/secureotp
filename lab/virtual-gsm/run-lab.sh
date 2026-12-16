#!/usr/bin/env bash
# One command for the whole virtual GSM network: core, N subscribers in the HLR, N virtual phones (default 2),
# then waits until every phone is registered. Phone N: IMSI 00101000000000N, MSISDN 880171100000N, VTY 4246+N.
#   ./run-lab.sh [phones]        then run FieldLabDemo or the VirtualGsmTest from Eclipse / Maven
#   ./stop.sh                    stops everything
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PHONES="${1:-2}"
RUN="${RUN:-/tmp/vgsm}"
export RUN
"$HERE/stop.sh" >/dev/null 2>&1 || true
rm -rf "$RUN"
"$HERE/start-core.sh"

hlr() { (sleep 0.3; echo enable; for c in "$@"; do echo "$c"; sleep 0.2; done; sleep 0.3) | nc -q1 127.0.0.1 4258 >/dev/null; }
for n in $(seq 1 "$PHONES"); do
  hlr "subscriber imsi 00101000000000$n create" "subscriber imsi 00101000000000$n update msisdn 880171100000$n"
  "$HERE/start-phone.sh" "$n"
done

for n in $(seq 1 "$PHONES"); do
  port=$((4246 + n))
  for i in $(seq 1 60); do
    if (sleep 0.3; echo "show ms 1"; sleep 0.5) | nc -q1 127.0.0.1 "$port" 2>/dev/null | grep -q "normal service"; then
      echo "phone $n registered (MSISDN 880171100000$n)"
      continue 2
    fi
    sleep 1
  done
  echo "phone $n did not register; see $RUN/phone_$n/mobile.log and $RUN/msc.log"
  exit 1
done
echo "virtual GSM network ready: SMPP 2775 (sotp/sotp), phones on VTY ports 4247..$((4246 + PHONES))"
