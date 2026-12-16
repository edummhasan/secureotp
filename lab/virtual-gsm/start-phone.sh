#!/usr/bin/env bash
# Starts virtual phone N (1..9): virtphy (the phone's radio, on the virtual air interface) and OsmocomBB
# "mobile" with a test SIM, IMSI 00101000000000N, MSISDN 880171100000N,
# VTY on port 4246+N. The subscriber must exist in the HLR first (run-lab.sh does both).
# Received SMS TPDUs are written by the lab-patched mobile to $RUN/phone_N/sms_rx.hex (see patches/).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
N="${1:?usage: start-phone.sh N}"
RUN="${RUN:-/tmp/vgsm}"
PREFIX="${PREFIX:-/opt/osmocom}"
VIRTPHY="$PREFIX/bin/virtphy"
MOBILE="$PREFIX/bin/mobile"
IMSI="00101000000000$N"
VTYPORT=$((4246 + N))
D="$RUN/phone_$N"
mkdir -p "$D/.osmocom/bb"
PUBLIC_IP="${PUBLIC_IP:-127.0.0.1}"     # where the phone's VTY listens; 0.0.0.0 in the Docker image
sed -e "s|@BIND@|$PUBLIC_IP|g" -e "s|@N@|$N|g" -e "s|@IMSI@|$IMSI|g" -e "s|@RUN@|$RUN|g" -e "s|@VTYPORT@|$VTYPORT|g" \
  "$HERE/config/mobile.cfg.in" > "$D/mobile.cfg"
# Odd phones on cell 6969 (default groups, port 4729), even phones on cell 6970 (own groups, port 4731).
if [ $((N % 2)) -eq 1 ]; then CELL=(-x 4729 -z 239.193.23.1 -y 239.193.23.2); else CELL=(-x 4731 -z 239.193.23.3 -y 239.193.23.4); fi
nohup "$VIRTPHY" -s "$RUN/l2_$N" -D lo "${CELL[@]}" > "$D/virtphy.log" 2>&1 & echo $! > "$RUN/virtphy_$N.pid"
sleep 1
(cd "$D" && HOME="$D" nohup "$MOBILE" -c "$D/mobile.cfg" > "$D/mobile.log" 2>&1 & echo $! > "$RUN/mobile_$N.pid")
echo "phone $N started: IMSI $IMSI, VTY $PUBLIC_IP:$VTYPORT, logs in $D"
