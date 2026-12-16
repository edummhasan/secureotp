#!/usr/bin/env bash
# Starts the virtual GSM network on this machine: STP, HLR, 2 MGWs, MSC (SMPP on 127.0.0.1:2775), BSC and two
# virtual BTS (cells 6969 and 6970; odd phones use the first, even phones the second). No radio: the BTS and the virtual phones exchange GSMTAP frames over UDP multicast on loopback.
# Logs and databases go to $RUN (default /tmp/vgsm). Stop with stop.sh.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
C="$HERE/config"
RUN="${RUN:-/tmp/vgsm}"
PREFIX="${PREFIX:-/opt/osmocom}"
PUBLIC_IP="${PUBLIC_IP:-127.0.0.1}"     # where SMPP listens; 0.0.0.0 in the Docker image
mkdir -p "$RUN"
sed "s/local-tcp-ip 127.0.0.1 2775/local-tcp-ip $PUBLIC_IP 2775/" "$C/osmo-msc.cfg" > "$RUN/osmo-msc.cfg"
cd "$RUN"

# Multicast on loopback for the virtual air interface (needs root once per boot).
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
if ! ip route show table all 2>/dev/null | grep -q '^239.0.0.0/8 dev lo'; then
  $SUDO ip link set lo multicast on
  $SUDO ip route add 239.0.0.0/8 dev lo
fi

start() { local name=$1; shift; nohup env "$@" >"$RUN/$name.log" 2>&1 & echo $! >"$RUN/$name.pid"; }
start stp     osmo-stp -c "$C/osmo-stp.cfg"
sleep 1
start hlr     osmo-hlr -c "$C/osmo-hlr.cfg" -l "$RUN/hlr.db"
start mgw-msc osmo-mgw -c "$C/osmo-mgw-msc.cfg"
start mgw-bsc osmo-mgw -c "$C/osmo-mgw-bsc.cfg"
sleep 1
start msc OSMO_MSC_SS7_PROTO=ipa "$PREFIX/bin/osmo-msc" -c "$RUN/osmo-msc.cfg"
sleep 2
start bsc     osmo-bsc -c "$C/osmo-bsc.cfg"
sleep 2
start bts     osmo-bts-virtual -c "$C/osmo-bts-virtual.cfg"
start bts2    osmo-bts-virtual -c "$C/osmo-bts-virtual-2.cfg"
sleep 3
for p in stp hlr mgw-msc mgw-bsc msc bsc bts bts2; do
  if ! kill -0 "$(cat "$RUN/$p.pid")" 2>/dev/null; then echo "$p did not start; see $RUN/$p.log"; tail -20 "$RUN/$p.log"; exit 1; fi
done
echo "virtual GSM core up (logs in $RUN). SMPP: $PUBLIC_IP:2775 system_id sotp password sotp"
