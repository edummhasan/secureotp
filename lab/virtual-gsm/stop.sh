#!/usr/bin/env bash
# Stops everything start-core.sh and start-phone.sh started.
RUN="${RUN:-/tmp/vgsm}"
for f in "$RUN"/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; rm -f "$f"; done
echo stopped
