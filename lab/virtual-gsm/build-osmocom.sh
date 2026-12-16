#!/usr/bin/env bash
# Installs the virtual GSM network on Ubuntu 24.04 (native, WSL2, or inside the Docker image):
#   - Osmocom packages from Ubuntu: osmo-stp, osmo-hlr, osmo-mgw, osmo-bsc, osmo-bts-virtual
#   - osmo-msc 1.9.0 built from source with the lab patch (IPA transport instead of SCTP, SGs optional,
#     alphanumeric sender IDs)
#   - OsmocomBB virtphy + mobile (the virtual phone) built from source with the lab patch (raw TPDU in and out)
# Everything goes under $PREFIX (default /opt/osmocom). Needs sudo for apt. About 5 minutes.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PREFIX="${PREFIX:-/opt/osmocom}"
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
OSMO_MSC_TAG=1.9.0
OSMOCOM_BB_COMMIT=e25fb14f6d1f6283a4f9747faf095c5073c40461   # last commit that builds against Ubuntu 24.04's libosmocore 1.7

$SUDO apt-get update -q
$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
  osmo-stp osmo-hlr osmo-mgw osmo-bsc osmo-bts \
  git ca-certificates build-essential autoconf automake libtool pkg-config \
  libosmocore-dev libosmo-sigtran-dev libosmo-sccp-dev libosmo-mgcp-client-dev libosmo-gsup-client-dev \
  libosmo-netif-dev libosmo-abis-dev libsmpp34-dev libsqlite3-dev libtalloc-dev libgnutls28-dev libsctp-dev \
  iproute2 netcat-openbsd

SRC="$PREFIX/src"
mkdir -p "$SRC"

# osmo-msc
if [ ! -x "$PREFIX/bin/osmo-msc" ]; then
  rm -rf "$SRC/osmo-msc"
  git clone -q --depth 1 -b "$OSMO_MSC_TAG" https://github.com/osmocom/osmo-msc.git "$SRC/osmo-msc"
  cd "$SRC/osmo-msc"
  git apply "$HERE/patches/osmo-msc-1.9.0-lab.patch"
  echo "$OSMO_MSC_TAG" > .tarball-version
  autoreconf -fi >/dev/null
  ./configure -q --prefix="$PREFIX" --enable-smpp
  make -j"$(nproc)" >/dev/null
  mkdir -p "$PREFIX/bin"
  cp src/osmo-msc/osmo-msc "$PREFIX/bin/"
fi

# OsmocomBB virtual phone
if [ ! -x "$PREFIX/bin/mobile" ]; then
  rm -rf "$SRC/osmocom-bb"
  git clone -q https://github.com/osmocom/osmocom-bb.git "$SRC/osmocom-bb"
  cd "$SRC/osmocom-bb"
  git checkout -q "$OSMOCOM_BB_COMMIT"
  git apply "$HERE/patches/osmocom-bb-lab.patch"
  for d in src/host/virt_phy src/host/layer23; do
    (cd "$d" && autoreconf -fi >/dev/null && ./configure -q && make -j"$(nproc)" >/dev/null)
  done
  cp src/host/virt_phy/src/virtphy src/host/layer23/src/mobile/mobile "$PREFIX/bin/"
fi
echo "virtual GSM network installed in $PREFIX/bin"
