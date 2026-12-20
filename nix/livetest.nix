# Live acceptance test of the fTPM TA on the board (test/live/client.c):
# `nix run .#livetest [TA file]` loads the TA (default: ta-livetest) through
# a temporary tee-supplicant whose REE FS storage and TA directory live in
# a scratch directory under /run, runs the client and cleans up. Needs sudo
# (invoked by the script) and no other tee-supplicant running.
#
# Use it only with the REE FS live-test TA. A NOR-backed TA must not be
# loaded this way while the official Radxa 1.3.2+ bootloader3 occupies
# 0x600000 of the SPI NOR: the TA's secure storage would write there.
{ lib, stdenv, writeShellApplication, optee-client, coreutils, gnugrep, procps
, ta }:

let
  uuid = "bc50d971-d4c9-42c4-82cb-343fb7f37896";
  client = stdenv.mkDerivation {
    name = "ftpm-livetest-client";
    src = lib.fileset.toSource {
      root = ../.;
      fileset = ../test/live/client.c;
    };
    buildInputs = [ optee-client ];
    buildPhase = ''
      runHook preBuild
      $CC -std=gnu11 -O2 -Wall -Wextra -Werror test/live/client.c -lteec \
        -o ftpm-livetest-client
      runHook postBuild
    '';
    installPhase = ''
      install -Dm755 ftpm-livetest-client $out/bin/ftpm-livetest-client
    '';
  };
in
writeShellApplication {
  name = "ftpm-livetest";
  runtimeInputs = [ coreutils gnugrep procps ];
  text = ''
    # Usage: ftpm-livetest [--revoke] [TA file]
    clientArgs=()
    if [[ ''${1:-} == --revoke ]]; then
      clientArgs=(--revoke)
      shift
    fi
    ta=''${1:-${ta}/${uuid}.ta}
    if pgrep -x tee-supplicant >/dev/null; then
      echo "a tee-supplicant is already running" >&2
      exit 2
    fi
    work=$(sudo mktemp -d /run/ftpm-livetest.XXXXXX)
    pid=
    # shellcheck disable=SC2329 # invoked by the EXIT trap
    cleanup() {
      if [[ -n $pid ]]; then
        sudo kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
      fi
      sudo rm -rf "$work"
    }
    trap cleanup EXIT
    sudo mkdir -p "$work/ta" "$work/fs"
    sudo install -m 0444 "$ta" "$work/ta/${uuid}.ta"
    echo "TA: $ta"
    since=$(date '+%Y-%m-%d %H:%M:%S')
    sudo ${optee-client}/bin/tee-supplicant -f "$work/fs" -l "$work/ta" &
    pid=$!
    sleep 1
    status=0
    sudo ${client}/bin/ftpm-livetest-client "''${clientArgs[@]}" || status=$?
    echo "kernel TEE messages:"
    if command -v journalctl >/dev/null; then
      journalctl -k --since "$since" --no-pager -o cat |
        grep -iE 'optee|tee:|ftpm' || echo '(none)'
    fi
    exit "$status"
  '';
}
