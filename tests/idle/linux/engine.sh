#!/bin/bash
# idle benchmark for the Linux engine; see PERF_LOG.md for the method.
#
#   sudo tests/idle/linux/engine.sh target/release/iris-engine [SECONDS] [PROCS] [FDS]
#
# runs the engine with --console inside private network, PID and mount
# namespaces, so its nftables table, NFQUEUE binding and /proc walk touch
# nothing outside, next to a desktop-like load (load.py). prints the engine's
# CPU over the window, per thread, and its memory at the end. needs root,
# unshare (util-linux), python3 and nft. set PROBE to a command to run
# against the engine ($E) just before the window, e.g. an strace attach.
set -euo pipefail
BIN=$(realpath "$1"); SECS=${2:-60}; NPROC=${3:-250}; FDS=${4:-40}
DIR=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cp "$(command -v nft)" "$WORK/nft.real"
export BIN SECS NPROC FDS DIR WORK PROBE="${PROBE:-}"
unshare -n -p -f --mount-proc bash -c '
set -u
# the engine needs its sandbox account and state dirs; keep them in scratch
cp /etc/passwd "$WORK/passwd"; cp /etc/group "$WORK/group"
echo "iris-plugin:x:987:987::/nonexistent:/usr/sbin/nologin" >> "$WORK/passwd"
echo "iris-plugin:x:987:" >> "$WORK/group"
mount --bind "$WORK/passwd" /etc/passwd; mount --bind "$WORK/group" /etc/group
mkdir -p "$WORK/lib" "$WORK/run" /var/lib/iris /run/iris
mount --bind "$WORK/lib" /var/lib/iris; mount --bind "$WORK/run" /run/iris
printf 1000 > /var/lib/iris/desktop.uid; chmod 600 /var/lib/iris/desktop.uid
# kernels without the nft queue expression: queue statements become accept
mount --bind "$DIR/nft-shim" "$(command -v nft)"
mountpoint -q /sys/kernel/tracing || mount -t tracefs nodev /sys/kernel/tracing || true
python3 -I "$DIR/load.py" "$NPROC" "$FDS" & WL=$!
sleep 4
nfds=$(ls /proc/*/fd 2>/dev/null | wc -l)
ntcp=$(cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | grep -vc local_address || true)
nprocs=$(ls -d /proc/[0-9]* | wc -l)
NFT_REAL="$WORK/nft.real" RUST_LOG=${RUST_LOG:-warn} "$BIN" --console >"$WORK/engine.log" 2>&1 & E=$!
sleep 15
[ -n "$PROBE" ] && eval "$PROBE"
read -r -a a < /proc/$E/stat; t0=$((a[13]+a[14]))
declare -A T0; for t in /proc/$E/task/*; do read -r -a b < $t/stat; T0[$t]=$((b[13]+b[14])); done
sleep "$SECS"
read -r -a a < /proc/$E/stat; t1=$((a[13]+a[14]))
for t in /proc/$E/task/*; do
  read -r -a b < $t/stat
  echo "  thread $(cat $t/comm): $((b[13]+b[14]-${T0[$t]:-0})) ticks in window"
done
rss=$(awk "/^VmRSS/{print \$2}" /proc/$E/status); pss=$(awk "/^Pss:/{print \$2}" /proc/$E/smaps_rollup)
echo "procs=$nprocs fds~$nfds tcp_sockets=$ntcp cpu_ticks=$((t1-t0)) over ${SECS}s" \
  "(=$(( (t1-t0)*1000/SECS/100 )) ms cpu/s) rss_kb=$rss pss_kb=$pss"
kill $E; sleep 1; kill -9 $E 2>/dev/null || true; kill $WL || true; sleep 1
grep -i error "$WORK/engine.log" | tail -3 || true
'
