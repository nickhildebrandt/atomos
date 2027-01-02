# SPDX-License-Identifier: Apache-2.0
set -uo pipefail
[ "$(hostname)" = atomos-build20 ] || { echo "not the VM holding the data: $(hostname)"; exit 3; }
S=${TMPDIR:-/tmp}/deltaupdates; W=$(git rev-parse --show-toplevel); L=$S/labtarget/release/deltalab
log() { echo "[$(date +%T)] $*"; }
log "host $(hostname) load $(cut -d' ' -f1-3 /proc/loadavg)"
cd $W; cp Cargo.lock lab-deltaupdates/Cargo.lock
CARGO_TARGET_DIR=$S/labtarget timeout 1800 nice -n 19 cargo build --release --manifest-path lab-deltaupdates/Cargo.toml > $S/out/lab-build.log 2>&1 || { grep -E -A8 "^error" $S/out/lab-build.log | head -60; exit 1; }
log "lab rebuilt"
P="v1-1209:v2-1212a v2-1212a:v3-1212b v3-1212b:v4-1213 v1-1209:v3-1212b v2-1212a:v4-1213 v1-1209:v4-1213 N0:N1 N0:N2 N3:N0 N4:N0"
for p in $P; do o=${p%%:*}; n=${p##*:}
  timeout 3000 nice -n 19 $L pair $S/cat/$o $S/cat/$n /dev/null /dev/null $o..$n $S/trees/$n runs-only; done
for a in 16384 65536; do for p in $P; do o=${p%%:*}; n=${p##*:}
  timeout 3000 nice -n 19 taskset -c 0-11 $L apply $S/cat/$o $S/cat/$n $S/slot $o..$n 3 $a; done; done
log "done; load $(cut -d' ' -f1-3 /proc/loadavg)"
