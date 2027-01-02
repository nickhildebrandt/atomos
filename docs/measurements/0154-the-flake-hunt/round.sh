#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# round.sh: one round of the hunt -- every binary of $ROOT/hunt-bins.tsv run
# once under the round's conditions, $PAR at a time.
#   ROOT ROUND OUT THREADS(empty: default) TZV UMASKV TMPV PAR CPUS(empty: all)
#   LOAD(none|cpu|io|both) FILTER(optional regex on the binary row)
set -uo pipefail
: "${ROOT:?}" "${ROUND:?}" "${OUT:?}"
THREADS=${THREADS:-} TZV=${TZV:-UTC} UMASKV=${UMASKV:-022} TMPV=${TMPV:-/tmp} PAR=${PAR:-16}
CPUS=${CPUS:-} LOAD=${LOAD:-none} FILTER=${FILTER:-.}
. "$HOME/.cargo/env"
dir="$OUT/$ROUND"
mkdir -p "$dir" "$TMPV"
cargo_bin=$(command -v cargo)
loads=()
start_load() {
    local i
    case "$LOAD" in cpu|both)
        for i in $(seq 1 "$(nproc)"); do nice -n 19 bash -c 'while :; do :; done' & loads+=($!); done ;;
    esac
    case "$LOAD" in io|both)
        for i in 1 2; do
            nice -n 19 bash -c "while :; do dd if=/dev/zero of=$dir/io$i bs=1M count=1024 oflag=direct conv=fsync status=none; rm -f $dir/io$i; done" & loads+=($!)
        done ;;
    esac
}
stop_load() { local p; for p in "${loads[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; rm -f "$dir"/io1 "$dir"/io2; }
trap stop_load EXIT
runone() {
    local exe=$1 root=$2 pkg=$3 target=$4
    local tag="${pkg}__${target//\//_}"
    local log="$dir/$tag.log" t0 rc
    t0=$(date +%s%N)
    (
        cd "$root" || exit 99
        umask "$UMASKV"
        exec env TZ="$TZV" TMPDIR="$TMPV" PROPTEST_CASES=256 CARGO="$cargo_bin" \
            CARGO_MANIFEST_DIR="$root" CARGO_PKG_NAME="$pkg" \
            LD_LIBRARY_PATH="$ROOT/target/debug/deps:$ROOT/target/debug" \
            timeout -k 30 2400 ${CPUS:+taskset -c "$CPUS"} nice -n 19 "$exe" ${THREADS:+--test-threads=$THREADS}
    ) > "$log" 2>&1
    rc=$?
    printf '%s\t%s\t%s\t%d\n' "$tag" "$rc" "$(grep -c '^test .* \.\.\. FAILED$' "$log")" \
        "$(( ($(date +%s%N) - t0) / 1000000000 ))" >> "$dir/summary.tsv"
    # A passing binary's log is kept only as its last lines.
    if [ "$rc" -eq 0 ]; then tail -3 "$log" > "$log.ok"; rm -f "$log"; fi
}
export -f runone
export dir ROOT THREADS TZV UMASKV TMPV CPUS cargo_bin
{
    echo "round $ROUND: threads=${THREADS:-default} TZ=$TZV umask=$UMASKV TMPDIR=$TMPV par=$PAR cpus=${CPUS:-all} load=$LOAD"
    echo "monotonic $(cut -d' ' -f1 /proc/uptime) (uptime as seen), $(date -Is)"
} > "$dir/conditions"
start_load
t0=$(date +%s)
grep -E "$FILTER" "$ROOT/hunt-bins.tsv" | shuf | tr '\t' '\037' \
    | xargs -P "$PAR" -d '\n' -I{} bash -c 'IFS=$'"'"'\037'"'"' read -r a b c d <<< "$1"; runone "$a" "$b" "$c" "$d"' _ {}
echo "took $(( $(date +%s) - t0 )) s" >> "$dir/conditions"
stop_load
trap - EXIT
awk -F'\t' '$2 != 0' "$dir/summary.tsv" > "$dir/failed.tsv"
echo "round $ROUND done: $(wc -l < "$dir/summary.tsv") binaries, $(wc -l < "$dir/failed.tsv") failed"
