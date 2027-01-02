# SPDX-License-Identifier: Apache-2.0
# measurement 0527: atomos built and tested on one ordinary machine --
# 8 CPUs (taskset 0-7, CARGO_BUILD_JOBS=8), 16 GiB (a scope's MemoryMax,
# no swap), a fresh clone, an empty target, an empty CI history.
# Run in the block's checkout as bash -c "$(cat measure.sh)" measure <part>,
# a cache of its own (XDG_CACHE_HOME), so the sysroot is built as on a new
# machine; part loop (setup, cold check, cold test build, stage 1, the crate's loop,
# the first answer), stage2 (the same and stage 2), s2 (stage 2 alone after
# the cold test build and an edit) or fa (the first answer alone, likewise).
set -u
part=$1
slot=$(id -un)
D=/srv/work/slots/$slot/contributorpage-0527-$part
OUT=$D/out
need=150; [ "$part" != loop ] && need=350
avail=$(df --output=avail -B1G /srv/work | tail -1 | tr -d ' ')
printf 'QCI\tdf_avail_gib\t%s\n' "$avail"
[ "$avail" -ge "$need" ] || { printf 'QCI\ttoo_little_space\t%s<%s\n' "$avail" "$need"; exit 75; }
[ -e "$D" ] && rm -rf -- "$D"
mkdir -p "$OUT"
block=$PWD
head=$(git -C "$block" rev-parse HEAD)
printf 'QCI\thead\t%s\n' "$head"
printf 'QCI\thost_cpus\t%s\n' "$(nproc --all)"
printf 'QCI\tcpu_model\t%s\n' "$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -1)"
printf 'QCI\tmem_total_kib\t%s\n' "$(awk '/^MemTotal/{print $2}' /proc/meminfo)"
printf 'QCI\tkernel\t%s\n' "$(uname -r)"
printf 'QCI\tdisk\t%s\n' "$(df -T /srv/work | tail -1)"
printf 'QCI\tuser_controllers\t%s\n' "$(cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.subtree_control 2>&1)"
printf 'QCI\ttime_program\t%s\n' "$(command -v /usr/bin/time || echo missing)"

# busy and stolen jiffies of CPUs 0-7, summed
cpus() { awk '/^cpu[0-7] /{b+=$2+$3+$4+$7+$8; s+=$9} END{print b, s}' /proc/stat; }

# step <name> <limit s> <command...>: run in a scope bound to $MEM (16G
# unless set) with no swap, on CPUs 0-7, in a slice of its own: in
# app.slice the driver would start itself in a scope of atomos-ci.slice
# (atomos_ci::reaper::APART), outside the bound. Recorded: wall, CPU, the
# largest process, the scope's peak, its anonymous peak and its OOM kills
# (sampled every 2 s, as systemd stops a scope whose process the kernel
# killed: OOMPolicy=stop), and what else ran on CPUs 0-7 meanwhile.
step() {
    local name=$1 limit=$2; shift 2
    local w0 w1 l0 l1 rc
    read -r b0 s0 < <(cpus); l0=$(cut -d' ' -f1 /proc/loadavg); w0=$(date +%s.%N)
    OUT=$OUT NAME=$name LIMIT=$limit systemd-run --user --scope --quiet --collect \
        --slice=measure0527.slice -p MemoryMax="${MEM:-16G}" -p MemorySwapMax=0 -- taskset -c 0-7 bash -c '
        cg=/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)
        ( while sleep 2; do echo "$(awk "/^anon /{print \$2}" "$cg/memory.stat") $(awk "/^oom_kill /{print \$2}" "$cg/memory.events") $(cat "$cg/memory.peak")"; done ) > "$OUT/$NAME.anon" 2>/dev/null &
        sampler=$!
        timeout "$LIMIT" /usr/bin/time -f "%e %U %S %M" -o "$OUT/$NAME.time" "$@" > "$OUT/$NAME.log" 2>&1
        rc=$?
        kill "$sampler"
        echo "$rc $(cat "$cg/memory.peak") $(cat "$cg/memory.max") $(awk "/^oom_kill /{print \$2}" "$cg/memory.events")" > "$OUT/$NAME.mem"
        exit "$rc"' step "$@"
    rc=$?
    w1=$(date +%s.%N); read -r b1 s1 < <(cpus); l1=$(cut -d' ' -f1 /proc/loadavg)
    local anon oom; anon=$(awk '{print $1}' "$OUT/$name.anon" 2>/dev/null | sort -n | tail -1)
    oom=$(awk '{print $2}' "$OUT/$name.anon" 2>/dev/null | sort -n | tail -1)
    printf 'QC\t%s\trc=%s\twall=%.1f\ttime=[%s]\tmem=[%s]\tbound=%s\tanon_peak=%s\toom_kills=%s\tcpus07_busy=%.0f\tcpus07_steal=%.0f\tload=%s->%s\n' \
        "$name" "$rc" "$(awk -v a="$w0" -v b="$w1" 'BEGIN{print b-a}')" "$(cat "$OUT/$name.time" 2>/dev/null | tail -1)" \
        "$(cat "$OUT/$name.mem" 2>/dev/null)" "${MEM:-16G}" "${anon:-?}" "${oom:-?}" "$(awk -v a="$b0" -v b="$b1" 'BEGIN{print (b-a)/100}')" \
        "$(awk -v a="$s0" -v b="$s1" 'BEGIN{print (b-a)/100}')" "$l0" "$l1"
    [ "$rc" = 0 ] || { printf '== failed step %s\n' "$name"; tail -n 60 "$OUT/$name.log" | cut -c1-300; tail -n 5 "$OUT/$name.anon"; printf '== end of failed step %s\n' "$name"; }
    return "$rc"
}
size() { # <label>: the target's bytes and files
    printf 'QCSIZE\t%s\t%s\t%s\n' "$1" "$(du -sb "$T/target" 2>/dev/null | cut -f1)" \
        "$(find "$T/target" -type f 2>/dev/null | wc -l)"
}
tailof() { printf '== tail of %s\n' "$1"; tail -n "$2" "$OUT/$1.log" | cut -c1-400; printf '== end of %s\n' "$1"; }

T=$D/tree
step clone 900 git clone --quiet --no-checkout "$block" "$T"
git -C "$T" checkout --quiet -B develop "$head" || exit 1
export CARGO_TARGET_DIR=$T/target CARGO_BUILD_JOBS=8 ATOMOS_CI_HISTORY=$D/history XDG_CACHE_HOME=$D/cache
unset ATOMOS_AFFECTED_BASE ATOMOS_CI_CORES
mkdir -p "$ATOMOS_CI_HISTORY" "$XDG_CACHE_HOME"
cd "$T" || exit 1
# an edit of atomos-yaml's library: the line replaced, so each edit is one line anew
# a string, as clippy's pedantic lints refuse a long number without separators
edit() { sed -i '/^const _CONTRIBUTORPAGE_EDIT: /d' crates/atomos-yaml/src/lib.rs; printf 'const _CONTRIBUTORPAGE_EDIT: &str = "%s";\n' "$(date +%s%N)" >> crates/atomos-yaml/src/lib.rs; }

if [ "$part" = loop ]; then
    step setup 3600 cargo xtask setup; tailof setup 40
    size after-setup
    step setup-again 1800 cargo xtask setup; tailof setup-again 10
    step check-cold 2700 cargo check --workspace --all-targets --locked
    size after-check
    step tests-cold 5400 cargo test --workspace --no-run --locked
    size after-tests
    step stage1-a 1800 cargo xtask ci; tailof stage1-a 40
    step stage1-b 1800 cargo xtask ci; tailof stage1-b 40
    edit
    step loop-check 900 cargo check -p atomos-yaml --locked
    step loop-tests 1800 cargo test -p atomos-yaml --locked
    step first-answer 3600 cargo xtask first-answer; tailof first-answer 60
    edit
    step first-answer-again 3600 cargo xtask first-answer; tailof first-answer-again 30
    size after-loop
elif [ "$part" = fa ]; then
    # the first answer alone, at 32 GiB and with three hours, after the
    # test programs built and an edit: the second run's stopped at its hour
    step setup 3600 cargo xtask setup; tailof setup 20
    step tests-cold 5400 cargo test --workspace --no-run --locked
    size after-tests
    edit
    MEM=32G step first-answer-32g 10800 cargo xtask first-answer; tailof first-answer-32g 40
    size after-first-answer
elif [ "$part" = s2 ] || [ "$part" = s2b ]; then
    # stage 2 alone, after the test programs built and an edit: a third run
    # beside the second, whose first answer took the step's time
    step setup 3600 cargo xtask setup; tailof setup 20
    step tests-cold 5400 cargo test --workspace --no-run --locked
    size after-tests
    edit
    MEM=32G step stage2 14400 cargo xtask ci --tier feature; tailof stage2 120
    size after-stage2
    printf 'QCSIZE\tdirs\t%s\n' "$(du -sb "$T"/target/* 2>/dev/null | sort -rn | head -8 | tr '\n' ' ')"
else
    step setup 3600 cargo xtask setup; tailof setup 20
    size after-setup
    step tests-cold 5400 cargo test --workspace --no-run --locked
    size after-tests
    step stage1 1800 cargo xtask ci; tailof stage1 25
    edit
    step loop-check 900 cargo check -p atomos-yaml --locked
    step loop-tests 1800 cargo test -p atomos-yaml --locked
    step first-answer 3600 cargo xtask first-answer; fa=$?; tailof first-answer 40
    if [ "$fa" != 0 ] && [ "$fa" != 2 ]; then
        MEM=32G step first-answer-32g 3600 cargo xtask first-answer; tailof first-answer-32g 40
        stage2_mem=32G
    else
        stage2_mem=16G
    fi
    size after-first-answer
    MEM=$stage2_mem step stage2 14400 cargo xtask ci --tier feature; tailof stage2 120
    size after-stage2
    printf 'QCSIZE\tdirs\t%s\n' "$(du -sb "$T"/target/* 2>/dev/null | sort -rn | head -8 | tr '\n' ' ')"
fi
git -C "$T" checkout --quiet -- crates/atomos-yaml/src/lib.rs
printf 'QCI\tdf_avail_gib_end\t%s\n' "$(df --output=avail -B1G /srv/work | tail -1 | tr -d ' ')"
cd / && rm -rf -- "$T"
printf 'QCI\tremoved\t%s\t%s; the logs kept in %s\n' "$T" "$([ -e "$T" ] && echo still-there || echo gone)" "$OUT"
printf 'QCI\tend\t%s\n' "$part"
