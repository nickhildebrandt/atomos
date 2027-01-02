# SPDX-License-Identifier: Apache-2.0
set -u
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname) nproc=$(nproc) load=$(cut -d' ' -f1-3 /proc/loadavg)"
W=$PWD/target/c-ed; rm -rf "$W/hold"; mkdir -p "$W/hold"
N=a_file_opened_in_an_encoding_is_read_as_any_file_is
pick='import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="window": print(m["executable"])'
nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/hold/build.err" | python3 -c "$pick" | tail -1 > "$W/hold/bin"
B=$(cat "$W/hold/bin"); echo "bin=$B"; [ -x "$B" ] || { grep -E "^error|-->" "$W/hold/build.err" | head -20; exit 3; }
echo "== idle, load $(cut -d' ' -f1-3 /proc/loadavg)"
for i in 1 2; do timeout 300 nice -n 10 "$B" "$N" > "$W/hold/idle.$i" 2>&1; echo "idle $i exit=$?"; grep -E "C-PROBE|panicked at|test result" "$W/hold/idle.$i" | cut -c1-200; done
yespids=(); for i in $(seq $(( $(nproc) * 3 ))); do timeout 1200 nice -n 10 yes > /dev/null & yespids+=($!); done
sleep 10
echo "== loaded with $(( $(nproc) * 3 )) yes at nice 10, 8 at once, load $(cut -d' ' -f1-3 /proc/loadavg)"
pids=(); for i in $(seq 8); do timeout 400 nice -n 10 "$B" "$N" > "$W/hold/load.$i" 2>&1 & pids+=($!); done; wait "${pids[@]}"
for i in $(seq 8); do echo "load $i:"; grep -E "C-PROBE|panicked at|test result" "$W/hold/load.$i" | sed -n '1,3p;$p' | cut -c1-200; grep "C-PROBE end" "$W/hold/load.$i" | cut -c1-200; done
kill "${yespids[@]}"
echo HOLD_DONE
