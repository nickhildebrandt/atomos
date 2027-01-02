# SPDX-License-Identifier: Apache-2.0
set -u
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname) nproc=$(nproc) load=$(cut -d' ' -f1-3 /proc/loadavg)"
git diff --stat | tail -1
W=$PWD/target/c-ed; rm -rf "$W/measure"; mkdir -p "$W/measure"
pick='import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="window": print(m["executable"])'
nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/measure/build.err" | python3 -c "$pick" | tail -1 > "$W/measure/bin"
B=$(cat "$W/measure/bin"); echo "bin=$B"; [ -x "$B" ] || exit 3
grep -m1 -E "^\[profile.test\]|^\[profile.dev\]" -A4 Cargo.toml | head -6
for i in 1 2 3; do
  echo "== round $i, load before $(cut -d' ' -f1-3 /proc/loadavg)"
  env ATOMOS_MEASURE_0202=source:10,prose:10 timeout 1200 "$B" --ignored --exact the_large_file_thresholds_are_measured > "$W/measure/run.$i" 2>&1; echo "exit=$?"
  grep -E "^0202 |test result|panicked" "$W/measure/run.$i" | cut -c1-700
  echo "   load after $(cut -d' ' -f1-3 /proc/loadavg)"
done
echo MEASURE_DONE
