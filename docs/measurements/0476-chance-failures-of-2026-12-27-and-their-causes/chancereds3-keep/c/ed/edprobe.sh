# SPDX-License-Identifier: Apache-2.0
set -u
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname) nproc=$(nproc) load=$(cut -d' ' -f1-3 /proc/loadavg)"
W=$PWD/target/c-tip; rm -rf "$W/src" "$W/out" "$W/prof"; mkdir -p "$W/src" "$W/out"
git archive 8e9f68344f1 | tar -x -C "$W/src" || { echo NO_ARCHIVE; exit 3; }
cd "$W/src"
base64 -d > /tmp/c-probe.patch <<'B64'
ZGlmZiAtcnUgeC9jcmF0ZXMvYXRvbW9zLXRleHQtZWRpdG9yL3Rlc3RzL3dpbmRvdy9yZXN0b3JpbmcucnMgeS9jcmF0ZXMvYXRvbW9zLXRleHQtZWRpdG9yL3Rlc3RzL3dpbmRvdy9yZXN0b3JpbmcucnMKLS0tIGEvY3JhdGVzL2F0b21vcy10ZXh0LWVkaXRvci90ZXN0cy93aW5kb3cvcmVzdG9yaW5nLnJzCTIwMjYtMTItMjggMDI6MzI6NDQuNDIwNTA5NDA1ICswMTAwCisrKyBiL2NyYXRlcy9hdG9tb3MtdGV4dC1lZGl0b3IvdGVzdHMvd2luZG93L3Jlc3RvcmluZy5ycwkyMDI2LTEyLTI4IDAyOjUzOjQzLjY1NzU3MTQwNSArMDEwMApAQCAtMTcxOSw3ICsxNzE5LDMzIEBACiAgICAgYXNzZXJ0X2VxISh0ZXh0X29mKCZwbGFpbiksICJmbiBtYWluKCkge31cbi8vIGNhZlx1e2U5fSIpOwogICAgIGFzc2VydF9lcSEocGxhaW4ubGFuZ3VhZ2VfY2hvaWNlKCksIFNvbWUoTGFuZ3VhZ2U6OlBsYWluKSk7CiAgICAgYXNzZXJ0IShwbGFpbi5sYW5ndWFnZSgpLmlzX25vbmUoKSk7CisgICAgbGV0IHByb2JlID0gc3RkOjplbnY6OmN1cnJlbnRfZXhlKCkKKyAgICAgICAgLm9rKCkKKyAgICAgICAgLmFuZF90aGVuKHxleGV8IHN0ZDo6ZnM6OnJlYWRfdG9fc3RyaW5nKGV4ZS53aXRoX2ZpbGVfbmFtZSgiYy1wcm9iZSIpKS5vaygpKQorICAgICAgICAudW53cmFwX29yX2RlZmF1bHQoKTsKKyAgICBsZXQgd2Vha19sYXJnZSA9IGxhcmdlLmRvd25ncmFkZSgpOworICAgIGxldCB3ZWFrX3BsYWluID0gcGxhaW4uZG93bmdyYWRlKCk7CisgICAgbGV0IHdlYWtfd2luZG93ID0gd2luZG93LmRvd25ncmFkZSgpOworICAgIGlmIHByb2JlLmNvbnRhaW5zKCJub2xhbmciKSB7CisgICAgICAgIGxhcmdlLnNldF9sYW5ndWFnZShOb25lKTsKKyAgICAgICAgcGxhaW4uc2V0X2xhbmd1YWdlKE5vbmUpOworICAgIH0KKyAgICBpZiBwcm9iZS5jb250YWlucygiZHJvcCIpIHsKKyAgICAgICAgZHJvcChsYXJnZSk7CisgICAgICAgIGRyb3AocGxhaW4pOworICAgIH0KKyAgICBpZiBwcm9iZS5jb250YWlucygiYWxsIikgeworICAgICAgICBkcm9wKHdpbmRvdyk7CisgICAgfQorICAgIGxldCBiZWdhbiA9IHN0ZDo6dGltZTo6SW5zdGFudDo6bm93KCk7CiAgICAgc2Vzc2lvbl9lbmRlZCgmd2luZG93cyk7CisgICAgZXByaW50bG4hKAorICAgICAgICAiQy1QUk9CRSBwcm9iZT17cHJvYmV9IGRyYWluZWRfaW49ezo/fSB3aW5kb3dfYWxpdmU9e30gbGFyZ2VfYWxpdmU9e30gcGxhaW5fYWxpdmU9e30iLAorICAgICAgICBiZWdhbi5lbGFwc2VkKCksCisgICAgICAgIHdlYWtfd2luZG93LnVwZ3JhZGUoKS5pc19zb21lKCksCisgICAgICAgIHdlYWtfbGFyZ2UudXBncmFkZSgpLmlzX3NvbWUoKSwKKyAgICAgICAgd2Vha19wbGFpbi51cGdyYWRlKCkuaXNfc29tZSgpCisgICAgKTsKIH0KIAogLy8vIEEgZHJhZnQgdGhlIHNlc3Npb24ncyBmdWxsIGxpc3QgY2Fubm90IHRha2Uga2VlcHMgaXRzIHBhZ2U6IHRoZSBqb3VybmFsCg==
B64
patch -p1 < /tmp/c-probe.patch || { echo NO_PATCH; exit 3; }
N=a_file_opened_in_an_encoding_is_read_as_any_file_is
pick='import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="window": print(m["executable"])'
( export CARGO_TARGET_DIR=$W/target; nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/out/build-plain.err" | python3 -c "$pick" | tail -1 > "$W/out/bin-plain" )
( export CARGO_TARGET_DIR=$W/target-cov; eval "$(cargo llvm-cov show-env --export-prefix 2>/dev/null)"; export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
  nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/out/build-cov.err" | python3 -c "$pick" | tail -1 > "$W/out/bin-cov" )
for mode in plain cov; do B=$(cat "$W/out/bin-$mode"); echo "bin-$mode=$B"; [ -x "$B" ] || { tail -20 "$W/out/build-$mode.err"; exit 3; }; done
mkdir -p "$W/prof"; export LLVM_PROFILE_FILE="$W/prof/%p-%m%c.profraw"
run() { # mode probe tag
  printf %s "$2" > "$(dirname "$(cat $W/out/bin-$1)")/c-probe"; timeout 300 nice -n 10 "$(cat $W/out/bin-$1)" "$N" > "$W/out/$3.txt" 2>&1; e=$?
  echo "$3 mode=$1 probe=$2 exit=$e $(grep -m1 'C-PROBE' $W/out/$3.txt) $(grep -m1 -o 'test result: [a-zA-Z]*\. [0-9]* passed' $W/out/$3.txt) $(grep -m1 "drain's bound" $W/out/$3.txt | cut -c1-60)"; }
echo "== idle, one at a time, load $(cut -d' ' -f1-3 /proc/loadavg)"
for mode in plain cov; do for p in keep dropall; do for i in 1 2 3; do run $mode $p idle-$mode-$p-$i; done; done; done
yespids=(); for i in $(seq $(( $(nproc) * 3 ))); do timeout 1800 nice -n 10 yes > /dev/null & yespids+=($!); done
sleep 10
echo "== loaded with $(( $(nproc) * 3 )) yes at nice 10, 8 at once, load $(cut -d' ' -f1-3 /proc/loadavg)"
for mode in plain cov; do for p in keep dropall; do
  pids=(); for i in $(seq 8); do run $mode $p load-$mode-$p-$i & pids+=($!); done; wait "${pids[@]}"
  echo "   load now $(cut -d' ' -f1-3 /proc/loadavg)"
done; done
kill "${yespids[@]}"
echo "profiles=$(find "$W/prof" -name '*.profraw' | wc -l)"
echo PROBE_DONE
