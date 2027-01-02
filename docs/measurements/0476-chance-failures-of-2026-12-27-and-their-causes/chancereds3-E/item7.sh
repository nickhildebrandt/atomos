#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Strand E, item 7: roles.rs's properties 200 times alone, 200 under the
# flakes row 2's conditions, 200 under coverage; with the named case.
set -u
OUT=$PWD/target/e-item7; rm -rf "$OUT"; mkdir -p "$OUT/prof"
echo "host $(hostname) loadavg $(cat /proc/loadavg) nproc $(nproc)"
bin=$(cargo test --locked -p atomos-config --test roles --no-run --message-format=json 2>"$OUT/build.err" | sed -n 's/.*"executable":"\([^"]*roles-[^"]*\)".*/\1/p' | tail -1)
[ -x "$bin" ] || { tail -30 "$OUT/build.err"; exit 1; }
echo "binary $bin"
"$bin" a_role_may_be_named_null_where_its_name_is_written_as_text --exact 2>&1 | tail -3
runs() { # $1 label, rest: env prefix
  label=$1; shift
  seq 200 | xargs -P 16 -I{} sh -c '"$@" >"'"$OUT"'/'"$label"'.{}" 2>&1 || echo "FAIL {}"' sh "$@" > "$OUT/$label.fails"
  passed=$(grep -l "test result: ok. 11 passed" "$OUT/$label".[0-9]* | wc -l)
  echo "$label: $(wc -l < "$OUT/$label.fails") failed, $passed of 200 said 'test result: ok. 11 passed'; loadavg $(cat /proc/loadavg)"
  head -3 "$OUT/$label.fails"
}
runs alone "$bin"
runs row2 env TZ=Pacific/Kiritimati sh -c 'umask 002; exec "$0" --test-threads=1' "$bin"
echo "== coverage build"
eval "$(cargo llvm-cov show-env --export-prefix)"
export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="${__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS:-} -C llvm-args=-runtime-counter-relocation"
cbin=$(cargo test --locked -p atomos-config --test roles --no-run --message-format=json 2>"$OUT/cbuild.err" | sed -n 's/.*"executable":"\([^"]*roles-[^"]*\)".*/\1/p' | tail -1)
[ -x "$cbin" ] || { tail -30 "$OUT/cbuild.err"; exit 1; }
echo "coverage binary $cbin"
runs coverage env LLVM_PROFILE_FILE="$OUT/prof/%p-%m.profraw" "$cbin"
