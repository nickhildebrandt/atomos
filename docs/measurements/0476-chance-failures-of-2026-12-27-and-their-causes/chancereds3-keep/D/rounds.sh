# SPDX-License-Identifier: Apache-2.0
# Strand D's rounds (measurement 0367's method): $1 = label, $2 = rounds,
# $3 = "load" or "alone", $4 = "cov" or "plain"; the tests below.
set -u
label=$1 rounds=$2 load=$3 kind=$4
base=$CARGO_TARGET_DIR
OUT=$base/chD/$label-$kind-$load
rm -rf -- "$OUT"; mkdir -p "$OUT/prof"
echo "== $(date -u +%FT%TZ) $(hostname) nproc $(nproc) label $label kind $kind load $load rounds $rounds"
if [ "$label" = before ]; then
  for f in crates/atomos-console-host/tests/service.rs crates/atomos-desktop-testkit/tests/conformance.rs \
           crates/atomos-login/tests/daemon.rs crates/atomos-login/tests/common/mod.rs crates/atomos-login/src/server.rs; do
    git show HEAD:"$f" > "$f" || exit 7
  done
  python3 - <<'PY' || exit 7
import sys
p='crates/atomos-compositor/tests/prompt_exhausted.rs'
s=open(p).read()
a='    let before = getrlimit(Resource::Nofile).expect("the limit");\n'
assert a in s
s=s.replace(a,a+'''    let snap = |tag: &str| -> String {
        let mut v: Vec<String> = std::fs::read_dir("/proc/self/fd").unwrap().filter_map(|e| e.ok())
            .map(|e| format!("{}->{}", e.file_name().to_string_lossy(), std::fs::read_link(e.path()).map(|p| p.display().to_string()).unwrap_or_default())).collect();
        v.sort_by_key(|x| x.split("->").next().unwrap().parse::<u32>().unwrap_or(0));
        let t: Vec<String> = std::fs::read_dir("/proc/self/task").unwrap().filter_map(|e| e.ok())
            .map(|e| std::fs::read_to_string(e.path().join("comm")).unwrap_or_default().trim().to_owned()).collect();
        format!("{tag}: fds {v:?} threads {t:?}")
    };
    let s1 = snap("before");
''',1)
b='    setrlimit(Resource::Nofile, before).expect("restored");\n    assert_eq!(\n        world.session.take_said(),'
assert b in s
s=s.replace(b,'''    setrlimit(Resource::Nofile, before).expect("restored");
    let s2 = snap("after");
    let said_now = world.session.take_said();
    if said_now.is_empty() { panic!("DIAG\\n{s1}\\n{s2}"); }
    assert_eq!(
        said_now,''',1)
open(p,'w').write(s)
print("patched")

PY
fi
if [ "$kind" = cov ]; then
  export CARGO_TARGET_DIR=$base/chDcov
  eval "$(cargo llvm-cov show-env --export-prefix)" || exit 9
  export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
fi
build() { # crate target -> executable path
  cargo test --locked -p "$1" --test "$2" --no-run --message-format=json 2>"$OUT/build-$2.err" \
    | grep -o '"executable":"[^"]*"' | sed 's/"executable":"//;s/"$//' | tail -1
}
CH=$(build atomos-console-host service) || exit 8
LG=$(build atomos-login daemon) || exit 8
PE=$(build atomos-compositor prompt_exhausted) || exit 8
CF=$(build atomos-desktop-testkit conformance) || exit 8
for b in "$CH" "$LG" "$PE" "$CF"; do [ -x "$b" ] || { echo "no program: $b"; cat "$OUT"/build-*.err | tail -30; exit 8; }; done
export LLVM_PROFILE_FILE="$OUT/prof/%p-%m%c.profraw"
pids=()
if [ "$load" = load ]; then
  for i in $(seq $(( $(nproc) * 3 ))); do timeout 3600 yes > /dev/null & pids+=($!); done
fi
run() { # name program test parallel
  local name=$1 bin=$2 test=$3 par=${PAR:-$4} n=$5
  [ "$n" = 0 ] && return
  mkdir -p "$OUT/$name"
  local t0=$(date +%s)
  seq "$n" | xargs -P "$par" -I{} sh -c '"$0" --exact "$1" >"$2/run.{}" 2>&1; echo "exit {} $?" >>"$2/exits"' \
    "$bin" "$test" "$OUT/$name"
  local bad=$(grep -vc ' 0$' "$OUT/$name/exits")
  local passed=$(grep -l "1 passed" "$OUT/$name"/run.* 2>/dev/null | wc -l)
  echo "$name: rounds $n failed-exits $bad runs-saying-1-passed $passed seconds $(( $(date +%s) - t0 )) loadavg $(cat /proc/loadavg)"
  for f in $(grep -v ' 0$' "$OUT/$name/exits" | head -3 | awk '{print $2}'); do echo "--- $name run.$f"; tail -25 "$OUT/$name/run.$f"; done
  echo "$name: profiles written $(find "$OUT/prof" -name '*.profraw' | wc -l)"
  rm -rf -- "$OUT/prof"; mkdir -p "$OUT/prof"
}
run console "$CH" the_service_ends_when_idle_and_refuses_a_name_another_holds 64 "${R_CONSOLE:-$rounds}"
run login "$LG" an_idle_connection_is_kept_and_one_silent_under_way_is_closed 64 "${R_LOGIN:-$rounds}"
run prompt "$PE" a_question_whose_end_cannot_be_received_is_refused_alone 64 "${R_PROMPT:-$rounds}"
if [ "${R_CONSOLE_ALL:-0}" != 0 ]; then
  mkdir -p "$OUT/console-all"
  seq "$R_CONSOLE_ALL" | xargs -P 16 -I{} sh -c '"$0" >"$1/run.{}" 2>&1; echo "exit {} $?" >>"$1/exits"' "$CH" "$OUT/console-all"
  echo "console-all (the whole target, 33 tests a run): rounds $R_CONSOLE_ALL failed-exits $(grep -vc ' 0$' "$OUT/console-all/exits") runs-saying-all-passed $(grep -l "test result: ok\." "$OUT/console-all"/run.* | wc -l) the-idle-test-failed-in $(grep -l "^    the_service_ends_when_idle_and_refuses_a_name_another_holds" "$OUT/console-all"/run.* | wc -l) loadavg $(cat /proc/loadavg)"
  for f in $(grep -v ' 0$' "$OUT/console-all/exits" | head -3 | awk '{print $2}'); do echo "--- console-all run.$f"; grep -A6 "^---- " "$OUT/console-all/run.$f" | head -30; done
fi
if [ "${R_HOLE:-0}" != 0 ]; then
  mkdir -p "$OUT/prompt-hole"
  seq "$R_HOLE" | xargs -P 16 -I{} sh -c '"$0" --exact "$1" >"$2/run.{}" 2>&1 50</dev/null; echo "exit {} $?" >>"$2/exits"' \
    "$PE" a_question_whose_end_cannot_be_received_is_refused_alone "$OUT/prompt-hole"
  echo "prompt-hole (a descriptor at 50 inherited): rounds $R_HOLE failed-exits $(grep -vc ' 0$' "$OUT/prompt-hole/exits") runs-saying-1-passed $(grep -l "1 passed" "$OUT/prompt-hole"/run.* | wc -l)"
fi
if [ "${R_COLD:-0}" != 0 ]; then
  mkdir -p "$OUT/prompt-cold"; t0=$(date +%s)
  seq "$R_COLD" | xargs -P 64 -I{} sh -c 'mkdir -p "$2/cache.{}"; XDG_CACHE_HOME="$2/cache.{}" "$0" --exact "$1" >"$2/run.{}" 2>&1; echo "exit {} $?" >>"$2/exits"' \
    "$PE" a_question_whose_end_cannot_be_received_is_refused_alone "$OUT/prompt-cold"
  echo "prompt-cold: rounds $R_COLD failed-exits $(grep -vc ' 0$' "$OUT/prompt-cold/exits") runs-saying-1-passed $(grep -l "1 passed" "$OUT/prompt-cold"/run.* | wc -l) seconds $(( $(date +%s) - t0 )) loadavg $(cat /proc/loadavg)"
  for f in $(grep -v ' 0$' "$OUT/prompt-cold/exits" | head -3 | awk '{print $2}'); do echo "--- prompt-cold run.$f"; tail -12 "$OUT/prompt-cold/run.$f"; done
  echo "cache files of run 1:"; find "$OUT/prompt-cold/cache.1" -type f | head -5
fi
run menu "$CF" a_context_menu_a_list_holds_is_said_cut_and_an_empty_one_as_empty 32 "${R_MENU:-$rounds}"
for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done
wait
echo "== done $(date -u +%FT%TZ)"
