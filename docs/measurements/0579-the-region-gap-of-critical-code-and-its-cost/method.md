# 0579 -- the method: the scripts as they ran

The record is [0579](../0579-the-region-gap-of-critical-code-and-its-cost.md).
Five scripts made it: one run on the build VM, one that reads its
export, one that marks the tree's test lines, and two on the
coordinator's workstation over what came back. Each is given here
whole, as it ran.

## The run on the build VM

`measure3.sh` was handed to `vm-run.sh` with `reduce.py`'s text put in
place of each `@REDUCE@` line (`measure-full.sh`: `measure3.sh` so
substituted), from a user unit of its own, by a wrapper whose one
command was:

```bash
script=$(cat measure-full.sh)
VM_RUN_TIMEOUT=21000 vm-run.sh <worktree> -- bash -c "$script" > regiongap-measure.log 2>&1
```

It ran on `atomos-build5` from 06:15 UTC, was stopped at 07:13 in the
search for the foreign profiles' programs, whose first form took
`readelf --wide`'s line wrong (every program read as without a build ID),
before any profile was moved, and ran again from 07:15 to 07:42, when it
found the measurement standing (`resume 1`) and went on from the
settling. Its marked lines (`RGMARK ...`) are the record's timings and
counts. The scratch example it writes, `regiongap_marking.rs`, is the
judge's marking of test lines: it is written into the block on the VM
after the stage and removed there.

```bash
set -u
R=$PWD
D=$R/target/regiongap-data
build=$R/target/llvm-cov-continuous/deeper-than-a-socket-s-address-holds-deeper-than-a-socket-s-address-holds
run=$build/measured
resume=0
if [ -f "$D/settle.log" ] && [ -f "$run/files" ] && grep -q "a test failed while coverage was measured" "$D/stage.log" 2>/dev/null; then resume=1; else rm -rf -- "$D"; mkdir -p -- "$D"; fi
say() { printf '%s %s\n' "RG""MARK" "$*"; }
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }
say "host $(hostname) cpus $(nproc) mem_gib $(free -g | awk '/^Mem/ {print $2}') kernel $(uname -r)"
say "cpu $(lscpu | sed -n 's/^Model name: *//p' | head -1)"
say "head $(git rev-parse HEAD) status_lines $(git status --short | wc -l)"
say "rustc $(rustc -V) | cargo $(cargo -V) | $(cargo llvm-cov --version)"
say "start $(date -Is)"
if [ "$resume" -eq 0 ]; then
if ! cargo xtask sysroot check >/dev/null 2>&1; then
    t=$(now); timeout 7200 nice -n 19 cargo --locked xtask sysroot lay >"$D/sysroot.log" 2>&1; say "sysroot_lay rc=$? seconds=$(since "$t")"
fi
t=$(now)
timeout 12600 nice -n 19 cargo --locked xtask ci coverage >"$D/stage.log" 2>&1
rc=$?
say "stage rc=$rc seconds=$(since "$t")"
tail -n 80 "$D/stage.log"
gen="^$(printf '%s' "$build" | sed 's/[][\.^$*+?(){}|]/\\&/g')/"
# Where a test failed, the stage stops after its measurement; the steps it
# then leaves are run here as it runs them: the feature-gated tests, the settling.
if grep -q "a test failed while coverage was measured" "$D/stage.log"; then
    failed=$(ls -t -- "$R"/target/coverage-failed-*.log | head -n 1)
    grep -E "^---- " "$failed" | sort -u | while IFS= read -r l; do say "failed_test $l"; done
    props=$(sed -n '/^property_tests() {/,/^}/p' ci/legacy.sh | sed '1d;$d')
    names=$(REPO_ROOT=$R bash -c "$props")
    skips=()
    while IFS= read -r n; do [ -n "$n" ] && skips+=(--skip "$n"); done <<<"$names"
    say "property_skips $(( ${#skips[@]} / 2 ))"
    listing=$(cargo xtask suites feature-gated)
    say "feature_units $(grep -c . <<<"$listing")"
    t=$(now)
    (
        export CARGO_TARGET_DIR="$build"
        eval "$(cargo llvm-cov show-env --export-prefix)"
        export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
        while IFS=$'\t' read -r -a words; do
            [ ${#words[@]} -ge 3 ] || continue
            export LLVM_PROFILE_FILE="$run/building/atomos-%p-%m%c.profraw"
            if ! nice -n 19 cargo test -p "${words[0]}" --features "${words[1]}" "${words[@]:2}" --no-run --message-format=json-render-diagnostics >"$run/messages-feature.json" 2>>"$D/features.log"; then
                say "feature_build_failed ${words[*]}"; continue
            fi
            count=$(find "$run/debug" -mindepth 1 -maxdepth 1 | wc -l)
            python3 -I -c 'import json,sys
for line in open(sys.argv[1]):
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("executable"): print(m["executable"])' "$run/messages-feature.json" | sort -u >"$run/linked-feature"
            while IFS= read -r program; do
                printf '%s\n' "$program" >>"$run/programs"
                file=$(stat -L -c '%d:%i' -- "$program")
                grep -qxF -- "$file" "$run/files" 2>/dev/null && continue
                printf '%s\n' "$file" >>"$run/files"
                count=$((count + 1))
                mkdir -- "$run/debug/$count" && ln -- "$(realpath -- "$program")" "$run/debug/$count/"
            done <"$run/linked-feature"
            export LLVM_PROFILE_FILE="$run/atomos-%p-%m%c.profraw"
            timeout 3600 nice -n 19 cargo test -p "${words[0]}" --features "${words[1]}" "${words[@]:2}" -- "${skips[@]}" >>"$D/features.log" 2>&1
            say "feature ${words[*]} rc=$?"
        done <<<"$listing"
    )
    say "features seconds=$(since "$t")"
    : >"$D/settle.log"
fi
fi
say "resume $resume"
# The settling, and where profiles name no program of the run, which
# programs wrote them: their binary IDs against every program the target holds.
gen="^$(printf '%s' "$build" | sed 's/[][\.^$*+?(){}|]/\\&/g')/"
t=$(now); nice -n 19 cargo xtask conservation "$run" >"$D/settle.log" 2>&1; rc=$?; say "settle rc=$rc seconds=$(since "$t")"; tail -n 3 "$D/settle.log"
if [ "$rc" -ne 0 ] && grep -q "name no program of the run" "$D/settle.log"; then
    PD=$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata
    for f in "$run"/debug/*/*; do readelf -n --wide -- "$f" 2>/dev/null | grep -oE 'Build ID: [0-9a-f]+' | cut -d' ' -f3; done | sort -u >"$D/run-ids"
    say "run_programs_with_ids $(wc -l <"$D/run-ids")"
    : >"$D/foreign-signatures"
    for sig in $(find "$run" -maxdepth 1 -name 'atomos-*.profraw' -printf '%f\n' | sed -n 's/^atomos-[0-9]*-\([0-9_]*\)\.profraw$/\1/p' | sort -u); do
        one=$(find "$run" -maxdepth 1 -name "atomos-*-$sig.profraw" -size +1k -printf '%f\n' | head -n 1)
        [ -n "$one" ] || one=$(find "$run" -maxdepth 1 -name "atomos-*-$sig.profraw" -printf '%f\n' | head -n 1)
        ids=$("$PD" show --binary-ids "$run/$one" 2>/dev/null | grep -oE '[0-9a-f]{32,}')
        [ -n "$ids" ] || continue
        known=0
        for id in $ids; do grep -qxF -- "$id" "$D/run-ids" && known=1; done
        [ "$known" -eq 1 ] || printf '%s\t%s\n' "$sig" "$ids" >>"$D/foreign-signatures"
    done
    say "foreign_signatures $(wc -l <"$D/foreign-signatures")"
    find "$R/target" -xdev -type f -perm -u+x -size +4k -not -path "$run/*" -not -path "$R/target/sysroot/*" >"$D/candidates" 2>/dev/null
    say "candidate_programs $(wc -l <"$D/candidates")"
    while IFS= read -r c; do
        id=$(readelf -n --wide -- "$c" 2>/dev/null | grep -oE 'Build ID: [0-9a-f]+' | cut -d' ' -f3)
        [ -n "$id" ] && printf '%s\t%s\n' "$id" "$c"
    done <"$D/candidates" >"$D/candidate-ids"
    while IFS=$'\t' read -r sig ids; do
        for id in $ids; do
            grep -F -- "$id" "$D/candidate-ids" | head -n 3 | while IFS=$'\t' read -r _ c; do say "foreign $sig $id $c"; done
        done
        find "$run" -maxdepth 1 -name "atomos-*-$sig.profraw" -printf '%f %s %TT\n' | while IFS= read -r l; do say "foreign_profile $l"; done
    done <"$D/foreign-signatures"
    if [ "$(wc -l <"$D/run-ids")" -lt 100 ] || [ "$(wc -l <"$D/foreign-signatures")" -gt 20 ]; then say "foreign_guard refused: run ids $(wc -l <"$D/run-ids"), foreign signatures $(wc -l <"$D/foreign-signatures")"; exit 3; fi
    mkdir -p -- "$run.foreign"
    while IFS=$'\t' read -r sig ids; do
        find "$run" -maxdepth 1 -name "atomos-*-$sig.profraw" -exec mv -t "$run.foreign/" -- {} +
    done <"$D/foreign-signatures"
    say "moved_aside $(find "$run.foreign" -maxdepth 1 -name '*.profraw' | wc -l)"
    t=$(now); nice -n 19 cargo xtask conservation "$run" >"$D/settle2.log" 2>&1; say "settle2 rc=$? seconds=$(since "$t")"; tail -n 8 "$D/settle2.log"
fi
say "run_dir $(du -sh "$run" | cut -f1) profiles $(find "$run" -maxdepth 1 -name '*.profraw' | wc -l) programs $(find "$run/debug" -mindepth 2 -maxdepth 2 -type f | wc -l)"
for round in 1 2; do
    t=$(now); CARGO_LLVM_COV_TARGET_DIR=$run CARGO_LLVM_COV_BUILD_DIR=$run nice -n 19 cargo llvm-cov report --lcov --ignore-filename-regex "$gen" --output-path "$D/lcov.info" 2>>"$D/report.log"
    say "report_lcov round=$round rc=$? seconds=$(since "$t") bytes $(stat -c %s "$D/lcov.info")"
    t=$(now); CARGO_LLVM_COV_TARGET_DIR=$run CARGO_LLVM_COV_BUILD_DIR=$run nice -n 19 cargo llvm-cov report --json --ignore-filename-regex "$gen" --output-path "$D/export.json" 2>>"$D/report.log"
    say "report_json round=$round rc=$? seconds=$(since "$t") bytes $(stat -c %s "$D/export.json")"
done
t=$(now); nice -n 19 python3 -I - "$D/export.json" "$R" "$D/regions.tsv" "$D/files.tsv" <<'PYEOF'
@REDUCE@
PYEOF
say "reduce rc=$? seconds=$(since "$t")"
mkdir -p -- crates/atomos-ci/examples
cat >crates/atomos-ci/examples/regiongap_marking.rs <<'RSEOF'
// SPDX-License-Identifier: Apache-2.0
// Scratch of the lane regiongap, never committed: each measured file's
// test lines as the coverage judge marks them (atomos_ci::coverage::measured).
use std::error::Error;
use std::io::Write;

use atomos_conformance::coverage::{Marking, PLACES, TestLines};

fn main() -> Result<(), Box<dyn Error>> {
    let root = std::env::current_dir()?;
    let tree = atomos_ci::repository::working(&root, PLACES)?;
    let marking = Marking::of(&tree);
    let listed = std::process::Command::new("git")
        .args(["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "crates/"])
        .output()?;
    let mut out = std::io::stdout().lock();
    for name in listed.stdout.split(|byte| *byte == 0) {
        let path = String::from_utf8(name.to_vec())?;
        if !path.ends_with(".rs") || !atomos_ci::coverage::is_measured(&path) {
            continue;
        }
        let Some(bytes) = tree.file(&path) else {
            continue;
        };
        match marking.test_lines(&path, bytes) {
            Ok(TestLines::File) => writeln!(out, "{path}\tfile\t")?,
            Ok(TestLines::Lines(lines)) => {
                let joined: Vec<String> = lines.iter().map(ToString::to_string).collect();
                writeln!(out, "{path}\tlines\t{}", joined.join(","))?;
            }
            Err(why) => writeln!(out, "{path}\tunread\t{why}")?,
        }
    }
    Ok(())
}
RSEOF
t=$(now); timeout 3600 nice -n 19 cargo run --locked --quiet --profile tooling -p atomos-ci --example regiongap_marking >"$D/marking.tsv" 2>"$D/marking.log"
say "marking rc=$? seconds=$(since "$t") files $(wc -l <"$D/marking.tsv")"
rm -f -- crates/atomos-ci/examples/regiongap_marking.rs; rmdir -- crates/atomos-ci/examples
tail -n 5 "$D/marking.log"
# The sample: three critical crates measured alone in the stage's own mode.
S=$build/sample
rm -rf -- "$S"; mkdir -p -- "$S/debug"
t=$(now)
(
    export CARGO_TARGET_DIR="$build"
    eval "$(cargo llvm-cov show-env --export-prefix)"
    export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
    export LLVM_PROFILE_FILE="$S/building/atomos-%p-%m%c.profraw"
    nice -n 19 cargo test --locked -p atomos-append -p atomos-cbor -p atomos-revocation --tests --no-run --message-format=json-render-diagnostics >"$S/messages.json" || exit 11
    python3 -I -c 'import json,sys
for line in open(sys.argv[1]):
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("executable"): print(m["executable"])' "$S/messages.json" | sort -u >"$S/programs"
    n=0
    while IFS= read -r p; do n=$((n + 1)); mkdir -- "$S/debug/$n" && ln -- "$(realpath -- "$p")" "$S/debug/$n/" || exit 12; done <"$S/programs"
    export LLVM_PROFILE_FILE="$S/atomos-%p-%m%c.profraw"
    timeout 3600 nice -n 19 cargo test --locked -p atomos-append -p atomos-cbor -p atomos-revocation --tests >"$D/sample-tests.log" 2>&1 || exit 13
)
say "sample_run rc=$? seconds=$(since "$t") programs $(wc -l <"$S/programs")"
nice -n 19 cargo xtask conservation "$S" >"$D/sample-settle.log" 2>&1; say "sample_settle rc=$?"
t=$(now); CARGO_LLVM_COV_TARGET_DIR=$S CARGO_LLVM_COV_BUILD_DIR=$S nice -n 19 cargo llvm-cov report --json --ignore-filename-regex "$gen" --output-path "$D/sample.json" 2>>"$D/report.log"
say "sample_json rc=$? seconds=$(since "$t") bytes $(stat -c %s "$D/sample.json")"
nice -n 19 python3 -I - "$D/sample.json" "$R" "$D/sample-regions.tsv" "$D/sample-files.tsv" <<'PYEOF'
@REDUCE@
PYEOF
say "sample_reduce rc=$?"
tail -n 20 "$D/report.log"
cd "$D" || exit 1
t=$(now); nice -n 19 zstd -q -T0 -12 -f export.json -o export.json.zst; say "zstd rc=$? seconds=$(since "$t")"
nice -n 19 zstd -q -T0 -12 -f sample.json -o sample.json.zst
for f in lcov.info regions.tsv files.tsv sample-regions.tsv sample-files.tsv marking.tsv stage.log sample-tests.log; do nice -n 19 gzip -9 -f -k "$f"; done
chmod a+rx "$R/target" "$D" 2>/dev/null; chmod a+r "$D"/* 2>/dev/null
sha256sum export.json export.json.zst sample.json sample.json.zst lcov.info regions.tsv.gz files.tsv.gz sample-regions.tsv.gz marking.tsv.gz | sed "s/^/$(printf '%s' "RG""MARK") sha256 /"
ls -l "$D" | sed "s/^/$(printf '%s' "RG""MARK") ls /"
say "data_dir $D"
say "end $(date -Is)"
```

## The export read: `reduce.py`

Every code region (kind 0) of every function record, once by its file
and span, its highest count over the records, the number of records and
a function's name where none ran it; and llvm-cov's own summary of each
file beside it.

```python
# Scratch of the lane regiongap: an llvm-cov JSON export reduced to its code
# regions, each counted once by its source span across a function's instances.
import collections, json, sys
export, root, out_regions, out_files = sys.argv[1:5]
with open(export, encoding="utf-8") as f:
    data = json.load(f)
d = data["data"][0]
prefix = root.rstrip("/") + "/"
BIG = 1 << 63
spans = {}
kinds = collections.Counter()
below = 0
records = 0
for fn in d["functions"]:
    records += 1
    names = fn["filenames"]
    for r in fn["regions"]:
        kinds[r[7]] += 1
        if r[7] != 0:
            continue
        path = names[r[5]]
        if not path.startswith(prefix):
            continue
        path = path[len(prefix):]
        c = r[4]
        if c >= BIG:
            below += 1
            c = 0
        key = (path, r[0], r[1], r[2], r[3])
        e = spans.get(key)
        if e is None:
            spans[key] = [c, 1, fn["name"]]
        else:
            e[1] += 1
            if c > e[0]:
                e[0] = c
with open(out_regions, "w", encoding="utf-8") as out:
    for key in sorted(spans):
        c, n, name = spans[key]
        out.write("%s\t%d\t%d\t%d\t%d\t%d\t%d\t%s\n" % (key + (c, n, name if c == 0 else "-")))
with open(out_files, "w", encoding="utf-8") as out:
    for f in d["files"]:
        path = f["filename"]
        if not path.startswith(prefix):
            continue
        s = f["summary"]
        out.write("%s\t%d\t%d\t%d\t%d\t%d\t%d\n" % (path[len(prefix):], s["regions"]["count"], s["regions"]["covered"],
                  s["lines"]["count"], s["lines"]["covered"], s["functions"]["count"], s["functions"]["covered"]))
t = d["totals"]
print("REDUCED records=%d unique_code_spans=%d region_kinds=%s below_zero=%d totals_regions=%s totals_lines=%s"
      % (records, len(spans), dict(sorted(kinds.items())), below, json.dumps(t["regions"]), json.dumps(t["lines"])))
```

## The levels: `levels.py`

The table of `docs/specification/README.md`, each file at the level of the
longest path that holds it.

```python
# Scratch of the lane regiongap: the levels table of docs/specification/README.md,
# each file at the level of the longest path that holds it.
import re
def read(readme):
    rows = {}
    on = False
    for line in open(readme, encoding="utf-8"):
        if line.startswith("| Path | Level |"):
            on = True
            continue
        if not on:
            continue
        if not line.startswith("|"):
            if rows:
                break
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells[0].startswith("---"):
            continue
        rows[cells[0]] = cells[1]
    return rows
def level(rows, path):
    best = None
    for p, lv in rows.items():
        if path == p or (p.endswith("/") and path.startswith(p)):
            if best is None or len(p) > len(best[0]):
                best = (p, lv)
    return best
```

## The analysis: `analyse.py`

Run as `python3 -I analyse.py <data> <tree> <out>` with Python 3.13.5
and binutils' `c++filt` (which demangles Rust's names), `<data>` the
files the run brought back, `<tree>` the worktree at `d2e9486d5de`. It
writes `per-file.tsv` (beside this file, its critical rows),
`critical-beyond-lines.tsv`, `critical-all-lines-unrun.tsv`,
`beyond-lines-all-levels.tsv`, `drawn.tsv`, `cost.txt` and
`result.json`. Its `READ` table is the record's table of the 20 drawn:
each one's minutes and its kind of work.

```python
# Scratch of the lane regiongap: the region gap by level, from the reduced export.
import collections, gzip, json, os, random, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import levels as lv
data, tree, out = sys.argv[1:4]
os.makedirs(out, exist_ok=True)
def opened(name):
    p = os.path.join(data, name)
    return gzip.open(p, "rt", encoding="utf-8") if p.endswith(".gz") else open(p, encoding="utf-8")
rows = lv.read(os.path.join(tree, "docs/specification/README.md"))
# The judge's marking: measured files and their test lines.
marking = {}
for line in opened("marking.tsv.gz"):
    path, kind, rest = line.rstrip("\n").split("\t", 2)
    marking[path] = ("file", None) if kind == "file" else (kind, set(int(x) for x in rest.split(",") if x) if kind == "lines" else set())
unread = [p for p, (k, _) in marking.items() if k == "unread"]
# lcov: lines and counts, summed over records of a file.
root = None
da = collections.defaultdict(dict)
cur = None
for line in opened("lcov.info.gz"):
    if line.startswith("SF:"):
        cur = line[3:].strip()
    elif line.startswith("DA:") and cur:
        n, c = line[3:].strip().split(",")[:2]
        n, c = int(n), int(c)
        if c >= 1 << 63: c = 0
        d = da[cur]; d[n] = d.get(n, 0) + c
    elif line.startswith("end_of_record"):
        cur = None
def rel(p):
    i = p.find("/crates/")
    return p[i + 1:] if i >= 0 else p
da = {rel(p): d for p, d in da.items()}
def level(path):
    b = lv.level(rows, path)
    return b[1] if b else "unlevelled"
def is_test_line(path, n):
    k, s = marking[path]
    return k == "file" or (k == "lines" and n in s)
source_cache = {}
def source(path):
    if path not in source_cache:
        with open(os.path.join(tree, path), encoding="utf-8", errors="replace") as f:
            source_cache[path] = f.read().split("\n")
    return source_cache[path]
def text_of(path, l1, c1, l2, c2):
    s = source(path)
    if l1 == l2:
        return s[l1 - 1][c1 - 1:c2 - 1]
    return "\n".join([s[l1 - 1][c1 - 1:]] + s[l1:l2 - 1] + [s[l2 - 1][:c2 - 1]])
def before(path, l1, c1, n=400):
    s = source(path)
    parts = s[max(0, l1 - 12):l1 - 1] + [s[l1 - 1][:c1 - 1]]
    t = "\n".join(parts)
    t = re.sub(r"//[^\n]*", "", t)
    return t[-n:].rstrip()
def kind(path, l1, c1, l2, c2):
    t = text_of(path, l1, c1, l2, c2).strip()
    b = before(path, l1, c1)
    b2 = b.rstrip().rstrip("{").rstrip()
    flat = b2.replace("\n", " ")
    last = source(path)[l1 - 1][:c1 - 1]
    if t == "?":
        return "question-mark error"
    if b2.endswith("&&") or b2.endswith("||"):
        return "short-circuit operand"
    if re.search(r"\belse$", b2):
        return "else arm"
    if b2.endswith("=>"):
        return "match arm"
    if b.rstrip().endswith("{") and re.search(r"\b(if|while)\b[^;{}]*$", flat):
        return "if branch"
    if b.rstrip().endswith("{") and re.search(r"\bfor\b[^;{}]*\bin\b[^;{}]*$", flat):
        return "loop body"
    if re.search(r"(^|[(,=\s])(move\s+)?\|[^|]*\|", last) or re.search(r"[(,]\s*(move\s+)?\|\|", last) or re.search(r"\|[^|]*\|\s*(->\s*[^{]+)?$", b2) or re.search(r"(move\s+)?\|\|$", b2):
        return "closure body"
    if re.search(r"\bfn\b[^;{}]*$", flat):
        return "function body"
    return "other"
# The regions, by span.
regions = collections.defaultdict(list)
clamped = []
for line in opened("regions.tsv.gz"):
    f = line.rstrip("\n").split("\t")
    c = int(f[5])
    if c >= (1 << 63) - 1:
        clamped.append(f[:5]); c = 0
    regions[f[0]].append((int(f[1]), int(f[2]), int(f[3]), int(f[4]), c, int(f[6]), f[7]))
summ = {}
for line in opened("files.tsv.gz"):
    f = line.rstrip("\n").split("\t")
    summ[f[0]] = tuple(int(x) for x in f[1:])
measured_files = [p for p in marking if marking[p][0] != "file" and marking[p][0] != "unread"]
per_file = {}
unrun_list = []
for path in sorted(set(measured_files) | set(p for p in regions if p in marking and marking[p][0] != "file")):
    if path not in regions and path not in da:
        continue
    lines = {n: c for n, c in da.get(path, {}).items() if not is_test_line(path, n)}
    rs = [r for r in regions.get(path, []) if not is_test_line(path, r[0])]
    unrun = [r for r in rs if r[4] == 0]
    beyond = []
    nolines = []
    first = sum(1 for r in unrun if lines.get(r[0], 0) > 0)
    judged = sum(1 for r in unrun if lines.get(r[0], 0) > 0 and all(lines[n] > 0 for n in range(r[0], r[2] + 1) if n in lines))
    for r in unrun:
        inside = [lines[n] for n in range(r[0], r[2] + 1) if n in lines]
        if not inside:
            nolines.append(r)
        elif all(c > 0 for c in inside):
            beyond.append(r)
    lines_unrun = sum(1 for c in lines.values() if c == 0)
    per_file[path] = dict(level=level(path), lines=len(lines), lines_unrun=lines_unrun, regions=len(rs), unrun=len(unrun), beyond=len(beyond), nolines=len(nolines),
                          first=first, judged=judged, all_lines=(len(lines) > 0 and lines_unrun == 0), instances=sum(r[5] for r in rs))
    for r in beyond:
        unrun_list.append((path, r))
# Totals by level.
tot = collections.OrderedDict()
for lvname in ("critical", "major", "minor", "unlevelled"):
    fs = [p for p, v in per_file.items() if v["level"] == lvname]
    t = dict(files=len(fs))
    for k in ("lines", "lines_unrun", "regions", "unrun", "beyond", "first", "judged", "nolines", "instances"):
        t[k] = sum(per_file[p][k] for p in fs)
    t["files_all_lines"] = sum(1 for p in fs if per_file[p]["all_lines"])
    t["files_all_lines_with_unrun"] = sum(1 for p in fs if per_file[p]["all_lines"] and per_file[p]["unrun"] > 0)
    t["unrun_in_all_lines_files"] = sum(per_file[p]["unrun"] for p in fs if per_file[p]["all_lines"])
    t["files_with_beyond"] = sum(1 for p in fs if per_file[p]["beyond"] > 0)
    tot[lvname] = t
# Critical rows of the table with no measured file.
crit_rows = [p for p, l in rows.items() if l == "critical" and p.startswith("crates/")]
crit_files_tree = []
for dirpath, dirs, files in os.walk(os.path.join(tree, "crates")):
    for fn in files:
        if fn.endswith(".rs"):
            p = os.path.relpath(os.path.join(dirpath, fn), tree)
            if p in marking and marking[p][0] in ("lines",) and level(p) == "critical":
                crit_files_tree.append(p)
unlinked_crit = sorted(p for p in crit_files_tree if p not in per_file)
kinds_beyond = collections.Counter()
kinds_allline = collections.Counter()
allline_rows = []
for path, r in unrun_list:
    k = kind(path, *r[:4])
    v = per_file[path]
    if v["level"] == "critical":
        kinds_beyond[k] += 1
        if v["all_lines"]:
            kinds_allline[k] += 1
            allline_rows.append((path, r[0], r[1], r[2], r[3], k, text_of(path, *r[:4]).replace("\n", " ")[:60], r[6]))
# Every unrun region in a critical file whose every line is covered (beyond is all of them there; nolines too).
allline_unrun_rows = []
for path, v in per_file.items():
    if v["level"] == "critical" and v["all_lines"]:
        for r in regions.get(path, []):
            if r[4] == 0 and not is_test_line(path, r[0]):
                allline_unrun_rows.append((path, r[0], r[1], r[2], r[3], kind(path, *r[:4]), text_of(path, *r[:4]).replace("\n", " ")[:60], r[6]))
with open(os.path.join(out, "per-file.tsv"), "w") as f:
    f.write("path\tlevel\tlines\tlines_not_run\tregions\tregions_not_run\tnot_run_every_line_of_span_run\tnot_run_first_line_run\tnot_run_held_by_the_judge_rule\tnot_run_without_line_record\tevery_line_run\n")
    for p in sorted(per_file):
        v = per_file[p]
        f.write("%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\n" % (p, v["level"], v["lines"], v["lines_unrun"], v["regions"], v["unrun"], v["beyond"], v["first"], v["judged"], v["nolines"], "yes" if v["all_lines"] else "no"))
with open(os.path.join(out, "critical-all-lines-unrun.tsv"), "w") as f:
    f.write("path\tline\tcolumn\tend_line\tend_column\tkind\ttext\tfunction\n")
    for row in sorted(allline_unrun_rows):
        f.write("\t".join(str(x) for x in row) + "\n")
crit_beyond = sorted((p, r) for p, r in unrun_list if per_file[p]["level"] == "critical")
with open(os.path.join(out, "beyond-lines-all-levels.tsv"), "w") as f:
    f.write("path\tlevel\tline\tcolumn\tend_line\tend_column\tfunction\n")
    for p, r in sorted(unrun_list):
        f.write("%s\t%s\t%d\t%d\t%d\t%d\t%s\n" % (p, per_file[p]["level"], r[0], r[1], r[2], r[3], r[6]))
with open(os.path.join(out, "critical-beyond-lines.tsv"), "w") as f:
    f.write("path\tline\tcolumn\tend_line\tend_column\tkind\ttext\n")
    for p, r in crit_beyond:
        f.write("%s\t%d\t%d\t%d\t%d\t%s\t%s\n" % (p, r[0], r[1], r[2], r[3], kind(p, *r[:4]), text_of(p, *r[:4]).replace("\n", " ")[:80]))
seed = 20261231
drawn = random.Random(seed).sample(crit_beyond, 20)
with open(os.path.join(out, "drawn.tsv"), "w") as f:
    for i, (p, r) in enumerate(drawn, 1):
        f.write("%d\t%s\t%d\t%d\t%d\t%d\t%s\t%s\n" % (i, p, r[0], r[1], r[2], r[3], kind(p, *r[:4]), text_of(p, *r[:4]).replace("\n", " ")[:80]))
# The llvm-cov summary's own region counts, for comparison (test code in).
sum_lv = collections.Counter(); sum_lv_cov = collections.Counter()
for p, s in summ.items():
    if p in per_file:
        sum_lv[per_file[p]["level"]] += s[0]; sum_lv_cov[per_file[p]["level"]] += s[1]
result = dict(totals=tot, kinds_beyond_critical=kinds_beyond, kinds_all_lines_critical=kinds_allline,
              allline_unrun_critical=len(allline_unrun_rows), kinds_allline_unrun=collections.Counter(r[5] for r in allline_unrun_rows),
              unread=unread, unlinked_critical_files=len(unlinked_crit), critical_files_in_tree=len(crit_files_tree),
              summary_regions=sum_lv, summary_covered=sum_lv_cov, seed=seed, population=len(crit_beyond),
              export_files=len(regions), da_files=len(da), clamped=len(clamped))
json.dump(result, open(os.path.join(out, "result.json"), "w"), indent=1, default=dict)
with open(os.path.join(out, "unlinked-critical.txt"), "w") as f:
    f.write("\n".join(unlinked_crit) + "\n")
print(json.dumps(result, indent=1, default=dict))
# The cost, from the 20 drawn read one by one: each one's minutes and its
# kind of work (the record's table), a function's first region at the 20's
# mean, each further one at its kind's marginal minutes; a closure folded
# into the function that holds it (names demangled by c++filt).
import math, statistics, subprocess
READ = [(45, "inject"), (60, "inject"), (60, "inject"), (20, "unreachable"), (30, "unreachable"),
        (30, "inject"), (30, "inject"), (60, "seam"), (15, "input"), (20, "inject"),
        (30, "inject"), (15, "input"), (20, "unreachable"), (15, "input"), (10, "input"),
        (20, "inject"), (45, "inject"), (30, "unreachable"), (60, "inject"), (10, "input")]
FURTHER = {"input": 3, "inject": 10, "seam": 10, "unreachable": 2}
T_19 = 2.093
minutes = [m for m, _ in READ]
mean = statistics.mean(minutes)
half = T_19 * statistics.stdev(minutes) / math.sqrt(len(minutes))
further = statistics.mean(FURTHER[k] for _, k in READ)
mangled = sorted({r[6] for _, r in unrun_list})
said = subprocess.run(["c++filt"], input="\n".join(mangled) + "\n", capture_output=True, text=True, check=True).stdout.split("\n")
demangled = dict(zip(mangled, said))
def folded(name):
    d = re.sub(r"\[[0-9a-f]+\]", "", demangled.get(name, name))
    while True:
        e = re.sub(r"::\{closure#\d+\}$", "", d)
        if e == d:
            return d
        d = e
with open(os.path.join(out, "cost.txt"), "w") as f:
    f.write("minutes mean %.2f sd %.2f interval %.2f to %.2f further %.2f\n" % (mean, statistics.stdev(minutes), mean - half, mean + half, further))
    for lvname in ("critical", "major", "minor"):
        groups = collections.Counter()
        in_closures = 0
        for p, r in unrun_list:
            if per_file[p]["level"] == lvname:
                groups[(p, folded(r[6]))] += 1
                in_closures += "{closure#" in demangled.get(r[6], "")
        n, fns = sum(groups.values()), len(groups)
        days = lambda first: (fns * first + (n - fns) * further) / 480
        f.write("%s regions %d functions %d in-closure-records %d work-days %.1f (%.1f to %.1f) each-alone %.1f (%.1f to %.1f)\n"
                % (lvname, n, fns, in_closures, days(mean), days(mean - half), days(mean + half),
                   n * mean / 480, n * (mean - half) / 480, n * (mean + half) / 480))
```
