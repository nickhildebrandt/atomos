# 0387 -- The slowest test programs of stage 2

**Date:** 2026-12-25
**Question:** Two test programs on `develop` decided the length of their
jobs in stage 2 (archreview-r69, R69-13, from the `affected` logs of 137
stage-2 runs since 2026-12-25 00:00): atomos-conformance's
`the_repository_breaks_none_of_its_rules`, which runs every rule of the
repository on its working tree on one thread (its program 297.5 s at the
median of 40 runs), and atomos-node's
`journal::file::tests::no_entry_is_read_past_its_bound`, a property of
24 cases over entries of up to 64 MiB of fields (past 60 s in 38 of the
logs; its program, atomos-node's 109 library tests, 341.0 s at the
median of 36). Where does each spend its time, and what makes each fast
without weakening what it holds?
**Answer:** The rules' test spent about four fifths of its time in the
rules' own work, spread over all 87 rules, and the rest in reading the
files' syntax trees; that work is syn's code, its visits instantiated in
the crate, and the regular expressions', unoptimised. With
`atomos-conformance`, `syn`, `proc-macro2`, `regex`, `regex-automata`
and `regex-syntax` at `opt-level = 3` in the debug profile the test
takes **55.1 s** of wall time against **218.9 s** (medians of ten runs
each, interleaved, on one build VM), the same findings in the same
order; a cold build of the workspace's tests takes 49 to 82 s longer.
The journal property spent four fifths of each case making its pool of fields anew, the same in
every case; made once a run, it takes **2.3 s** against **7.6 s**,
every case and every bound as before.

---

## Input and hardware

- atomos-build7: Azure Standard_D64ads_v7, AMD EPYC 9V45, 64 vCPU, 251
  GiB of memory, Linux 6.12.122+deb13-cloud-amd64, Debian 13; Rust
  1.101.0, the tree's pin; atomos-build2, of the same size and setup,
  for the runs this record names as its. Gate VMs shared with other
  lanes: their load average stood between 5 and 227 during the runs, as
  the `uptime` lines of each run say, and every comparison below
  interleaves its variants so that the load falls on all alike. A build
  VM's processor counters (`perf stat -e instructions:u`) are not given
  to the guest, so runs are told apart by time alone.
- The tree: `develop` at 46b25c9926, 26,868 files the test reads, 4,919
  of them Rust (79.9 MB); 87 rules. The journal property as of the same
  commit (`crates/atomos-node/src/journal/file.rs`).
- Every program in the `test` profile, which inherits `dev`; each
  variant built into a build directory of its own from the same sources,
  then started directly, one at a time, under `/usr/bin/time -f '%e %U
  %M'` (wall seconds, user seconds, peak resident KiB). A variant's
  levels were given on the command line, one `--config` for each
  package:

```console,ignore
$ CARGO_TARGET_DIR=target/var-all3 cargo test --locked \
    --config profile.dev.package.syn.opt-level=3 \
    --config profile.dev.package.proc-macro2.opt-level=3 \
    --config profile.dev.package.atomos-conformance.opt-level=3 \
    -p atomos-conformance --test repository --no-run --message-format=json
$ CARGO_TARGET_DIR=target/m6-after cargo test --locked -p atomos-node --lib --no-run
$ /usr/bin/time -f '%e %U %M' <the program cargo named> --exact the_repository_breaks_none_of_its_rules
$ /usr/bin/time -f '%e %U %M' <the program cargo named> --exact journal::file::tests::no_entry_is_read_past_its_bound
```

The packages of each variant are named in its row below. The breakdowns
came from instrumentation added for the measurement and taken out after
it, the appendix's patch: in `checked`, each rule's time, and before the
rules every Rust file of the tree lexed and parsed once
(`syntax::lexed`, `syntax::read`) so that the parse's time and the
rules' own were apart; in the property, each case's time to make its
pool, to read its entry, and to select it kept and shipped.

## Where the time goes

The rules' test, unoptimised, one instrumented run, the first of the
session, at a load of about 57 (the uninstrumented runs that followed
took 216 and 264 s as the load rose; the shares are this run's):

| Step | Time |
|---|---|
| The working tree read (26,868 files) | 0.6 s |
| Every Rust file lexed (`syntax::lexed`) | 7.8 s |
| Every Rust file parsed (`syntax::read`: lexed twice more, once for the bounds of `DEEPEST` and `LONGEST` and once by syn, then parsed) | 29.0 s |
| The 87 rules, every file already read | 129.8 s |

No rule dominates: the costliest three were §5d rules 14 and 15 (an
identifier's words, 12.1 s), §5d rule 39 (an error said whole, 7.8 s)
and §13 digests (5.8 s); then §5d rule 32's build record 5.4, §7's unit
verifier 5.1, §5d rule 28 5.0, §6 4.6, §5d rule 7 4.5, §7a rule 17 4.2.
Optimised (syn, proc-macro2, the regular expressions, the crate and the
other packages of the table's sixth row at 3; load about 68): the tree
2.0 s, lexing 2.4 s, parsing 11.1 s, the rules 47.2 s, the costliest §5d
rule 32's build record 2.3 s, §5d rules 14 and 15 2.1 s and §5d rule 33
2.0 s, no rule above 2.3 s.

The journal property, one run of its 24 cases: 11.7 s (load about 57).
Each case made its pool anew in 0.37 to 0.45 s, of which 0.17 to 0.23 s
the object of a byte repeated to `LARGEST` bytes and 0.19 to 0.22 s the
one repeated to `LARGEST` and packed by Zstandard; the reads took 0.003
to 0.056 s each (the entry, the selection kept, the selection shipped),
the largest in the cases whose run of small fields takes the bound
before the selection, which read 64 MiB in both selections. The cases'
sizes did not decide their time; the pool did, the same in every case
but for the file it is laid in (two: compact or wide offsets). Why the
property took past 60 s in stage 2 where it takes about 10 s alone was
not measured: there it runs beside its program's 108 other tests and the
stage's other programs. Where it counted, the change's own stage 2 (on
atomos-build12, 2026-12-25, its `affected` job's log,
`slowesttests-gate-stage2-20261225T135943-2245417`) ran
`tests/repository.rs` in 78.00 s against develop's median of 297.5 s,
and atomos-node's 109 library tests in 21.81 s against develop's median
of 341.0 s, with no test of either past 60 s.

## The variants of the rules' test

The optimisation level of the crate and of its dependencies (seconds of
wall time, the runs of a measurement's rounds separated by `;`; the runs
of one round interleaved with the other rows' of that measurement):

| Optimised at the level | Runs |
|---|---|
| nothing (as on `develop`) | 245, 221; 268, 272; 264, 252 |
| syn and proc-macro2 at 1 | 168, 162 |
| regex, regex-automata, regex-syntax, aho-corasick and memchr at 1 | 233, 225 |
| atomos-conformance at 1 | 252, 205 |
| all of these and pulldown-cmark, unicode-normalization, toml, toml_parser, toml_datetime, serde, serde_core and jiff at 1 | 115, 83 |
| the same at 3 | 65, 63; 64, 68 |
| the dependencies of that row at 3, atomos-conformance at 0 | 178, 114 |
| the dependencies at 3, atomos-conformance at 1 | 101, 109 |
| the dependencies at 3, atomos-conformance at 2 | 86, 54 |
| syn, proc-macro2 and atomos-conformance at 3 | 87, 95; 54, 50, 54, 52 |
| syn, proc-macro2, the five crates of regular expressions and atomos-conformance at 3 | 56, 79; 79, 73, 75 |
| syn, proc-macro2, regex, regex-automata, regex-syntax and atomos-conformance at 3 (the change) | 82, 70; 50, 49, 56, 51 |
| syn, proc-macro2, pulldown-cmark and the others of the fifth row but the regular expressions', and atomos-conformance at 3 | 72, 77 |
| atomos-conformance and the three crates of regular expressions at 3, syn and proc-macro2 at 0 | 119, 136, 122, 127 |
| the same with syn and proc-macro2 at 1 | 58, 57, 58, 95 |
| the same with syn and proc-macro2 at 2 | 59, 50, 51, 69 |

syn and proc-macro2 alone cut a third; the crate alone, nothing; the
crate optimised with them at 3 most of the rest, since the rules' visits
are syn's generic code instantiated in the crate. The three crates of
regular expressions gave a little: the change against the same without
them, four interleaved pairs, 50, 49, 56 and 51 s against 54, 50, 54 and
52 s. syn and proc-macro2 at 1 rather than 3 cost about 7 s of the
test's 50 (the last three rows' four rounds, interleaved with those two)
and save nothing in a cold build (below). pulldown-cmark, TOML, serde,
jiff, aho-corasick and memchr made no difference these runs could tell,
and are left as they are.

The rules run concurrently, each thread with its own syntax trees (the
appendix's scratch code: the rules dealt to threads as each finished
one; the packages of the table's sixth row at 3; wall, processor time,
peak memory):

| Threads | Run 1 | Run 2 |
|---|---|---|
| 1 (as `check` runs them) | 70 s, 66 s, 3.7 GiB | 79 s, 75 s, 3.7 GiB |
| 2 | 37 s, 66 s, 7.2 GiB | 47 s, 86 s, 7.2 GiB |
| 4 | 32 s, 109 s, 13.2 GiB | 33 s, 109 s, 13.4 GiB |
| 8 | 27 s, 161 s, 22.6 GiB | 33 s, 150 s, 22.7 GiB |
| 4, unoptimised | 106 s, 397 s, 12.6 GiB | 117 s, 430 s, 12.9 GiB |

A syntax tree of syn cannot be shared between threads: proc-macro2's
types are neither `Send` nor `Sync`, and a span's line and column are
read from the thread's own map of the files it lexed (its
`span-locations`), so a tree read on one thread names wrong places on
another. Each thread therefore reads every file again, and holds it: a
thread more costs about 3.4 GiB and the parse's processor time.

## Before and after

Ten runs of each, interleaved -- the rules' test before, after, the
journal property before, after -- each program built from the commit's
sources and from the change's into build directories of their own:

| Program | Before: median (least to most) | After: median (least to most) | After over before, each round's pair: median (least to most) |
|---|---|---|---|
| The rules' test, wall | 218.9 s (177.8 to 291.9) | 55.1 s (51.0 to 86.0) | 0.29 (0.21 to 0.35) |
| The rules' test, processor (user) | 215.4 s | 51.4 s | 0.27 |
| The rules' test, peak memory | 3,813 MiB | 3,810 MiB | |
| The journal property, wall | 7.6 s (6.4 to 13.5) | 2.3 s (1.8 to 4.2) | 0.29 (0.25 to 0.38) |
| The journal property, processor (user) | 7.0 s | 1.7 s | 0.23 |
| The journal property, peak memory | 180 MiB | 231 MiB | |

The runs, in their order (load average 17 to 100): the rules' test
before 177.8, 194.0, 291.9, 263.5, 247.7, 229.2, 231.7, 179.2, 179.1,
208.6 s, after 52.4, 68.0, 86.0, 70.8, 51.0, 56.5, 52.3, 51.3, 53.8,
62.5 s; the journal property before 9.3, 10.4, 7.7, 7.2, 6.8, 9.2, 6.4,
7.5, 6.6, 13.5 s, after 2.8, 2.9, 1.9, 2.2, 1.8, 2.3, 2.3, 2.1, 2.5, 4.2
s. The property holds both pools to its program's end, 51 MiB more at
its peak.

On a second build VM, atomos-build2 (the same size; load average 5 to
105), 4 rounds of the rules' test, each round develop's build, the
change and the change with syn and proc-macro2 at 1 (the run was ended
there for the gates): 193.5, 192.1, 180.8, 177.5 s before (median
186.5), 49.6, 56.1, 49.8, 49.1 s after (median 49.7), 57.1, 58.1, 56.5,
59.0 s with syn at 1 (median 57.6).

The whole of atomos-node's library tests, the program the property is
one of 109 tests in, five runs each, interleaved: 9.3 s against 8.3 s of
wall time at the median (7.1 to 10.8 s and 7.1 to 10.9 s), 17.5 s
against 11.0 s of processor time: alone on the VM the program's wall
time is now set by its other tests, and what the change gives the
program is the processor time it frees for the tests beside it.

The rules' findings on a breaker tree -- the working tree with
`crates/atomos-conformance/src/breaker_of_the_measurement.rs`, a file
that names `normalize_idx` and `msg` and has neither a licence header
nor a `//!`, and `docs/breaker-of-the-measurement.md`, a page whose link
points at no file -- were the same before and after, in the same order:
the same 8 findings of six rules -- §5d rule 5, §11 headers, §5d rules
14 and 15 (three), C-DOCS-1, §8 and §7a.10 -- compared byte for byte
with `cmp`, the panicking thread's number taken out.

What the change costs in building (a build VM's runs, one each; wall and
processor seconds):

| Cold build, a build directory of its own each, on atomos-build7 | Before | syn and proc-macro2 at 1, the rest of the change at 3 | The change |
|---|---|---|---|
| Every test program of the workspace (`cargo test --workspace --no-run`) | 86.6 s, 2,319 s | 154.0 s, 2,756 s | 135.7 s, 2,772 s |
| The CI's driver (`cargo build --profile tooling -p atomos-xtask`) | 29.7 s, 235 s | 59.0 s, 304 s | 67.9 s, 338 s |

Each exited 0. The same two before and after on atomos-build2 (load
about 120, their exit status not recorded): 92.0 s, 2,282 s and 173.6 s,
2,594 s; 29.9 s, 237 s and 69.0 s, 331 s. syn's level made no
difference these single runs could tell; the units' own times were not
taken.

## The whole sum of a cold stage 2

Stage 2 builds in three more build directories than `target`: the CI's
driver's (`target/tooling`), the coverage build's (instrumented, its
own directory) and clippy's. Each was built cold before and after on
atomos-build7 (load average 14 to 73; one run each, wall and processor
seconds, each exited 0), and the two programs the change makes faster
in those jobs were run before and after, interleaved: the rules' test as
the coverage build instruments it (three rounds), and the driver's
`cargo xtask ci lint` on the index (three rounds):

| Cold build | Before | After | More |
|---|---|---|---|
| The workspace's tests (`affected`) | 86.6 s, 2,319 s | 135.7 s, 2,772 s | 49.1 s |
| The coverage build (`cargo llvm-cov show-env`, as the stage makes it, then `cargo test --workspace --tests --no-run`) | 76.1 s, 2,356 s | 100.0 s, 2,715 s | 23.9 s |
| Clippy (`cargo clippy --workspace --all-targets --all-features`) | 39.3 s, 501 s | 56.7 s, 658 s | 17.5 s |
| The CI's driver (`--profile tooling -p atomos-xtask`) | 29.7 s, 235 s | 67.9 s, 338 s | 38.2 s |
| In all | | | 128.7 s |

| A run the change makes faster | Before | After | Less (medians) |
|---|---|---|---|
| The rules' test (`affected`; the ten runs above) | 218.9 s | 55.1 s | 163.8 s |
| The rules' test, instrumented (`coverage`) | 249.0, 217.5, 224.0 s | 73.8, 108.5, 72.8 s | 150.2 s |
| `cargo xtask ci lint` (the driver's rules on the index) | 79.5, 67.6, 64.7 s | 65.5, 54.1, 46.1 s | 13.5 s |
| In all | | | 327.5 s |

A stage 2 that builds all four directories cold is about 199 s shorter
in the sum of its jobs' times than before (128.7 s more building,
327.5 s less running), and a warm one about 327 s; in the change's own
stage 2 the rules' test took 78.0 s against develop's median of 297.5 s,
about 220 s less in `affected` alone. A stage 2 whose `affected` job
does not run the rules' test still runs them in `coverage` and `lint`.
The journal property's few seconds are left out of the sum.

## Conclusion

- `atomos-conformance`, `syn`, `proc-macro2`, `regex`, `regex-automata`
  and `regex-syntax` are optimised at level 3 in the debug profile,
  their overflow checks and debug assertions on as a debug build has
  them. The rules' test takes about 29 % (each round's pair 21 to 35 %)
  of its time. The CI's driver, whose `tooling` profile inherits the
  overrides (its build showed syn at `opt-level=3`), runs the rules of
  each stage on the index with them: its lint 54 s against 68 at the
  median of three, for 38 s more in its cold build. A cold stage 2 is
  about 199 s shorter in the sum of its jobs, a warm one about 327 s
  (the whole sum above); the coordinator accepted the driver's change of
  level on that sum (2026-12-25). syn and proc-macro2 are the procedural macros' parser too,
  whose expansion in every crate now runs optimised.
- The rules stay on one thread: `check` is unchanged, its findings the
  same by construction. Threads would cut the test's wall time further
  (two threads 37 to 47 s) only at a second copy of every syntax tree
  per thread -- 3.4 GiB each and the parse's processor time -- in a
  stage that runs many test programs at once, and the optimised test is
  no longer among the longest programs of its job (archreview-r69's
  medians: the text editor's window tests 334.8 s,
  atomos-archive-reader's budgets 240.2 s).
- Not taken: the parse's second lexing (the bounds of `DEEPEST` and
  `LONGEST` lex the file, then syn lexes it again) could be saved by
  handing syn the bounds' tokens, about 2.4 s optimised; it would read a
  file that starts with a shebang line differently from
  `syn::parse_file`, for 4 % of the test.
- The journal property makes its pool once a run for each kind of file
  (`pooled_file`) and copies it for each case: every case, the case
  count and every object of the pool stay -- a field of a few bytes; one
  whose object is `SMALL` bytes in a compact file and one past `SMALL`;
  one whose object is `LARGEST` bytes in a compact file; one packed by
  Zstandard that unpacks to `LARGEST` bytes and one packed by XZ that
  unpacks past `SMALL`; one whose object says it is past `LARGEST`; one
  with no `=`; and a broken one.

## Appendix: the instrumentation

Applied to the tree for the breakdowns and the threads' table, never
committed. `ATOMOS_RULE_TIMES=1` printed the breakdown;
`ATOMOS_RULE_THREADS=<n>` ran the rules on `n` threads.

```diff
diff --git a/crates/atomos-conformance/src/lib.rs b/crates/atomos-conformance/src/lib.rs
index 203b42f7b5..27f61efa95 100644
--- a/crates/atomos-conformance/src/lib.rs
+++ b/crates/atomos-conformance/src/lib.rs
@@ -442,12 +442,66 @@ pub fn check(rules: &[Rule], tree: &Tree) -> Vec<Finding> {
 /// will not give one so large, on the caller's, as deep as that goes.
 fn checked(rules: &[Rule], tree: &Tree, stack: usize) -> Vec<Finding> {
     let all = || {
-        let mut findings: Vec<Finding> =
-            syntax::memoised(|| rules.iter().flat_map(|rule| (rule.check)(tree)).collect());
+        let mut findings: Vec<Finding> = syntax::memoised(|| {
+            if std::env::var_os("ATOMOS_RULE_TIMES").is_some() {
+                let rust: Vec<(&str, &[u8])> = tree.under(&[""]).filter(|(p, _)| syntax::is_rust(p)).collect();
+                let bytes: usize = rust.iter().map(|(_, b)| b.len()).sum();
+                eprintln!("TIME rust-files {} bytes {}", rust.len(), bytes);
+                let t = std::time::Instant::now();
+                for (p, b) in &rust { let _ = syntax::lexed(p, b, "x"); }
+                eprintln!("TIME lex-all {:.3}", t.elapsed().as_secs_f64());
+                let t = std::time::Instant::now();
+                for (p, b) in &rust { let _ = syntax::read(p, b, "x"); }
+                eprintln!("TIME parse-all {:.3}", t.elapsed().as_secs_f64());
+                let t = std::time::Instant::now();
+                for (p, b) in &rust { let _ = syntax::lexed(p, b, "x"); }
+                eprintln!("TIME lex-all-cached {:.3}", t.elapsed().as_secs_f64());
+                let t = std::time::Instant::now();
+                for (p, b) in &rust { let _ = syntax::read(p, b, "x"); }
+                eprintln!("TIME parse-all-cached {:.3}", t.elapsed().as_secs_f64());
+                let t = std::time::Instant::now();
+                let n = tree.under(&[""]).count();
+                eprintln!("TIME under-all {n} {:.6}", t.elapsed().as_secs_f64());
+            }
+            let all = std::time::Instant::now();
+            let found: Vec<Finding> = rules
+                .iter()
+                .flat_map(|rule| {
+                    let t = std::time::Instant::now();
+                    let f = (rule.check)(tree);
+                    if std::env::var_os("ATOMOS_RULE_TIMES").is_some() {
+                        eprintln!("TIME rule {:.3} {} {:?} {}", t.elapsed().as_secs_f64(), rule.paragraph, rule.places, f.len());
+                    }
+                    f
+                })
+                .collect();
+            if std::env::var_os("ATOMOS_RULE_TIMES").is_some() {
+                eprintln!("TIME rules-total {:.3}", all.elapsed().as_secs_f64());
+            }
+            found
+        });
         findings.sort();
         findings.dedup();
         findings
     };
+    let threads: usize = std::env::var("ATOMOS_RULE_THREADS").ok().and_then(|n| n.parse().ok()).unwrap_or(0);
+    if threads > 0 {
+        let next = std::sync::atomic::AtomicUsize::new(0);
+        let work = || syntax::memoised(|| {
+            let mut found = Vec::new();
+            while let Some(rule) = rules.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
+                found.extend((rule.check)(tree));
+            }
+            found
+        });
+        let mut findings: Vec<Finding> = std::thread::scope(|scope| {
+            let workers: Vec<_> = (0..threads).map(|_| std::thread::Builder::new().stack_size(stack).spawn_scoped(scope, &work).unwrap()).collect();
+            workers.into_iter().flat_map(|w| w.join().unwrap()).collect()
+        });
+        findings.sort();
+        findings.dedup();
+        return findings;
+    }
     std::thread::scope(|scope| {
         match std::thread::Builder::new()
             .name("atomos-conformance".to_owned())
diff --git a/crates/atomos-conformance/tests/repository.rs b/crates/atomos-conformance/tests/repository.rs
index 3884cfa074..a713527d34 100644
--- a/crates/atomos-conformance/tests/repository.rs
+++ b/crates/atomos-conformance/tests/repository.rs
@@ -110,6 +110,7 @@ fn read(named: &str, directory: &Path, tree: &mut Tree) {
 /// The working tree, as the index would hold it, breaks no rule of any set.
 #[test]
 fn the_repository_breaks_none_of_its_rules() {
+    let started = std::time::Instant::now();
     let mut tree = Tree::new();
     for entry in ENTRIES {
         let path = Path::new(entry);
@@ -127,6 +128,7 @@ fn the_repository_breaks_none_of_its_rules() {
             tree.insert(name, std::fs::read(path).expect("read"));
         }
     }
+    eprintln!("TIME tree-read {:.3} files {}", started.elapsed().as_secs_f64(), tree.len());
     assert!(tree.len() > 20, "the rules read {} file(s)", tree.len());
     assert!(
         tree.under(&["docs/QUESTIONS.md"]).next().is_some(),
```

```diff
diff --git a/crates/atomos-node/src/journal/file.rs b/crates/atomos-node/src/journal/file.rs
index b8c9d20558..81ee2f752f 100644
--- a/crates/atomos-node/src/journal/file.rs
+++ b/crates/atomos-node/src/journal/file.rs
@@ -1460,11 +1460,16 @@ mod tests {
             let mut bytes = if wide { WIDE } else { ARCHIVED }.to_vec();
             // The header says XZ is among its compressions.
             bytes[12] |= 1;
+            let case = std::time::Instant::now();
             let mut pool = Vec::new();
+            let mut built = Vec::new();
             for which in 0..8 {
+                let t = std::time::Instant::now();
                 let object = pooled(&bytes, which);
                 pool.push(appended(&mut bytes, &object));
+                built.push(format!("{:.3}", t.elapsed().as_secs_f64()));
             }
+            let named_said = format!("{named:?}");
             // Broken: an object in the file's header.
             pool.push(8);
             let mut items = Vec::new();
@@ -1476,9 +1481,18 @@ mod tests {
                 items.splice(at..at, std::iter::repeat_n(pool[1], times));
             }
             naming(&mut bytes, &items);
-            if opened(&bytes).entry(0).is_ok() {
+            let pooled_at = case.elapsed().as_secs_f64();
+            let t = std::time::Instant::now();
+            let ok = opened(&bytes).entry(0).is_ok();
+            let entry_at = t.elapsed().as_secs_f64();
+            eprintln!("JTIME pool {built:?} total-pool {pooled_at:.3} entry {entry_at:.3} items {} flood {flood:?} named {named_said} bytes {}", items.len(), bytes.len());
+            if ok {
+                let t = std::time::Instant::now();
                 let (kept, kept_read) = first_selected(&bytes, false);
+                let k = t.elapsed().as_secs_f64();
+                let t = std::time::Instant::now();
                 let (shipped, read) = first_selected(&bytes, true);
+                eprintln!("JTIME kept {k:.3} shipped {:.3} read {read} kept_read {kept_read} case {:.3}", t.elapsed().as_secs_f64(), case.elapsed().as_secs_f64());
                 let fields = shipped.cost - first_object(&bytes);
                 prop_assert!(read <= fields, "{read} read, {fields} charged");
                 prop_assert!(fields <= ENTRY_LARGEST, "{fields}");
```
