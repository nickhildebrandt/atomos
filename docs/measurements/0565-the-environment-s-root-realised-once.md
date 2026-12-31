# 0565 -- The Debian environment's root realised once, then laid as an overlay's lower layer

**Date:** 2026-12-30
**Question:** What does a plan cost the sandbox before its first step
runs, on a root of the Debian environment's size, once the root is written
once into a standing directory and laid as the read-only lower layer of an
overlay with an upper layer in memory for each plan (buildpath's hand-over
2, item 5; buildpath2's criticism 3), against writing the whole root for
every plan as develop did?
**Answer:** **Once the root stands, a plan costs about 0.06 s where it cost
0.5 to 2.8 s (median 0.98 s); the first plan writes the root once and costs
what every plan cost before (0.6 to 2.2 s).** Six plans on one root took
4.5 to 10.3 s before and 1.1 to 2.5 s after. One later round of fifteen
took 1.4 s, a pause of the shared machine's disk that the rounds before had
too (2.4, 2.6 and 2.8 s), not a write of the root: the standing directory
was not written again (the test `a_tree_laid_again_is_written_once` holds
that by the directory's own file).

## Input

A root of the sandbox tests' shell (`with_a_shell`, `atomos-engine`'s
`tests/sandbox.rs`) and 25,000 files of 20,000 bytes each below
`/usr/share/measured/<n mod 250>/` -- 500 MB in 250 directories, each file's
first eight bytes its number -- a stand-in of the size of a Debian
environment laid with a toolchain's build packages (Debian 13's
`build-essential` with CMake, Meson and Perl lays some 20,000 to 30,000
files and 0.5 to 1 GB; the toolchain's own environment is assembled by
`atomos_engine::grounds` and was not laid for this). One sandbox realised a
plan of one step, `busybox true` in `/build`, six times in a row on that
root, no tree laid besides it. Each round's time is `Sandbox::realise`
end to end: the work directory made, the root (and, after, its overlay)
laid, the step run, the destination read back, the directory taken away.

- **before:** develop at 64adf22ddc5 (`git archive`), its own target
  directory;
- **after:** the block's tree of this change (the working tree, staged),
  its own target directory.

The same instrument laid into both, a test of the sandbox tests' list that
is never in the repository.

## Hardware

atomos-build2, an Azure build VM: 64 processors of an AMD EPYC 9V45,
257,728 MiB of memory (195 GiB of it page cache as the run began), Linux
6.12.122+deb13-amd64, the work directory on XFS over an md RAID
(`/dev/md127`, 74 % full). A shared build machine: other lanes' runs went
on beside it.

## Command lines

Through `vm-run.sh` from the lane's worktree, `VM_RUN_TIMEOUT=10800`:

```bash
set -e
W=$PWD/target/linegrounds-measure
mkdir -p $W
cat > $W/instrument.rs <<'XEOF'
<the instrument below>
XEOF
cat > $W/lay.py <<'XEOF'
<lay.py below>
XEOF
if [ ! -d $W/before ]; then mkdir -p $W/before; git archive 64adf22ddc5 | tar -x -C $W/before; \
  python3 -I $W/lay.py $W/before $W/instrument.rs; fi
mkdir -p $W/after; rsync -a --delete --exclude /target --exclude /.git ./ $W/after/; \
  python3 -I $W/lay.py $W/after $W/instrument.rs
for arm in before after; do (cd $W/$arm && CARGO_TARGET_DIR=$W/target-$arm \
  cargo test --locked --release -p atomos-engine --test sandbox --no-run); done
for pass in 1 2 3; do for arm in before after; do (cd $W/$arm && CARGO_TARGET_DIR=$W/target-$arm \
  cargo test --locked --release -p atomos-engine --test sandbox -- --nocapture "measure realise" \
  2>&1 | grep -E "MEASURED|test result|panicked|error" | sed "s/^/$arm\t$pass\t/"); done; done
```

The instrument, appended to `crates/atomos-engine/tests/sandbox/realise.rs`:

```rust
/// Measurement instrument (linegrounds, item 5), never shipped: one
/// sandbox realises a plan of one step six times on a root of the Debian
/// environment's size, each round timed.
pub(super) fn measured_realise(work: &Path) {
    let number = |name: &str, default: usize| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    let (files, bytes) = (number("MEASURE_FILES", 25_000), number("MEASURE_BYTES", 20_000));
    let mut root = with_a_shell();
    for at in 0..files {
        let mut body = vec![0x5a_u8; bytes];
        body[..8].copy_from_slice(&(at as u64).to_le_bytes());
        root.write(&format!("/usr/share/measured/{}/{at}", at % 250), &body, 0o644)
            .expect("written");
    }
    let sandbox = sandbox_in(work);
    let one = plan(vec![Step::Run {
        directory: "/build".to_owned(),
        command: words(&["busybox", "true"]),
    }]);
    for round in 0..6 {
        let started = std::time::Instant::now();
        sandbox
            .realise(&Realisation {
                recipe: "hello",
                root: &root,
                plan: &one,
                release: None,
                releases: &[],
                certificate: None,
                crates: &[],
                laid: &[],
                jobs: 1,
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        eprintln!(
            "MEASURED\t{files}\t{bytes}\t{round}\t{:.3}",
            started.elapsed().as_secs_f64()
        );
    }
}
```

`lay.py`, which appends it and lists it among the sandbox tests:

```python
import sys, pathlib
tree = pathlib.Path(sys.argv[1]); fn = pathlib.Path(sys.argv[2]).read_text()
r = tree / "crates/atomos-engine/tests/sandbox/realise.rs"
r.write_text(r.read_text() + fn)
s = tree / "crates/atomos-engine/tests/sandbox.rs"
t = s.read_text()
anchor = "        realise::two_releases_of_one_name_are_refused,\n    ),\n"
assert anchor in t
s.write_text(t.replace(anchor, anchor + '    ("measure realise", realise::measured_realise),\n', 1))
```

## Raw numbers

Seconds per round, `MEASURED <files> <bytes> <round> <seconds>`, in the
order they ran:

| pass | arm | round 0 | 1 | 2 | 3 | 4 | 5 | six |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | before | 1.146 | 1.212 | 1.468 | 2.391 | 1.490 | 2.603 | 10.310 |
| 1 | after | 2.189 | 0.080 | 0.065 | 0.072 | 0.045 | 0.079 | 2.530 |
| 2 | before | 0.973 | 2.813 | 0.839 | 0.521 | 0.830 | 1.833 | 7.809 |
| 2 | after | 0.618 | 0.064 | 0.056 | 0.064 | 0.082 | 1.399 | 2.283 |
| 3 | before | 0.517 | 0.475 | 0.983 | 0.853 | 0.891 | 0.783 | 4.502 |
| 3 | after | 0.787 | 0.064 | 0.057 | 0.054 | 0.063 | 0.059 | 1.084 |

Before, eighteen rounds: median 0.978 s, 0.475 to 2.813 s. After, the
first round of each pass: 0.618 to 2.189 s; the fifteen later ones: median
0.064 s, 0.045 to 1.399 s.

## Conclusion

The root is written once for a sandbox and a tree, and a plan after the
first pays its overlay and its step, about 0.06 s, not the root's 500 MB:
the line's cold run, some sixty plans on one environment, writes the
environment once rather than sixty times. The first plan's cost is the
write it always was. What stays in memory is unchanged: the root is still a
`Rootfs` in the engine (the official LLVM unpacked into one among them,
some gigabytes) until a laid tree can stand on disk without one, which the
release handed on as a file (buildspeed-r12's second point) needs as well.
A sandbox that is dropped takes its standing directories with it, so the
gain holds within one run of the line, whose plans share a sandbox.
