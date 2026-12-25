# 0244 -- the Calculator's digit grouping in one pass

**Date:** 2026-12-23
**Question:** What did the Calculator's display cost on GTK's thread for a
long number -- a paste, and a digit typed after it -- while its digit
grouping inserted and removed one separator at a time, each edit moving
the whole text, and what does it cost once the grouping is one reading of
the text and one rewrite (archreview-r31 R31-10)?
**Answer:** The grouping was quadratic and is now linear. **A paste of
65,535 digits took 19.3 to 21.1 ms and takes 0.42 to 0.44 ms** (about 47
times less); **a digit typed after them took 47 to 51 ms and takes 3.5 to
3.6 ms** (about 14 times less), which is within a frame of 16 ms where the
old cost was three frames. At 100,000 digits the old editor took 45 to
52 ms and 108 to 116 ms; the editor now refuses that paste, as an
evaluation refuses the expression, in 0.05 ms. (The fastest of five runs,
the range over three rounds.)

---

## Input and hardware

- **Hardware:** Azure build VM `atomos-build15`: AMD EPYC 9V45, 64 vCPUs,
  Linux 6.12.122 (Debian 13 cloud kernel), shared with other lanes' work:
  load average 64 (one minute) to 101 (five minutes) during the runs. The
  comparison is between the two editors run one after the other, three
  rounds, interleaved.
- **Toolchain:** rustc 1.100.1, the workspace's release profile.
- **Input:** a display that groups digits in threes with a comma (the
  test's `grouping_editor`), a text of `n` digits `1` put in by
  `Editor::replace_text(0..0, ...)` -- the way a paste or a drop reaches
  the model -- and then one digit `1` typed at its end the same way, for
  `n` of 1,000, 10,000, 30,000, 65,535 and 100,000. Five runs of each, a
  new editor each run; the fastest and the median are said.
- **Before:** develop d338ac3132's `crates/atomos-calculator-model/src/editor/`
  (the same five files as 7f8c2a9a2b's: `reformat_separators` calling
  `insert_text` and `delete_range` per separator). **After:** the lane
  quietfailures' editor (`Buffer::rewrite` of the separators' splices, and
  the bound of `editor::bound`).

## Command lines

The harness is the ignored test `a_long_paste_and_a_digit_typed_after_it`
of `crates/atomos-calculator-model/tests/editor.rs`, run in each tree as:

```
cargo test --release --locked -p atomos-calculator-model --test editor \
    -- --ignored --nocapture --test-threads 1 a_long_paste_and_a_digit_typed_after_it
```

The tree before is the tree after with develop's five files of
`src/editor/` over it and `src/editor/bound.rs` removed, built into a
target directory of its own. The runs of this record were one command
through `vm-run.sh <worktree> -- bash -c '...'`, in the worktree's copy on
the VM, these lines in full:

```
set -eu
BEFORE=/srv/work/blocks/atomos-quietfailures-0244-before
E=crates/atomos-calculator-model/src/editor
TEST="--release --locked -p atomos-calculator-model --test editor"
RUN="-- --ignored --nocapture --test-threads 1 a_long_paste_and_a_digit_typed_after_it"
mkdir -p /srv/work/blocks/atomos-quietfailures-0244-before
rsync -a --delete --exclude /target --exclude /.git ./ /srv/work/blocks/atomos-quietfailures-0244-before/
for file in buffer edit format insert mod; do git show "d338ac3132cc:$E/$file.rs" > "$BEFORE/$E/$file.rs"; done
rm /srv/work/blocks/atomos-quietfailures-0244-before/crates/atomos-calculator-model/src/editor/bound.rs
uname -r; nproc; rustc --version; grep -m1 "model name" /proc/cpuinfo
(cd "$BEFORE" && CARGO_TARGET_DIR="$BEFORE/target" cargo test $TEST --no-run)
cargo test $TEST --no-run
for round in 1 2 3; do
  echo "== before $round, load $(cut -d" " -f1-3 /proc/loadavg)"
  (cd "$BEFORE" && CARGO_TARGET_DIR="$BEFORE/target" cargo test $TEST $RUN 2>&1 | grep -v "^ *Finished\|^ *Running")
  echo "== after $round, load $(cut -d" " -f1-3 /proc/loadavg)"
  cargo test $TEST $RUN 2>&1 | grep -v "^ *Finished\|^ *Running"
done
rm -r /srv/work/blocks/atomos-quietfailures-0244-before
```

## Raw numbers

Milliseconds; "display" is the characters the display holds after the
digit typed (`1` where the paste was refused).

| Run | n | paste fastest | paste median | digit fastest | digit median | display |
|---|---:|---:|---:|---:|---:|---:|
| before 1 | 1,000 | 0.010 | 0.011 | 0.052 | 0.054 | 1,334 |
| before 1 | 10,000 | 0.330 | 0.383 | 1.364 | 1.620 | 13,334 |
| before 1 | 30,000 | 4.261 | 4.338 | 10.465 | 10.674 | 40,001 |
| before 1 | 65,535 | 21.111 | 21.420 | 50.873 | 52.899 | 87,381 |
| before 1 | 100,000 | 52.441 | 56.568 | 116.476 | 133.192 | 133,334 |
| after 1 | 1,000 | 0.013 | 0.013 | 0.066 | 0.072 | 1,334 |
| after 1 | 10,000 | 0.073 | 0.115 | 0.663 | 0.846 | 13,334 |
| after 1 | 30,000 | 0.274 | 0.354 | 2.221 | 2.456 | 40,001 |
| after 1 | 65,535 | 0.436 | 0.443 | 3.607 | 4.778 | 87,381 |
| after 1 | 100,000 | 0.047 | 0.047 | 0.000 | 0.000 | 1 |
| before 2 | 1,000 | 0.010 | 0.010 | 0.052 | 0.053 | 1,334 |
| before 2 | 10,000 | 0.325 | 0.335 | 1.347 | 1.425 | 13,334 |
| before 2 | 30,000 | 4.381 | 4.711 | 10.556 | 10.852 | 40,001 |
| before 2 | 65,535 | 21.087 | 22.329 | 49.982 | 53.903 | 87,381 |
| before 2 | 100,000 | 49.920 | 51.631 | 114.937 | 121.454 | 133,334 |
| after 2 | 1,000 | 0.008 | 0.008 | 0.047 | 0.049 | 1,334 |
| after 2 | 10,000 | 0.087 | 0.090 | 0.671 | 0.680 | 13,334 |
| after 2 | 30,000 | 0.201 | 0.284 | 2.107 | 2.144 | 40,001 |
| after 2 | 65,535 | 0.424 | 0.572 | 3.498 | 4.835 | 87,381 |
| after 2 | 100,000 | 0.046 | 0.046 | 0.000 | 0.000 | 1 |
| before 3 | 1,000 | 0.009 | 0.010 | 0.049 | 0.050 | 1,334 |
| before 3 | 10,000 | 0.313 | 0.315 | 1.263 | 1.272 | 13,334 |
| before 3 | 30,000 | 4.092 | 4.385 | 10.567 | 12.164 | 40,001 |
| before 3 | 65,535 | 19.306 | 20.676 | 46.950 | 47.909 | 87,381 |
| before 3 | 100,000 | 44.748 | 47.271 | 108.346 | 111.351 | 133,334 |
| after 3 | 1,000 | 0.008 | 0.008 | 0.048 | 0.050 | 1,334 |
| after 3 | 10,000 | 0.072 | 0.142 | 0.789 | 0.925 | 13,334 |
| after 3 | 30,000 | 0.296 | 0.391 | 2.188 | 2.790 | 40,001 |
| after 3 | 65,535 | 0.433 | 0.486 | 3.546 | 4.635 | 87,381 |
| after 3 | 100,000 | 0.047 | 0.047 | 0.000 | 0.000 | 1 |

## Reading

- **Before, quadratic:** from 10,000 to 30,000 digits a paste took 13
  times longer and a typed digit 8 times (n^2 is 9 times); from 30,000 to
  100,000 the paste 11 to 12 times and the digit 10 to 11 times (n^2:
  11.1). A typed digit was the dearer of the two: after it every separator
  of the number moves by one, and each was deleted and inserted again,
  each edit moving the text behind it.
- **After, linear:** 10,000 to 30,000 digits is 2.3 to 4.1 times for a
  paste and 2.8 to 3.4 for a digit; to 65,535 (2.2 times the length) 1.5
  to 2.1 and 1.6 to 1.7. A typed digit costs ten passes over the text --
  the snapshot for undo, the bound's weighing, `is_result`'s reading of
  the equation, the grouping -- each linear, together about 40 ns a
  character.
- **The bound:** 100,000 digits are refused before any edit, "Expression
  is too long", in 0.05 ms: the bound's one pass over the paste.

## Conclusion

The display's grouping is no longer what makes a long number slow on
GTK's thread: at the bound of 65,536 characters a paste is under half a
millisecond and a keystroke under 5 ms. Measure again when the editor's
grouping, its snapshots or its bound change: run the ignored test in both
trees as above.

**Amended 2026-12-24** (calculatorbound): the bound no longer weighs an
edit before it is made but judges the expression it leaves, and takes a
refused command back whole (`editor::bound`), so the harness was run again
as the conclusion asks. Hardware: `atomos-build11`, AMD EPYC 9V45, 64
vCPUs, Linux 6.12.122, rustc 1.101.0, load average 22 to 28; three rounds,
interleaved, the tree before being develop cdf07dda3a's eight files
(`src/editor/{bits,bound,edit,format,history,insert,mod}.rs` and
`src/number/literal.rs`) over the tree after, in a target directory of its
own, by the command lines above. Medians of five runs, the range over the
rounds:

| tree | paste of 65,535 ms | digit after it ms | paste of 100,000 ms |
|---|---|---|---|
| before (develop) | 0.417 to 0.454 | 4.419 to 4.600 | 0.032 (refused) |
| after | 2.548 to 2.569 | 4.355 to 4.903 | 0.048 (refused) |

A typed digit costs what it cost: the judgement's own reading of the
equation, about 2 ms at this length, is paid for by a faster reading
everywhere -- each character judged a digit once, where it was judged twice,
and `literal::decimal_digit` a binary search of Unicode's 76 runs of digits,
where it walked them one by one for every character that is no ASCII digit
(a first version without these two took 6.8 ms against develop's 5.5 on
`atomos-build13`). A paste pays that reading once more, 2.1 ms at 65,535
digits, a sixth of a frame. A text longer than the bound is refused by a
count of its characters before it is taken in, as before; one that the
bound refuses only together with what the display holds is made and taken
back, at most the cost of the paste above.
