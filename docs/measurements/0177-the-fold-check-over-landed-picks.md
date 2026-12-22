# 0177 -- The fold check over the picks that landed from 2026-12-18 to 2026-12-22

**Date:** 2026-12-22 · **Question:** does `cargo xtask fold check` find a
deletion a pick lost, and how often does it call one lost that was not?
· decision [0252](../decisions/0252-folding-a-batch-three-way.md)

## Method

Every commit of `develop` since 2026-12-18 whose subject a commit of
another branch of the repository has -- the block's own, before QA picked
it -- is a pick: the block's commit is theirs, its parent the base, the
landed commit's parent ours, and the landed commit the result. 111 such
pairs were found among 122 commits of `develop`. For each, the check's
two tree checks -- no deletion lost, no line both sides added standing
twice -- were run over the four trees by a scratch program linking
`atomos_ci::fold::check`, which reads them as `fold check` does but from
four commits rather than the index. The landed result is QA's, conflicts
resolved by hand, so a finding is either a lost change that landed or a
resolution that kept what the block deleted; each was read.

The `deliveryunify` pick of 2026-12-21, whose lost deletion QA found by
reading, was replayed: `git merge-tree --write-tree` of the block's
commit `6329087db` onto `aa3717f41^`, its parent as the base.

## Results

| | first form | final form |
| --- | --- | --- |
| Picks with a deletion called lost | 9 of 111 (17 lines) | 5 of 111 (12 lines) |
| Picks with a line called doubled | 6 of 111 (116 lines) | 0 of 111 |
| `deliveryunify` replayed | `atomos-wake = { workspace = true }` found, crates/atomos-engine/Cargo.toml:59 | the same |
| `deliveryunify` as QA landed it | nothing | nothing |

The first form credited a deletion both sides made in one file only as
far as ours's whole tree held fewer of the line than the base; it counted
lock lines, Rust's and lines of twelve characters. What it called lost
and the final form does not: a call both sides took out of one file while
ours wrote two new ones into another (`4cb75f655`,
`atomos_testkit::executable::write(`; `6d848a47c`,
`.tempdir_in(env!("CARGO_TARGET_TMPDIR"))`), and a lock's dependency
names, which Cargo rewrites as the versions of a name change. What it
called doubled: four statements each block wrote in a function of its
own, `msgstr[0] ""` and its kind in 111 places of new catalogues, and a
lock's `version = "0.15.0"`.

The final form's five picks:

- **`68d34e9e7`, Files' first slice: a change lost when it landed;
  fixed by QA in `01e568b97`, landed in `develop` `3f0965eb9`.** The
  block made `crates/atomos-cli/tests/qemu.rs` check that the manual has a
  page for Files as for the four apps before it; the landed commit kept
  the old list of four.
- `72f89a2e0`: the crate count, `seventy-one` in the base, `seventy` on
  the block's side, `seventy-two` on the stack's, merged to `seventy-one`
  -- right, and the line's text that of the base's. A count merged back to
  its base's value reads as a deletion lost; the crate count is derived
  since (cratecount), and `fold numbers` says each line it counted.
- `d42e0f402`: the compositor's block added `atomos-compositor` to the
  GPL crates' line; QA added it on a line of its own, as the list is
  written now.
- `0911b6dfc` (`.revents()` in `atomos-syscall`'s `event.rs`, a test the
  block rewrote) and `84cff5f49` (ci1: seven lines of manifests' comments,
  CONTRIBUTING's prose and the scripts' `esac` and `try:`): resolutions
  that kept the stack's version where the block had changed it, each for a
  person to read.

The two tree checks took 0.98 s for the `deliveryunify` pick's 705 files
that differ among the four trees, on this 16-core machine.

## Re-run after the review (2026-12-22)

The review of the block found that the final form chose the lines to
check by the whole tree's count: a line the block moved from one file to
another kept its count and was never checked -- `deliveryunify` itself,
seen whole, is such a move (decision 0252, "Alternatives not taken"). The
form as amended chooses a line where any one file loses it, and leaves
whether the pick kept it to the whole tree's count as before. Run again by
the same scratch program over the picks of `develop` (at `5c1f10b82`)
from 2026-12-18 on, paired as before -- 112 pairs among its 118 commits,
the branches having moved since the first run:

| | final form | as amended |
| --- | --- | --- |
| Picks with a deletion called lost | 5 of 111 (12 lines) | 6 of 112 (40 lines) |
| Picks with a line called doubled | 0 of 111 | 0 of 112 |
| `deliveryunify` replayed | `atomos-wake = { workspace = true }` at crates/atomos-engine/Cargo.toml:59 | the same line at :59 and crates/atomos-modules/Cargo.toml:91, where the block moved it, and the nine lines of comments and CONTRIBUTING.md the block moved with it |
| `deliveryunify` as QA landed it | nothing | nothing |

The five picks of the final form are five of the amended form's six,
four with the same lines and `84cff5f49` with more. The sixth is
`89c06afc4`, the Clocks' alarms: `assert!(` once more than a merge of
both sides, in `crates/atomos-syscall/src/event.rs`, whose conflict QA resolved by hand -- the kind of `0911b6dfc`, for a
person to read; the block's test it touches is on `develop`. Of the forty
lines, thirty-three are `84cff5f49`'s, ci1's resolution by hand of a block
that moved most of the CI from shell to Rust across hundreds of files:
common lines -- `#[test]`, `assert!(`, `.iter()`, `esac`, licence headers
-- whose count across the tree is one to seven above a merge of both
sides. That is what a line chosen per file costs on a pick resolved by
hand over that many files: each finding is a true difference from the
merge, and the pick is still one to read. The 112 picks took 124.8 s, read
from Git commit by commit; the `deliveryunify` replays 1.8 s for both.

## Conclusion

The check finds the lost deletion it was built for -- as amended, the
whole of it -- and over 111 real picks the final form flags five: a
change lost when it landed (fixed by QA in `01e568b97`, landed in
`develop` `3f0965eb9`), three resolutions that kept what the block
changed, each for a person to read, and a count merged back to its base's
text -- the one finding a line's text cannot tell from a lost deletion.
As amended it flags six of 112: one more hand resolution, and more of
ci1's lines. The first form's twenty-two false findings decided the final
form's three refinements (decision 0252): the neighbours tell a moved
line from one deleted and written anew, a lock is left to Cargo, and
Rust's doubled lines to the compiler.
