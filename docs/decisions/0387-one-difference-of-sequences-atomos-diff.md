# 0387 -- One difference of sequences: `atomos-diff`

**Date:** 2026-12-25 · **Status:** proposed 2026-12-25 by the comparebless
block (goldenonce's part 1, archreview-r37 R37-9), for the coordinator's
review · **Paragraphs:** §5, §5d rules 28 and 32

## Context

The fold's three-way merge (`cargo xtask fold`, decision 0252) aligned the
rows of three sides by a longest common subsequence of its own: Myers'
O(ND) algorithm in its linear-space form, in a private module of
atomos-ci. The golden files of the tests (CONTRIBUTING §5d rule 32) then
got one compare-or-bless, `atomos_testkit::golden`, which says how an
output differs from its golden. Before it, a dozen tests each said a
difference their own way -- the first differing line, two whole texts one
under the other, lists of lines gone and come -- and none as the tool
every reviewer reads differences in, `diff -u`.

A unified difference needs a longest common subsequence. A second one in
the testkit would be a second piece of code for one thing (the owner,
2026-12-23 03:09), and the testkit may not depend on the CI's driver, nor
the driver, which must build while the product does not, on the testkit.

## Decision

The difference of two sequences is **one leaf crate, `atomos-diff`**, with
no input or output and no dependency of this project:

1. **`matched(a, b)`**: the pairs of places of a longest common
   subsequence of two sequences of any `PartialEq` symbols, by Myers'
   linear-space bisection (E. W. Myers, "An O(ND) Difference Algorithm and
   Its Variations", Algorithmica 1, 1986, section 4b) -- the fold's module,
   moved whole with its tests and made generic.
2. **`unified(old, new, labels, context)`**: two texts' difference in the
   unified format, as POSIX `diff -u` writes it, with GNU diffutils' ranges
   (a range of one line without its count, a range of none naming the line
   before it) and its mark of a last line without its line feed (`\ No
   newline at end of file`); changes whose contexts touch are one hunk.
3. Its users: atomos-ci's fold merge (`matched`) and atomos-testkit's
   golden files (`unified`), each a dependency of its own.
4. **Amended 2026-12-29** (imagerepeat; roadmap M24.72, REQ-BUILD-725;
   the owner's D-20261225-0413-5 and the brief's "no second comparer"):
   **`first_unlike(first, second)`**, the first name where two lists of
   named values, each in the order of its names, part -- a name both
   hold of other values, or one a list holds alone, and which -- by one
   walk of both side by side. It is the one comparison of two builds'
   results: `release compare`'s two lists of sums (atomos-ci), a recipe
   the engine's variations harness built twice, path by path, and an
   image built twice are compared by it; the engine links the crate for
   it.

## Consequences

- A golden's failure shows its difference as a reviewer reads one, the
  golden the old text and the output the new, and one algorithm is tested
  once: the subsequence against the textbook's table by a property, the
  format by its boundaries and by a property that applies every difference
  back to its old text as `patch` applies one.
- The crate parses nothing, so it has no fuzz target (docs/test-kinds.md).

## Alternatives

- **A copy in the testkit**: two implementations of one algorithm.
- **A crate from crates.io (`similar`, `imara-diff`)**: a dependency for
  some 300 lines the workspace already has and has tested, and the fold
  would keep its own or take the new dependency into the driver.
- **The first differing line alone**, as several tests said it: a change
  of many lines, or a line moved, is said as one line and hides the rest.
