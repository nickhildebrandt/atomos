# Other people's code, carried with a fix

A crate here is a published release, unpacked as it was published, with one
patch applied that its authors have not released yet. It is built as a
dependency through `[patch.crates-io]` — in the workspace's `Cargo.toml` and,
because the fuzz targets resolve their own graph, in `fuzz/Cargo.toml` — and it
is held to nothing this repository asks of its own code: not the licence
header, not the lints, not the language check. What it is held to is being
**exactly the release plus the patch**, which the `deps` stage checks against
the release's archive and its checksum (CONTRIBUTING §4).

| Crate | Release | SHA-256 of the release's archive | Patch | Newest release checked |
| --- | --- | --- | --- | --- |
| `minijinja` | 2.24.0 | `86886cf6dbf4e614b19c9a1eec9775f021869d7eadde0fc73921a81b90c9b4c9` | [`minijinja.patch`](minijinja.patch) | 3.0.0 |

## `minijinja`

Three faults, all reached by template text a configuration holds and found by
fuzzing it ([Q-104](../docs/QUESTIONS.md)):

- **Repeating a sequence** multiplied its length by the count unchecked: a
  panic where overflow is checked — which the release build now is — and a
  wrong length where it is not. Checked now, refused as "repeated sequence is
  too long", the way a repeated string already was.
- **An empty sequence repeated** was walked as that many turns of nothing,
  inside one instruction that neither the bound on the work nor the bound on
  the output sees: `0 * (a,) * 3000000000000000000` did not end. It is empty at
  once now.
- **Printing a long sequence** went on walking it after the output had refused
  to take more: `{{ (1, 2) * 1000000000 }}` stopped writing at the bound and
  then took its remaining billion entries anyway. It stops at the first write
  that fails now, with the same text up to there. The pretty form, `{:#}`,
  which no template reaches, is left as it was.

**3.0.0, checked 2026-10-10: not taken.** It mends the first two its own way —
a repeated sequence is held to a hundred million entries, and an empty one, or
one repeated nothing, is empty at once — but not the third: printing a sequence
still walks every entry after the output has refused to take more. And within
its new bound a repeated *tuple* is built whole, at once: `(1, 2) * 40000000` is
eighty million values allocated in one instruction, which neither the bound on
the work nor the one on the output sees. The copy stays on 2.24.0 with the
patch; a move to 3.x carries the third fix and a bound on the tuple onto it.

The tests that say each of these are in
[`atomos-template`'s render tests](../crates/atomos-template/tests/render.rs),
and they fail against the release.

## When a newer release is out

The merge tier asks crates.io for the newest stable release of every crate
here, and fails when it is newer than the one the table says was checked. Then:

1. Read whether it fixes what the patch fixes — the tests above say what that
   is, and the patch shows where.
2. If it does: delete the crate's directory and its patch, its
   `[patch.crates-io]` lines and its row here, and take the release as an
   ordinary dependency.
3. If it does not: write the release into the table as checked — and, when the
   workspace should move to it, carry the patch onto it as a new copy and a new
   checksum.
