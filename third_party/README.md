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

**Nothing is carried now.** The last crate here was MiniJinja 2.24.0, with a
patch for three faults fuzzing found (Q-104). It became atomos's own engine,
`atomos-jinja`, which mends those three and every other fault found since
([decision 0030](../docs/decisions/0030-the-template-engine-is-ours.md)).

## Carrying one

A row per crate: its name, the release, the SHA-256 of the release's archive
as `Cargo.lock` has it, the patch beside the copy — `<crate>.patch` — and the
newest release that was read for the fix. The tests that say what the patch
fixes fail against the release, and the patch comments each change as
atomos's.

## When a newer release is out

The merge tier asks crates.io for the newest stable release of every crate
here, and fails when it is newer than the one the table says was checked. Then:

1. Read whether it fixes what the patch fixes — the tests say what that is, and
   the patch shows where.
2. If it does: delete the crate's directory and its patch, its
   `[patch.crates-io]` lines and its row here, and take the release as an
   ordinary dependency.
3. If it does not: write the release into the table as checked — and, when the
   workspace should move to it, carry the patch onto it as a new copy and a new
   checksum.
