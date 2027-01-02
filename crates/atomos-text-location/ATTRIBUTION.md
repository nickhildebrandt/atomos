# Attribution

This crate, the one place type every reader of a text format names in its
refusals, is atomos's own: all five of its files were written for atomos
(`[package.metadata.atomos.origin]` says `own`), and no code of any other
project is in it. `src/lib.rs` was first written as atomos-yaml's
`src/location.rs` (commit e5953c09a1c of 2026-12-20), atomos's own code
there -- atomos-yaml studies serde-saphyr and granit-parser for their
behaviour, and no line of either is translated -- and moved here whole
with cc427efc36d of 2026-12-27; `src/kind.rs`, the kind of a value a type
refused, came in with 6586e20f678 of 2026-12-30, and names the variants of
serde's `Unexpected`, the interface it reads, and nothing of serde's code.
`src/near.rs`, what a name that is none was probably meant to be, was
first written as atomos-yaml's `src/near.rs` (commit db1b9ed4906b of
2026-10-07, in atomos-config then), atomos's own code -- the optimal
string alignment distance is computed as the textbooks state it, and no
project's code is translated -- and moved here whole, with
atomos-arguments' own distance removed, in 2027-01 (climovefields, roadmap
M3.220; archreview-r117). `src/duration.rs`, the one grammar of a
duration, is atomos-config's reading of a duration from
`src/schema/units.rs` (its units, its count and its writing in the largest
unit), atomos's own code, moved here in 2027-01 so that the command line
reads a duration by it too (climovefields' review, decision 2 (b)); no
project's code is in it. It links `serde_core` alone, `MIT OR Apache-2.0`.

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`): `atomos-json`,
which the atomos Shell's test kit, conveyed under GPL-2.0-only, links,
names its refusals' places by it (the coordinator's ruling 4 of
2026-12-30), and the GPL, version 2, takes in MIT, not Apache-2.0 (the
owner's decision D-20261230-0011-4; CONTRIBUTING §11, "A shared part
offered under MIT as well"). Before the offer, every file's origin was
read, file by file (D-20261230-0011-3), as above.

    Copyright (c) The atomos authors
