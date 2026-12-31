# running-below-floor

**A machine runs a version below its floor.** · Category: security ·
Kind: [operational](README.md#four-kinds) -- said with the publication,
never acknowledged: it is about what one machine runs, not about the
configuration.

## What it says

`atomos publish` pushed a version, and the machine's writer said in its
answer -- whether it wrote the version, refused it or failed -- that the
version that runs is below the machine's floor: of an
earlier day than the minimum version its TPM holds, or than the last
version the TPM records marked good, or -- where neither holds -- older
than the thirty days a version's own moment admits it in ([decision
0078](../decisions/0078-the-tpm-anchored-minimum-version.md), [decision
0094](../decisions/0094-one-state-model.md)).
The finding quotes what the machine said. The machine says the same in its
journal at every start and at every pass of its writer.

## Why it is said

A version marked good is never gone back from. One below the floor was
started from the boot loader's menu, or from an ESP someone changed: one on
trial falls back, but one marked good before runs on, its unit of the
minimum failed, and the holes the newer version mended are open again while
it runs. Whoever stands at the machine at power-on can start an older entry,
so the machine says it by itself rather than wait to be asked (Q-383,
"the device reports").

## What to do

A version written lifts it once it starts and is marked good: let the
machine start it. Where the older version was started on purpose, start the
newest version marked good again; where nobody here started it, find out who
reached the machine at power-on.
