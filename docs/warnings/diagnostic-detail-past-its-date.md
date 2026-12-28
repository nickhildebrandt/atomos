# diagnostic-detail-past-its-date

**The image's raised detail is past the day it expires.** · Category:
security · Kind: [operational](README.md#four-kinds) -- recorded and shown,
never acknowledged: the day has come, and there is nothing to choose beside
it.

## What it says

The machine's image file raises the detail of the components its
`diagnostics` block names ([decision
0352](../decisions/0352-one-switch-for-a-machine-s-diagnostic-detail.md),
[the schema](../schema/README.md#detail-for-a-search)), and the day its
`expires` writes has come. Every command that reads the configuration says
it, at `expires`' line, with the components and the day.

## Why it warns

The build judged the day against its own (D-20261224-1426): after it, and
at most 90 days on. A command that only reads the file later is never
refused for it -- nobody edited the file, and a check that failed by the
calendar alone would stop every command, a test's and a rebuild's among
them, on the day. So the day is said instead. On the machine the detail
has ended by itself all the same: from that day on every raised program
starts at normal detail again, and says why once.

## What to do

Take the `diagnostics` block away, or write a later day where the search
goes on, and roll out the image: a build of the file as it is is refused,
because its day is not after the build's.
