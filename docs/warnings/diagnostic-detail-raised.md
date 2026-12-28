# diagnostic-detail-raised

**The machine says its components' detail at debug.** · Category: security
· Kind: [operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: the configuration asked for it, and there is nothing to
choose beside it.

## What it says

The machine's image file raises the detail of the components its
`diagnostics` block names ([decision
0352](../decisions/0352-one-switch-for-a-machine-s-diagnostic-detail.md),
[the schema](../schema/README.md#detail-for-a-search)): their programs say
their debug entries, into the diagnostic record, journald's namespace
`atomos-record`, until the day the block expires. Every command that reads
the configuration says it, with the components and the day. That the
machine says it once a boot, and its status holds it as an open finding,
is still to be built (decision 0352, "Open": the node status and the
seat's findings carry it).

## Why it warns

Debug detail is personal detail. It records more of what the machine's
people do -- the decisions a program takes and what it took them on -- and
it costs the machine processor time and room for every entry. It helps
whoever looks for a fault on purpose, and nobody else, so it is said
wherever the machine's state is read, never raised in silence.

## What to do

Nothing, while somebody looks for a fault on purpose. Once it is found, or
by the day the block expires, roll out the image without the block: on
that day atomos's programs say their normal detail by themselves, but the
service manager and the foreign daemons stay raised until the image
changes, and nothing changes it while the machine runs
(D-20261224-1421).
