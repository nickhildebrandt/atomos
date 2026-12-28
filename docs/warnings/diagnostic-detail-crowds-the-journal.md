# diagnostic-detail-crowds-the-journal

**Raised detail leaves the journal fewer days than the security
evidence's.** · Category: security · Kind:
[operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: the configuration asked for it, and there is nothing to
choose beside it.

## What it says

The machine's image raises the detail of `system` -- written, or within
`everything` ([decision
0352](../decisions/0352-one-switch-for-a-machine-s-diagnostic-detail.md)).
What the service manager, the kernel and systemd's own daemons then say at
debug goes to the main journal, not to the diagnostic record: journald's
namespaces take none of their lines. At the rate measured on a machine
once it is up (measurement 0351 §4: about 30 MB a minute, nine entries in
ten the service manager's), the journal's largest room, 4 GiB, holds about
two hours of it, far fewer than the days `retention.security_evidence`
keeps. Every command that reads the configuration says it at `debug`'s
line, with the hours the room holds.

## Why it warns

The journal holds the security evidence. journald removes its oldest files
once its room is full, whatever their days: while the detail is raised,
the evidence of the earliest days goes first, sooner than its period says.
On a pool smaller than 40 GiB the journal's room is a tenth of the pool,
and holds fewer days still.

## What to do

Raise the components the fault is looked for in rather than `system` or
`everything`, where that is enough: their programs' debug goes to the
record, which has room of its own. Where the service manager's own detail
is what is needed, raise it for as few days as the search takes, and roll
out the image without the block once it is found.
