# unbuilt-journal-sealing

**The journal is not tamper-evident.** · Category: not built yet · Kind:
[operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: there is nothing to choose, so nothing to acknowledge.

## What it says

The machine keeps its journal on a pool, and nothing seals it: journald
seals nothing (`Seal=no`, [the
journal](../modules/journal.md#not-sealed-not-tamper-evident)), and atomos's
own sealer is not built (roadmap M4.123). Until it is, whoever becomes root
on the machine can change or remove an entry without a trace. Where the
machine ships its journal to the project's receiver
([`atomos-node`](../decisions/0122-the-journal-shipped-by-atomos-node.md),
roadmap M7.5), the warning adds that what it shipped before stays as it was
there; where it does not, that no copy of the journal is kept anywhere else.

A machine without a pool keeps its journal in memory and loses it at every
boot; it says nothing of a seal.

## Why it warns

A journal is evidence only where a change to it is seen. journald's own
Forward Secure Sealing was built and switched off on 2026-12-22 by the owner
([Q-439](../QUESTIONS.md), as amended): a file it had sealed failed its own
verification after journald restarted, and a sealed file proves nothing of
the entries written last within the epoch they arrived in. Rather than
present a seal that does not hold, every command says plainly that the
journal is not tamper-evident, and `atomos journal verify` gives no verdict
either way (it exits 3, holding no verdict, as [decision
0075](../decisions/0075-the-vulnerability-scan.md) fixes for a check that
cannot judge).

## What to do

Nothing in the configuration ends it, and nothing acknowledges it: atomos's
own sealer (M4.123) does, on every machine at once. Until then, read the
receiver's copy first where a machine's own journal is in doubt: what
reached the receiver before a break-in is out of the reach of whoever became
root on the machine.
