# clients-isolated-on-a-wire

**Isolated clients on a wire reach each other through the switch.** ·
Category: security · Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

A network this machine serves says `isolation: clients`, and it is a wire —
Ethernet or a VLAN — rather than a WireGuard network of its own.

## Why it warns

The machine keeps its clients apart only where their traffic passes it: it
does not forward from one to another. Two hosts on the same wire reach each
other through the switch, without the machine seeing it, unless the switch
keeps them apart — port isolation, a private VLAN. A configuration that says
`isolation: clients` may be read as a promise the machine cannot keep alone
([Q-199](../QUESTIONS.md#settled)).

## What to do

Keep them apart on the switch as well, and acknowledge the warning with the
reason — the switch's setting — in the configuration. Or put the clients on a
WireGuard network, where every packet passes the machine.
