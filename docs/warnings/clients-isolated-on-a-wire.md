# clients-isolated-on-a-wire

**Isolated clients on a wire reach each other through the switch.** ·
Category: security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding),
naming the network as its subject.

## What it says

A network this machine serves says `isolation: clients`, and it is a wire --
Ethernet or a VLAN -- rather than a WireGuard network of its own. It is said
at the network's `isolation`, naming the network.

## Why it is held

The machine keeps its clients apart only where their traffic passes it: it
does not forward from one to another. Two hosts on the same wire reach each
other through the switch, without the machine seeing it, unless the switch
keeps them apart -- port isolation, a private VLAN. A configuration that says
`isolation: clients` may be read as a promise the machine cannot keep alone
([Q-199](../QUESTIONS.md#settled)).

## What to do

Keep them apart on the switch as well, and acknowledge the warning with the
reason -- the switch's setting -- in the configuration, naming the network.
Where the project's file writes the network's `isolation`, its `acknowledge`
answers it for every machine that provides the network on a wire:

```yaml
acknowledge:
  - warning: clients-isolated-on-a-wire
    subject: lan
    because: the switch keeps every port of the guest VLAN apart
```

Or put the clients on a WireGuard network, where every packet passes the
machine.
