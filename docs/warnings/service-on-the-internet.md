# service-on-the-internet

**A service's own port is reachable from the internet.** · Category: security
· Acknowledgeable: Yes, with a reason, and a build error until it is — [settings
that weaken the machine](README.md#settings-that-weaken-the-machine).

## What it says

The exposure block names a service whose port is opened as it is -- one that
says `proxied: false` (Q-132, Q-200): the firewall opens that port on the
public network, and nothing stands in front of what answers on it. Said once
for each such service, naming the block's line.

## Why it warns

Nothing of atomos's sees what arrives on that port: no TLS it chose, no limit
on what one request may carry, only the firewall's limit on how many
connections one address starts. Whatever answers there answers the whole
internet, which asks every open port for every flaw it might have
([Q-200](../planning/decided.md#exposure): a service of the user's own
reachable from the internet warns).

## What to do

Reach it from elsewhere through WireGuard, where the internet asks nothing,
and take it out of the block. Where it has to be reached from anywhere --
a protocol of its own that devices out there speak -- make sure it encrypts
and checks who asks, and acknowledge the warning with what it is for.
