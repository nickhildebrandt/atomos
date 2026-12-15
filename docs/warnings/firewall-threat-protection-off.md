# firewall-threat-protection-off

**The firewall drops nothing the threat feeds list.** · Category: security
· Acknowledgeable: Yes, with a reason in the project's file, and a build
error until it is — [settings that weaken the
machine](README.md#settings-that-weaken-the-machine).

## How much it weighs here

Never weighed away: turning the protection off is a risk accepted, as
turning the resolver's off is
([`threat-protection-off`](threat-protection-off.md)), and every machine of
the project that forwards for others raises it until the project's
`acknowledge` names it with the reason.

## What it says

The project's file writes `firewall.threat_protection: false`
([decision 0092](../decisions/0092-ip-reputation-and-country-narrowing.md)).
Every machine of the project that forwards for others — a machine one of
whose routes crosses it — forwards a connection to an address abuse.ch's
Feodo Tracker lists as a botnet's controller, or into a netblock Spamhaus's
DROP list names as hijacked, as it would any other: no list is fetched for
the firewall, and no set of it is loaded.

## Why it warns

The resolver sees the names a client asks for. A client that connects to a
literal address — malware's controller written into its code, a device with
a resolver of its own — never asks it. The firewall is where such a
connection is stopped for every device it forwards for at once, and the
lists it drops by are small, maintained, free for any use, and held to
bounds before a version replaces the last; a version not believed any more
drops nothing.

## What to do

Drop `threat_protection: false`. Where the protection has to be off — an
emergency while a list is wrong, a network another firewall filters the
same lists for already — acknowledge the warning in the project's file with
that reason, and take the acknowledgement out with the line once the reason
is gone:

```yaml
firewall:
  threat_protection: false
acknowledge:
  - warning: firewall-threat-protection-off
    because: the plant's own firewall in front of this one drops the same lists
```
