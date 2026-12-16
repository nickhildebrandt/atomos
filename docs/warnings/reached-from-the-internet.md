# reached-from-the-internet

**The internet reaches something that has no business there.** · Category:
security · Acknowledgeable: Yes, with a reason.

## How much it weighs here

Weighed by the factors on its own path (Q-338, M3.30), never by the
machine's level: the internet reaching it, one, and data behind it -- a database always, SSH, the receiver and a service where the machine keeps any -- one. Where they add up to two or more, it is a
build error until it is acknowledged; below, a warning. It says which, by
which factors -- and an acknowledgement the weighing no longer asks for is
said to be no longer needed.

## What it says

The network marked `internet: exposed` is named in a `reachable_from` like
any other network (Q-336), and what it opens is one of the things a public
network has no business reaching. It is said once for each of them, naming
the line:

- SSH, by `ssh.reachable_from`;
- the receiver of the versions an administrator pushes, by
  `updates.reachable_from` -- never derived onto such a network
  ([decision 0098](../decisions/0098-versions-pushed-without-a-management-server.md));
- a service, by one of its `ports` that is a resolver's (53), DHCP's (67,
  68, 547), a clock's (123, and its key exchange's 4460), SNMP's (161), a
  database's or a cache's (1433, 1521, 3306, 5432, 5984, 6379, 9042, 11211,
  27017), or an administration port's (22, 23, 3389, 5900, 9090, 10000).

A public service that belongs on the internet -- HTTPS, mail -- is said
nowhere: it is an ordinary setting.

## Why it warns

Each of these is what the internet's scanners ask for first, or what it
uses against somebody else: an open resolver, clock or cache answers a
forged question with a far larger answer, at whoever the question claimed
to come from. An administration port or a database invites every password
and every flaw anybody has found in it, and a clock or DHCP that answers
strangers lets them set what the machine's own network believes. Every
opening is still counted per sender (§12), and from the internet a sender
is counted by the /64 it is in.

## What to do

Reach it through a WireGuard access instead: the device elsewhere joins the
network the service answers on, and the internet reaches nothing but the
access. Where it has to be public -- a resolver one runs for others, a
machine administered from wherever its owner is -- acknowledge the warning
with what it is for.
