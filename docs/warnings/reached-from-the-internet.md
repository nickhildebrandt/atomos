# reached-from-the-internet

**The internet reaches something that has no business there.** · Category:
security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding),
naming what the internet reaches as its subject.

## What it says

The network marked `internet: exposed` is named in a `reachable_from` like
any other network (Q-336), and what it opens is one of the things a public
network has no business reaching. It is said once for each thing reached,
naming the line, and each is a finding of its own, whose subject is what is
reached:

- SSH, by `ssh.reachable_from` -- the subject `ssh`;
- the receiver of the versions an administrator pushes, by
  `updates.reachable_from` -- never derived onto such a network
  ([decision 0098](../decisions/0098-versions-pushed-without-a-management-server.md))
  -- the subject `updates`;
- a service that speaks what has no business there by
  [its protocol's judgement](../schema/protocols.md) -- DNS, DHCP, a clock,
  a database or a cache, an administration interface such as SSH or a
  remote desktop, Windows's sharing, SNMP, Telnet -- or what nobody has
  judged, software the catalogue does not describe (`tcp/7777`) -- the
  subject the service and the protocols it is judged by, each once and in
  order of their names, never a port number: `web postgresql redis` say,
  whether PostgreSQL listens on 5432 or on 15432; software the catalogue
  does not describe by its transport and port, `game udp/27015`. One
  finding for the service, its root cause, however many such protocols it
  speaks (Q-617): each is said in it with its ports and its line. An
  acknowledgement answers what it was given for, wherever those protocols
  listen; a protocol added that has no business there changes the
  subject, and the build is held again (Q-479).

The judgement is the protocol's, wherever it listens: a database moved to
port 443 is a database, and HTTPS on 5432 is HTTPS. A public service that
belongs on the internet -- HTTPS, mail -- is said nowhere: it is an
ordinary setting.

## Why it is held

Each of these is what the internet's scanners ask for first, or what it
uses against somebody else: an open resolver, clock or cache answers a
forged question with a far larger answer, at whoever the question claimed
to come from. An administration port or a database invites every
password and every flaw anybody has found in it, and a clock or DHCP that
answers strangers lets them set what the machine's own network believes.
What nobody has judged is held for the doubt (Q-479): atomos cannot know
whether a protocol it does not know belongs there. Every opening is still
counted per sender (§12), and from the internet a sender is counted by the
/64 it is in.

SSH costs one thing more there. No list the machine fills itself -- a
threat feed's, a country's -- may close the administrators' way in, so
that no feed that lists an administrator's address can lock them out (the
owner's A-8 (a); [decision
0309](../decisions/0309-the-ruleset-proved-from-its-text.md)). Where SSH
is reached from the internet, an address on a feed's drop list therefore
reaches sshd as any other does, held by keys alone -- password logins are
off -- and by the per-client limit of new connections.

## What to do

Reach it through a WireGuard access instead: the device elsewhere joins the
network the service answers on, and the internet reaches nothing but the
access. Where it has to be public -- a resolver one runs for others, a
machine administered from wherever its owner is, a game server -- acknowledge
the warning with what it is for, naming what is reached; one acknowledgement
answers that one thing alone. Software the catalogue does not describe, but
whose protocol it does, says that protocol instead, and is judged by it:

```yaml
acknowledge:
  - warning: reached-from-the-internet
    subject: ssh
    because: the machine is administered from wherever its owner is, by key alone
  - warning: reached-from-the-internet
    subject: game udp/27015
    because: a game server, public by design; its protocol has no row in the catalogue
```
