---
type: explanation
area: security
---

# DNS threat protection

A machine that serves a network is its clients' resolver: every name a
device on the network looks up is asked of it first. That makes it the one
place where a connection to a known botnet controller, a malware download
site or a phishing host can be stopped for every device at once -- the
printer and the camera as much as the laptop. atomos does this with lists
of known threats that security researchers maintain. Lists of advertising,
tracking, adult content and the like are a different matter -- a decision
about people rather than threats -- and are never recommended
([filtering by category](#filtering-by-category)).

## How a resolver refuses a name

A client that wants to reach `example.net` first asks its resolver for the
address. The resolver asks the internet, and passes the answer on. A
resolver that knows a name is dangerous can answer instead that the name
does not exist (NXDOMAIN). The client never learns the address, and never
connects.

The standard way to tell a resolver which names to refuse is a **response
policy zone** (RPZ). It is an ordinary DNS zone file whose records are rules:
a name, and what to do with it. `CNAME .` answers that the name does not
exist; `CNAME rpz-passthru.` answers as usual and asks no other rule. A rule can also name an **address**: an answer that contains a listed
address is refused, whatever name was asked. Unbound, the resolver atomos
runs, reads several such zones and asks them in order; the first rule that
matches decides.

```text
  a client asks the machine for a name
        |
        v
  the machine's own names (its leases, its machines)   -> answered
        |
  the names never refused                              -> answered, no more rules
        |
  the names the project's allowances let through       -> answered, no more rules
        |
  each threat feed's zone                              -> "does not exist", logged
        |
        v
  answered as the internet answers
```

## Where the lists come from, and their licences

atomos fetches the lists from abuse.ch, a research project at the Bern
University of Applied Sciences whose lists are a reference for malware
infrastructure. Each list is published under terms, and the project says
which lists its machines take, in its `threats`:

| List | What it lists | Terms |
| --- | --- | --- |
| Feodo Tracker | The addresses of botnets' command-and-control servers | CC0 1.0, free for any use |
| URLhaus | Hosts that distribute malware | Free for not-for-profit use, with a key |
| ThreatFox | Hosts named as indicators of compromise | Free for not-for-profit use, with a key |

atomos recommends every free list. Where a machine of the project resolves
upstream or forwards for others and the project writes no `threats`,
`atomos validate` refuses it and proposes the list to copy, each free list
with its terms as its comment, and the command that writes it
(`atomos project set threats=[...]`). A free list left out -- or
`threats: []` -- is a weakening the build holds until the project
acknowledges it (`threat-feed-left-out`). URLhaus and ThreatFox need an
account at abuse.ch: a project takes them by naming each with `key`, the
vault entry the account's key is kept in. Naming a list accepts its terms,
and whether a use is not-for-profit, or covered by Spamhaus's licence, is
for whoever holds the key to answer -- atomos asks nobody what the project
is used for, and refuses no key for it.

## What atomos checks before a list is used

A list from the internet can be broken, truncated or poisoned, and a
resolver that refuses the wrong names can cut a whole network off. So
atomos's own program, `atomos-feeds`, fetches each list over HTTPS every
quarter of an hour and refuses a version where a line is not what the list's
format writes, where it lists more than the list ever has, where half or more
of a large list vanished at once, or where it is larger than 64 MiB. A
refused or failed version keeps the last good one; the journal says so, and
says it as an error once the version kept is two days old. A list whose
host could not be reached at all -- a network that came up late after a
boot -- is asked again after one, two, four and eight minutes, and then
every quarter of an hour; nothing else is asked again sooner, since the
lists' publisher asks for five minutes between two fetches.

Some names are never refused, whatever a list says: the machine's own
domain, every name the configuration serves or reaches (a name a test asks
is none: the test tells you, and an allowance says why), the time servers it
keeps its clock from, the address it takes its updates from, and the lists'
own hosts. A poisoned list cannot cut the machine off from its own next
version.

## Letting a name through

A list can be wrong about a name your organisation needs. The project's
`allowances`, in `atomos.project.yaml`, lets a name through on every
machine of the project, or on the machines it names, with every name
below it, for every client or for the clients of named networks, and
always with a reason somebody can read later. It is written once, in the project's file, as the networks it names
are the project's. `atomos dns why <name> <machine file>` tells you whether
a list refuses a name and prints the lines to let it through.

## Where DNS filtering does not help

DNS filtering stops what asks the machine. It does not stop:

- **Encrypted DNS to another resolver**: a browser or a device using DNS over
  HTTPS (DoH) or DNS over TLS to a public resolver never asks the machine.
- **Addresses written literally**: malware that connects to an address
  without asking for a name. A gateway's firewall drops what the lists of
  addresses name, whatever was asked
  ([IP reputation and countries](ip-reputation-and-countries.md)).
- **VPNs and proxies**: whatever travels inside them is looked up elsewhere.
- **Names not on any list yet**: a list is only as current as its last
  update.

The firewall's outbound rules are the answer to the first three: a network
that may reach only the machine's resolver on port 53 has no other way to
look up a name.

## Filtering by category

Some organisations want more than security lists: advertising, tracking,
adult content or gambling blocked, say. That is a decision about people,
not about threats. The owner's decision (Q-569) is one model of categories
for the resolver and the firewall's sets alike: the security categories --
malware, command and control, phishing, botnets -- recommended, and every
other category opt-in, taken only where a project writes it and never
recommended, with the same safeguards against blocking too much: failing
open, never the updates or atomos's own names, `atomos dns why`, and
allowances. Today the catalogue holds the security lists alone; the
categories are planned (roadmap M5.54). In Germany, a technical measure
that can monitor employees' behaviour needs the works council's agreement
(§87(1) no. 6 BetrVG), so a company that turns such a category on for its
staff asks its works council first.

## Related

- [Security model and hardening](security-model.md)
- [Closed by default](closed-by-default.md)
- [IP reputation and countries](ip-reputation-and-countries.md)
