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
of known threats that security researchers maintain, and with nothing else:
no advertising, tracking or adult lists.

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
  the names dns.allow lets through, for that client    -> answered, no more rules
        |
  each threat feed's zone                              -> "does not exist", logged
        |
        v
  answered as the internet answers
```

## Where the lists come from, and their licences

atomos fetches the lists from abuse.ch, a research project at the Bern
University of Applied Sciences whose lists are a reference for malware
infrastructure. Each list is published under terms, and atomos fetches only
what those terms allow for how the project is used:

| List | What it lists | Terms |
| --- | --- | --- |
| Feodo Tracker | The addresses of botnets' command-and-control servers | CC0 1.0, free for any use |
| URLhaus | Hosts that distribute malware | Free for not-for-profit use, with a key |
| ThreatFox | Hosts named as indicators of compromise | Free for not-for-profit use, with a key |

A project is taken to be commercial unless its project file says
`commercial: false`. A company's machines fetch Feodo Tracker alone; a home,
a club or a charity that gives abuse.ch's key fetches all three. A company
that wants name-based protection buys a commercial feed; atomos does not
fetch one for it.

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

A list can be wrong about a name your organisation needs. `dns.allow` lets a
name through, with every name below it, for every client or for the clients
of named networks and firewall groups, and always with a reason somebody can
read later. `atomos dns why <name> <machine file>` tells you whether a list
refuses a name and prints the lines to let it through.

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

Some organisations want more than security lists: gambling or social media
blocked for their staff, say. That is a decision about people, not about
threats. In Germany, a technical measure that can monitor employees'
behaviour needs the works council's agreement (§87(1) no. 6 BetrVG). atomos
does not offer category filtering yet; when it does, it is a choice a
company makes in so many words.

## Related

- [Security model and hardening](security-model.md)
- [Closed by default](closed-by-default.md)
- [IP reputation and countries](ip-reputation-and-countries.md)
