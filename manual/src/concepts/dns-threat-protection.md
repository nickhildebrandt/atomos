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
`atomos validate` refuses it and proposes the list to copy into the project's file, each free list
with its terms as its comment. A free list left out -- or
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
always with a reason somebody can read later. It is written once, in the
project's file, as the networks it names are the project's. An allowance
is an entry of `allowances` with the `name`, the reason in your own words
as `because`, and, to narrow it, the `networks` whose clients it is for
and the `machines` it holds on.

## Finding out why a name is refused

The machine's journal records each refusal under the list's word, `rpz:
applied [<feed>] ...`, with the name that was asked: on the machine,
`journalctl --unit=unbound.service --grep '<name>'` shows the refusals of
a name and the list that made each.

A name a list names (URLhaus, ThreatFox) is answered NXDOMAIN, with
authority, and with recursion said to be unavailable. An answer refused
because of an address in it (Feodo Tracker) is answered NXDOMAIN with
recursion said to be available -- the way a name that does not exist is
answered. An address refusal cannot be told from a name that does not
exist by the answer alone; the journal line can, as it names the list.

Any client of a network the machine serves may ask which version of each
list the machine keeps -- since when it has had it, and how many entries it
holds -- as a TXT record of `<feed>.versions.threats.atomos.ts13.de`. A
list withdrawn holds no entries: the machine refuses nothing by it.

A name a list refuses wrongly is let through by an allowance in the
project's file ([letting a name through](#letting-a-name-through)).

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
not about threats. atomos has one model of categories for the resolver and
the firewall's sets alike: the security categories -- malware, command and
control, phishing, botnets -- recommended, and every other category
opt-in, taken only where a project writes it and never recommended, with
the same safeguards against blocking too much: failing open, never the
updates or atomos's own names, and allowances. Today the catalogue holds
the security lists alone; the categories are planned. In Germany, a
technical measure that can monitor employees' behaviour needs the works
council's agreement (§87(1) no. 6 BetrVG), so a company that turns such a
category on for its staff asks its works council first.

## The browser's lists

The browser is to read lists of its own: filter lists of advertising,
tracking and cookie notices, and lists of the names of phishing and
malware sites. They change faster than atomos releases, so `atomos-feeds`
can fetch them too, by the same code, each as often as its header's
`Expires` line says and never more often than hourly. Each list is checked
as it arrives -- its form, that it lists something, how far it moved
against the version kept -- and the set of lists is replaced in one step;
a list that fails its checks keeps the last good version, and the journal
says why. The set holds every list's text as published and a file of
their licences, `licences.txt`.

None of this protects you yet. No unit runs the fetcher, the browser reads
no list, and no list of dangerous sites is taken: until the parts of the
browser that bring them arrive, the browser blocks nothing by these lists
and warns of no site by them. Still to come as well: behind a project's
router, no machine is to ask a list's publisher -- the router is to fetch
every list and serve the last good versions to the project's machines over
the project's own authenticated connection.

No publisher signs its list. A list is taken over HTTPS from the host its
publisher publishes it on and checked before it is used. A publisher whose
host serves a poisoned list is caught only by those checks: that is the
limit of these lists, and atomos signs nothing for them.

atomos takes a list only where its licence, and the terms of every source
it is built from, let the router pass it on and the machine compile it, as
read at the publisher's page: uBlock Origin's, EasyList's and AdGuard's
filter lists. URLhaus is not one of them: abuse.ch's terms let nobody pass
it on or derive from it. Peter Lowe's list and Phishing Army's state no
licence that allows it; the lists of dangerous sites of HaGeZi and of the
Phishing Database project are built from sources whose terms are not all
known. Each waits until its terms allow it.

## Related

- [Security model and hardening](security-model.md)
- [Closed by default](closed-by-default.md)
- [IP reputation and countries](ip-reputation-and-countries.md)
