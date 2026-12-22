---
type: explanation
area: security
---

# IP reputation and countries

A gateway forwards every connection its clients make to the internet. Some
of those connections go to addresses that security researchers know to be
dangerous: the command-and-control server a botnet's malware reports to, or
a block of addresses a spam or cybercrime operation took over. The
[DNS threat protection](dns-threat-protection.md) refuses the names of such
places, but a client that never asks for a name -- malware that carries its
controller's address, a device with a resolver of its own -- passes it. The
firewall sees every connection whatever was asked before, so atomos drops
what those lists name there too.

The same mechanism narrows a public service to the countries its users are
in. That is a different thing, and the page explains both, and where each
stops helping.

## Lists of addresses in the firewall

Linux's firewall, nftables, keeps **sets**: tables of addresses the rules
look up in a single step, however many addresses they hold. An interval set
holds networks as well as single addresses, so Spamhaus's list of a few
thousand networks is a few thousand entries, not millions of addresses.

A gateway's firewall declares a set for each list, empty, and three rules in
the forward chain for each: a new connection from a client to a listed
address is logged, at most ten a second, with the client's address, and
dropped; a new connection from a listed address is dropped. A fourth rule,
in the input chain, drops what a listed address sends to the gateway
itself. Each drop is counted by a named counter -- `dropped.<list>` for
what a client sent, `refused.<list>` for what a listed address sent through
the gateway, `repelled.<list>` for what it sent to the gateway -- so that
monitoring sees how often each list stopped something, and where.

{{#diagram ip-reputation-and-countries}}

## Where the lists come from, and their terms

| List | What it lists | Terms |
| --- | --- | --- |
| Feodo Tracker (abuse.ch) | The addresses of botnets' command-and-control servers | CC0 1.0, free for any use |
| Spamhaus DROP | Networks hijacked or leased to spam and cybercrime operations ("Don't Route Or Peer") | The DROP Fair Use Policy: free of charge, revocable for any reason; used in a product, credit to The Spamhaus Project, the list's date and copyright line kept with it; fetched at most once a day |
| DB-IP IP to Country Lite | The country of every range of the internet's addresses | CC BY 4.0, named as "IP Geolocation by [DB-IP](https://db-ip.com)" |

Both lists of addresses are free for a company's use. atomos recommends
both, and `atomos validate` proposes them, each with its terms as its
comment, for a project's `threats` where it has none; every machine that
forwards for others drops by those the project names, and one left out is
a weakening the build holds until the project acknowledges it
(`threat-feed-left-out`).

The image carries the credit DB-IP and Spamhaus ask for in
`/usr/share/atomos-feeds/ATTRIBUTION`. Spamhaus's policy adds that the list
"should not be imported into your networks filters without subsequent
reviews"; atomos reviews it by machine -- the bounds below -- and the
operator's review is the dropped addresses the journal and the counters
show.

## Filling the sets safely

A list from the internet can be broken, truncated or poisoned. The program
that fetches it, `atomos-feeds`, runs with the internet and nothing else,
and refuses a version whole where a line is not what the list writes, where
it holds far more entries than the list ever does, or where it covers far
more of the internet's addresses than the version before: a version of DROP
covering more than twice the addresses of the one kept, or of DROP's usual
reach where nothing is kept yet, is refused, and no version of it may ever
cover more than five times that reach -- under two per cent of the
internet. A database of countries is refused where it would take more than
a quarter of the addresses of any narrowed set away, or more than double
them -- measured against the version kept and against the database the
image was built with -- and where one range of a country spans more than
four `/8`s, which none does. A refused version keeps the one before.

**What the machine needs is never dropped.** The project's file names every
address the machine reaches by itself -- its resolvers, its clocks, the
other end of a site link, its backup hub, the hosts its updates and the
lists come from -- and the fetcher resolves the names among them once a
run. Where a list names one of those addresses, it is taken out of the
version, the journal says so, and the rest of the version is kept: a list
that names the machine's resolver does not cut the machine off.

A second program fills the firewall. It has the one capability that changes
the firewall and its connection tracker and no network a packet could leave
by, and it trusts nothing the fetcher kept: it reads each list again, checks
it again by every bound it can measure without the fetcher -- how many
entries and addresses a list may ever hold, each set of countries against
the database the image carries -- takes every needed address out of it and
writes every set as **one transaction**. The bounds limit what a fetcher
taken over could do; they cannot tell which networks are the right ones.
Such a fetcher could still have the firewall drop up to five `/8`s' worth of
addresses of its choosing, or open a narrowed service to twice its
countries' addresses: the counters and the journal show it, and the next
honest fetch replaces it. nftables applies a transaction whole or not at all, so
a firewall is never left half filled. It runs when a list changed, and every
time the firewall's rules are loaded or reloaded, which empties the sets.

**Connections already open are cut.** A set stops new connections; one a
client opened to an address before the list named it would go on. After
each transaction, the loader asks the kernel's connection tracker, over
netlink, for every connection whose destination a set now covers, and
deletes it: the next packet of it is a new connection, and dropped.

A set holds at most 262,144 prefixes. A list or a union of countries that
would hold more is not loaded; the set falls back as below, and the journal
says why.

## Failing open, and the floor

The owner's rule for every list is that a block that is wrong is worse than
one that is missing: it costs hours to find. So where a list is not believed
-- never fetched, too old, or broken -- its set stays empty and nothing is
dropped by it, and the journal says so as an error. A list is believed for
seven days after its publisher last confirmed it; past that, the servers it
named may belong to somebody else.

Countries are different: a service narrowed to them would open to the
whole internet. So every image that narrows a service carries a
**floor**: the month of DB-IP's database its build fetched, pinned by its
SHA-256 in the project's lock list like every other input, so that the
same lock builds the same image. Until a newer month is fetched and
believed -- and whenever one is not -- the sets of countries are filled
from it, and the journal warns once it is old. Only where even the floor
cannot be read, or a union of countries exceeds the limit of 262,144
prefixes, does a service open to the whole internet, as an error.

## Narrowing a service to countries

A service that only people in a few countries use can say so, beside the
networks that reach it: `countries: [DE, AT, CH]`, the codes of ISO 3166
in capitals, as a site's `country` is written. The gateway fetches DB-IP's database once a day, and drops what reaches the
service over the network the internet reaches into from anywhere else,
before the connection tracker hears of it. The company's own networks are
never narrowed.

This is an **additional factor**, never the protection itself:

- **A country is not a person.** Anybody can rent a server or a VPN in
  Germany. Narrowing removes most of the internet's automated scanning from
  a service's way, not a determined attacker.
- **The database is sometimes wrong.** A range DB-IP places in the wrong
  country refuses a user who should be let in. The counter
  `narrowed.<service>` shows how much is dropped.
- **IPv4 alone.** Neither the lists nor the narrowing know of IPv6, which
  atomos images turn off. A narrowed service drops every IPv6 packet sent
  to it all the same, so the narrowing holds even where IPv6 is turned on.
- **No port of the machine's own.** The narrowing is asked before the
  connection tracker, so it cannot tell an answer to the machine from a
  stranger's packet. A narrowed service's port may not be one the machine
  itself sends from, such as a WireGuard site link's; the configuration is
  refused. A UDP service that opens connections from its own port -- SIP
  is one -- loses the answers of peers outside the countries.
- **The floor ages.** Between fetched months the database the image
  carries grows older; the gauge of each set's version says how old.

## What monitoring sees

Beside the counters, the loader writes gauges for each set it filled in
Prometheus's text format: how many prefixes it holds, how many addresses
they cover, when the version it holds was fetched and when it was loaded,
and whether it came from a version believed, the floor or nothing. A set at
the whole internet or empty is visible on the dashboard, not only in the
journal. A machine that drops by no list writes none of it.

## Leaving a list out

The project names the lists its machines take, for every machine, in its
`threats` list; `atomos validate` recommends every free one. A free list left
out is a risk the project accepts: the warning `threat-feed-left-out` names
it, and stops the build until it is acknowledged with a reason, which every
build repeats.

## Related

- [DNS threat protection](dns-threat-protection.md)
- [Rate limits and floods](rate-limits-and-floods.md)
- [Closed by default](closed-by-default.md)
