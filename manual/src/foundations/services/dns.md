---
type: explanation
---

# DNS: names, resolvers and zones

People and programs name machines by words, and networks deliver packets by
numbers. The Domain Name System, DNS, translates the one into the other for
the whole internet, without any single server knowing every name. This page
explains how the names form a tree, how the tree is cut into zones that
different organisations run, how a resolver finds an answer by asking down
the tree, what the answers look like, and where the system can be misled.

This page builds on [IPv4 and IPv6 addresses](../networking/ip-addresses.md)
and [TCP, UDP and ports](../networking/tcp-and-udp.md).

## One tree of names

A domain name is a path in a tree, written from the leaf to the root:
`www.example.org.` is the node `www` under `example`, under `org`, under the
root, which is the empty label at the end that the final dot stands for.
Each label is at most 63 characters, and a whole name at most 255 bytes.
Names are compared without regard to case, so `WWW.Example.ORG` and
`www.example.org` are the same name.

{{#diagram dns-tree}}

The tree's strength is that responsibility follows it. The root knows only
who runs each top-level domain, such as `org`, `de` or `com`. The operator
of `org` knows only who runs each name under it, such as `example.org`. The
owner of `example.org` decides everything below it, without asking anybody.
A name is therefore never looked up in one big table, but found by following
the tree down, one step of responsibility at a time.

## Zones and delegation

The part of the tree one organisation answers for is a *zone*. A zone ends
where its owner hands a subtree to somebody else, which is a *delegation*:
the parent zone holds **NS** records that name the servers of the child
zone, and, where those servers are themselves inside the child zone, their
addresses as *glue*, without which nobody could find them.

The servers that hold a zone's data and answer for it are its
*authoritative* servers. A zone has several, usually in different networks,
so that it stays reachable when one fails: a primary on which the zone is
edited and secondaries that copy it by *zone transfer*. Every zone begins
with an **SOA** record, its start of authority, which names the primary,
carries a serial number that rises with each change, and says how long
others may remember that a name does not exist.

## Records

The data of a zone are *resource records*: a name, a type, a class
(always `IN`, for the internet, in practice), a time to live and the data
of the type. A few types carry almost everything:

| Type | What it holds |
| --- | --- |
| A | an IPv4 address of the name |
| AAAA | an IPv6 address of the name |
| CNAME | another name this name is an alias of; the lookup continues there |
| NS | the authoritative servers of a zone |
| SOA | the zone's primary, its serial and its timers |
| MX | the mail servers that take mail for the name, each with a preference |
| TXT | free text, used for proofs of ownership and mail policies |
| PTR | the name of an address, in the reverse tree |
| SRV | the host and port of a service, such as `_ldap._tcp` |
| CAA | which certificate authorities may issue certificates for the name |

In the text form zone files are written in, a few records of a zone look
like this:

```text
example.org.      3600  IN  SOA   ns1.example.org. hostmaster.example.org. (
                                  2026122101 7200 3600 1209600 300 )
example.org.      3600  IN  NS    ns1.example.org.
example.org.      3600  IN  NS    ns2.example.net.
ns1.example.org.  3600  IN  A     192.0.2.53
www.example.org.   300  IN  A     192.0.2.80
example.org.      3600  IN  MX    10 mail.example.org.
```

Addresses are named in a tree of their own. The address `192.0.2.80`
becomes the name `80.2.0.192.in-addr.arpa.`, its bytes reversed so that the
network's owner, who holds the left part of the address, holds the upper
part of the tree. A **PTR** record there names the machine. This *reverse
DNS* is what a log shows when it turns an address back into a name.

## How a name is resolved

{{#diagram dns-resolution}}

Three kinds of program take part in a lookup.

- The **stub resolver** is the small part of every operating system that a
  program asks. It knows one or two resolvers, from the network's DHCP or
  from its configuration, sends them the question, and takes what they
  answer.
- The **recursive resolver** does the work. It starts at the root, whose
  servers' addresses it is born with, and follows the referrals down: the
  root names the servers of `org`, those of `org` name the servers of
  `example.org`, and those answer the question. Then it hands the answer to
  the stub.
- A **forwarding resolver** does not walk the tree itself, but passes every
  question it cannot answer from its cache to another recursive resolver,
  such as one an internet provider or a public service runs.

The questions travel as UDP datagrams to port 53, small and fast, with no
connection to set up. An answer too large for the datagram is marked as cut
short, and the resolver asks again over TCP, also to port 53. Extension
mechanisms for DNS, EDNS(0), let a resolver say how large a datagram it can
take. Resolvers and servers agreed in 2020 on 1232 bytes as the default,
because larger datagrams are split into fragments, which many firewall rules
drop.

A resolver can ask without telling every server the whole name. With
*query name minimisation*, it asks the root only for `org`, and the servers
of `org` only for `example.org`, so that each server learns no more than it
needs to answer.

## Caching and time to live

A resolver keeps every answer for as long as its *time to live*, TTL,
allows, a number of seconds the zone's owner chose. During that time it
answers the same question from memory, without asking anybody. Caching is
what lets DNS carry the internet's load: the root servers are asked about
`org` once per resolver and day, not once per lookup.

The same holds for the answer that a name does not exist, **NXDOMAIN**: a
resolver caches it too, for the time the zone's SOA allows, so that a
misspelt name asked a thousand times reaches the authoritative servers
once.

The price is delay. A record changed by its owner is still answered in its
old form until every cache has let it go. An owner who plans to move a
service lowers the TTL days before the move and raises it again after.

## Encrypted transport

Classic DNS sends questions and answers in the clear, so every network on
the path can read which names a machine looks up and, being on the path,
change the answers. Two protocols put DNS into an encrypted channel between
a client and its resolver:

- **DNS over TLS**, DoT, on port 853, a TLS connection that carries ordinary
  DNS messages.
- **DNS over HTTPS**, DoH, on port 443, the same messages as HTTP requests,
  indistinguishable from web traffic.

Both protect one hop, between a client and the resolver it chose, and both
prove that the resolver is the one named, by its certificate. Neither says
anything about whether the data the resolver passes on is what the zone's
owner published. That is what [DNSSEC](dnssec.md) proves.

## Changing a zone from outside

A zone whose data changes often, such as a name that follows a home's
changing address, can be changed without editing its files. RFC 2136
defines the *DNS UPDATE* message, which adds and removes records on the
primary server, and RFC 8945 signs it with a key that client and server
share, TSIG, so that only the holder of the key can change the zone. TSIG
authenticates the message and encrypts nothing; sent over DNS over TLS, the
update is private as well, and the client knows it speaks to the zone's own
primary. Many providers offer an HTTPS interface for the same purpose
instead.

## Caveats

- **Plain DNS proves nothing.** An answer over UDP is believed if it
  matches the question's 16-bit identifier and the port it was sent from.
  An attacker who guesses both, and answers before the real server, puts
  a false record into a resolver's cache for every client of it. Dan
  Kaminsky showed in 2008 how to do so within seconds; random source ports
  made it harder, and only [DNSSEC](dnssec.md) makes it impossible.
- **A resolver sees every name.** Whoever runs the resolver a machine asks
  learns every service the machine contacts. Encrypting the transport moves
  that knowledge from the network to the resolver's operator; it does not
  remove it.
- **Changes are slow.** Every record is cached for its TTL, and some
  resolvers keep records longer than they are allowed to.
- **Failures are remembered too.** A resolver keeps what it learnt of its
  servers: one that timed out is asked later and later, and one it counts
  out of reach is left alone for minutes, so a line that drops can leave a
  resolver failing every name after the line is back. Failed answers are
  kept a few seconds as well.
- **An open resolver is a weapon.** A resolver that answers anybody can be
  sent small questions with a forged sender, and answers the victim, many
  times larger. A resolver answers only its own networks.
- **Names inside are not names outside.** A name a network answers for
  itself, such as a printer's, means nothing elsewhere, and a short name a
  client completes with its search domain can end up in a public domain of
  the same spelling. A name chosen by a client must never be allowed to
  shadow a name the network depends on.
- **Rebinding.** A public name whose answer is a private address lets a
  web page in a browser reach devices on the browser's own network. A
  resolver of a private network refuses such answers from the outside.

## Where atomos uses it

- Every atomos machine that provides a network answers its clients' names
  with NLnet Labs' Unbound, on the network's own address and for that
  network alone, as [Add a network and SSH](../../get-started/network-and-service.md)
  shows.
- Unbound forwards what it cannot answer to the resolvers the project
  names, each over DNS over TLS on port 853 and proven by its certificate,
  and never walks the tree by itself to servers nobody named.
- When an uplink comes back, Unbound answers again within seconds, as it
  keeps asking a server it counts out of reach, one question at a time,
  as [Internet uplinks](../networking/internet-uplinks.md) describes.
- The same resolver answers DNS over TLS on port 853 beside port 53, under
  the router's name on each network, with a certificate of the project's own
  authority. The project's other machines run a small resolver of their own
  that asks the router over TLS alone and checks its name against the
  project's root: a failed handshake is a failed answer, never a question
  asked in the clear instead.
- Over TLS the router carries 256 connections at once, as many as Unbound
  takes, shared among the networks it serves, so that a guest network can
  never take every place, and 16 of one client's address. A device of many
  addresses -- an IPv6 network's clients choose theirs freely -- is held
  by its network's share: each new connection takes the place of the one
  that has waited longest, a half-open or idle one first, so its
  neighbours still find a place. Only while every connection of a full
  share carries a query is a new one refused, until the first of them is
  answered.
- The names of a network's clients come from their DHCP leases and are
  answered under the network's own subdomain, so that a client cannot take
  a machine's name or shadow a public one, as [DHCP](dhcp.md) describes.
- The same resolver refuses the names of known malware, phishing and
  botnet hosts from threat feeds, as [DNS threat protection](../../concepts/dns-threat-protection.md)
  explains.
- A machine behind a changing address keeps its name pointing at it by DNS
  UPDATE with TSIG or by HTTPS, as [Keep a dynamic DNS name](../../guides/networking/keep-a-dynamic-dns-name.md)
  describes.

## Specifications

- [RFC 1034](https://www.rfc-editor.org/rfc/rfc1034), *Domain Names --
  Concepts and Facilities*
- [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035), *Domain Names --
  Implementation and Specification*
- [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308), *Negative Caching of
  DNS Queries*
- [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891), *Extension
  Mechanisms for DNS (EDNS(0))*
- [RFC 7858](https://www.rfc-editor.org/rfc/rfc7858), *Specification for
  DNS over Transport Layer Security*
- [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484), *DNS Queries over
  HTTPS*
- [RFC 9156](https://www.rfc-editor.org/rfc/rfc9156), *DNS Query Name
  Minimisation to Improve Privacy*
- [RFC 9499](https://www.rfc-editor.org/rfc/rfc9499), *DNS Terminology*
- [RFC 2136](https://www.rfc-editor.org/rfc/rfc2136), *Dynamic Updates in
  the Domain Name System*, and [RFC 8945](https://www.rfc-editor.org/rfc/rfc8945),
  *Secret Key Transaction Authentication for DNS (TSIG)*

## Related

- [DNSSEC](dnssec.md), how a resolver proves an answer is the owner's
- [DHCP](dhcp.md), which tells a client its resolver
- [Certificates and TLS](../cryptography/certificates-and-tls.md), the
  channel DNS over TLS uses
- [Internet uplinks](../networking/internet-uplinks.md), where changing
  addresses come from
