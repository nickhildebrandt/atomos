# 0271 -- DNS's wire format, read once: `atomos-dns`

**Date:** 2026-12-22 · **Status:** accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed 2026-12-22 by the dnscodec
block (architecture review r1, item A5), for the coordinator's review ·
**Amends:** [decision 0200](0200-the-ci-in-rust.md) (what the CI's driver
links, amended 2026-12-24) · **Paragraphs:** §4, §5, §5d rules 11, 17 and
28, §7

> **Amended 2026-12-24** (block codecresidue, roadmap M3.240; the
> architecture review's round 4, R4-12): two more things DNS's text and
> transport were written twice for are the crate's. **Framing** (`tcp`):
> a message on a stream after its two octets of length (RFC 1035 section
> 4.2.2), read and written over a stream the caller opened -- its socket,
> TLS and deadline the caller's, so the crate still opens nothing and keeps
> no clock or state; the dynamic DNS client, the test daemon's resolvers
> and zone server and the harness's stand-in resolvers frame by it.
> **A host name's text** (`name::host`, `name::is_host_label`): RFC 1123
> section 2.1's letters, digits and inner hyphens, no escape and no final
> dot -- narrower than section 5.1's master-file text, which `FromStr`
> keeps -- by which the configuration's names, the CI's machine key, the
> keyring's certificate names, the Network Manager's served host names and
> option 119's labels are read. "It does no input or output" below reads:
> it opens nothing.

> **Amended 2026-12-27** (block dnsonce2, roadmap M0.511; coretech-r1,
> D-20261226-2153): the rest of DNS's wire format that crates wrote by hand
> is the crate's. **EDNS** (`edns`): the OPT record's payload, extended
> code, version, DO bit and attributes, and RFC 8914's Extended DNS Error
> among them. **DNSSEC's records** (`dnssec`): a DNSKEY and its tag (RFC
> 4034 appendix B), an RRSIG and what it is computed over -- the set in
> canonical form and order (section 6, NSEC's next name kept as RFC 6840
> section 5.1 has it) -- and an NSEC with its type bitmap; the signing and
> verifying stay the caller's, so the crate still links no cryptography. **A
> record's presentation line** (`presentation`): RFC 1035 section 5.1's
> text, which Unbound's `local-data` reads. **A reply's start**
> (`Message::reply_to`) and **a header read alone** (`message::header`), DNS's
> ports (`PORT`, `TLS_PORT`), and **one rule of a host name's text** --
> `name::host`, `is_ldh_name` and `is_host_name` on one label rule, its
> lower-case form, and the project's name rule (`name::is_name`, one
> lower-case label, a letter first), which the configuration, the settings,
> the updater, the keyring, the brake, the PKI, S3 and the Public Suffix
> List's reader each wrote again. **One exchange with one server** -- a
> query over UDP from a port of its own, an answer held to its id and
> question, a truncated one asked again over TCP, every step by the
> caller's deadline, no retry of its own -- is not the crate's: it opens a
> socket and keeps a clock, which this decision keeps out of the leaf, so
> it is `atomos-dns-exchange`, a crate above it, which the time service,
> the threat feeds, the dynamic DNS client and the configuration's probe
> ask through. The brief proposed it as a feature of this crate; a feature
> would have given the leaf a dependency on `atomos-cryptography`, whose
> `Uninterrupted` every socket with a timeout is read through (§5d rule
> 38), against "depending on nothing of this project".

## Context

Six places read DNS's wire format, each with a reader of its own:

- multicast DNS's browse (`atomos-mdns`, decision 0224): names, header,
  questions and the records a browse reads;
- the dynamic DNS client (`atomos-dyndns`, decision 0038): an update
  written, the zone's SOA and the answer's code read, and a transaction
  signature framed;
- the threat feeds' zone answers (`atomos-feeds`, decision 0089), which
  stepped over names rather than read them;
- DHCP's option 119 (`atomos-dhcp`, decision 0137), its own name type and
  pointer walk;
- the test world (`atomos-engine`), DNSSEC's canonical order and form by
  hand;
- the test daemon's provider and resolver (`atomos-testd`), a third name
  reader and a second TSIG framing.

Each held names to a different subset of RFC 1035's and RFC 9267's rules.
A differential run of 600,000 generated inputs through all six readers
and the new one gave this:

| Reader | Read alike | Refused alike | Read what the new reader refuses |
| --- | ---: | ---: | --- |
| mDNS | 67,702 | 532,298 | none |
| option 119 | 70,710 | 529,290 | none |
| dynamic DNS | 67,702 | 527,348 | 4,950: names over 255 bytes, pointers into the header, pointers that do not point back |
| test daemon | 67,702 | 503,220 | 29,078: as dynamic DNS, and the reserved label types 01 and 10 read as labels of up to 191 bytes |
| threat feeds | 67,702 | 376,391 | 155,907 stepped over: as the test daemon, and pointers cut short and labels past the end |

No old reader refused what the new one reads, and where both read, they
read the same name.

## Decision

`atomos-dns`, a crate depending on nothing of this project, holds DNS's
wire format for every crate that speaks it. It does no input or output
and no cryptography.

- **Names** (`name`): RFC 1035 section 2.3.4's bounds of 63 bytes a label
  and 255 a name, on the wire, in text (section 5.1, escapes and all) and
  as labels. Equality and hashing ignore ASCII case (RFC 4343). The order
  is DNSSEC's canonical order (RFC 4034 section 6.1), and the canonical
  form is the name in lower case (section 6.2).
- **Compression** (`name::read`): a compression pointer points strictly
  back, before where the name, or the part the last pointer reached,
  began (RFC 9267 section 2), so no pointer loops. None
  points before where names begin, which is the header's end for a
  message and the option's first byte for option 119 (RFC 3397). At most
  128 pointers are followed, one more than a name may have labels.
  Label types 01 and 10 are refused (RFC 6891 section 5).
- **Messages** (`message`): the header, questions and records. A, AAAA,
  NS, CNAME, PTR, SOA, TXT and SRV are read into what they say; any other
  type is kept as its bytes. The names of RFC 1035's other types are
  written out whole, so that no pointer is kept (RFC 3597 section 4). An
  update's records of class ANY or NONE with no data name a type alone
  (RFC 2136 section 2.5). Bytes after the last record are refused. A
  class is kept whole, and multicast DNS's top bit is read by accessors
  (RFC 6762 sections 5.4 and 10.2). Messages are written uncompressed.
- **Transaction signatures** (`tsig`): a signature is read only as the
  message's last record and of class ANY with a TTL of 0 (RFC 8945
  section 5.1). `read` splits it off and gives the message as it was
  signed, with its count one fewer and its original id. `covered` gives
  what the MAC is computed over (section 4.3). `signed` appends a
  signature. The MAC itself is computed by the caller with
  `atomos-cryptography`, so the leaf links no cryptography.
- **Errors**: one `Error`, the `Fault` broken and the byte it is at.

The six readers are gone. mDNS keeps a thin layer that refuses an
operation or response code RFC 6762 ignores. Option 119 keeps its policy
(letters, digits and hyphens; lower case) over the crate's `Name`. The
threat feeds' `Name` stays a text policy type for configuration; only its
wire use goes through the crate. The test daemon's provider and resolver
use the crate too: BIND's `nsupdate`, `dig` and `delv` and the pinned
Unbound (decision 0077) are the independent oracles of those tests, and
the daemon's own readers were weaker than any of them.

## Alternatives

- **The codec in `atomos-mdns`**, the strictest of the six: the
  dynamic DNS client, the threat feeds and DHCP would depend on a crate
  that opens multicast sockets, and §5 keeps a leaf a leaf.
- **A crate from crates.io** (`hickory-proto`, `domain`): each brings far
  more than atomos reads -- DNSSEC validation, a resolver, an async
  runtime in its features -- and a reader of hostile input is one atomos
  holds to its own bounds and fuzzes (decision 0089's reasoning, §7).
- **Compression on writing**: every message atomos writes is small, and
  uncompressed writing has one obvious output. A writer that compresses
  can be added where a size limit needs it.
- **Keeping the test daemon's readers as independent oracles**: they were
  not independent of anything a test asserts. The independent oracles are
  BIND's tools and Unbound, which the tests already run.

## Consequences

Every DNS message atomos reads is held to the same bounds, by one reader
that is fuzzed (`read_dns_message`, `read_dns_name`) and property-tested
(written and read back; any bytes read or refused; the canonical order a
total order consistent with equality). A stricter rule anywhere is
stricter everywhere: the dynamic DNS client, the threat feeds and the
test daemon now refuse forward pointers, pointers into the header and
names over 255 bytes. The threat feeds read a zone's answer whole, so an
answer with a broken record in any section, bytes after its last record,
or an address of the wrong length is refused, where its addresses were
read before. The dynamic DNS client refuses the root as a key's, a zone's
or a domain's name, and reads a backslash in a configured name as RFC
1035 section 5.1's escape. The test daemon's resolver no longer loops on a
signed query for a missing name in an empty zone, and answers a query
with two OPT records FORMERR (RFC 6891 section 6.1.1). mDNS's names now
show bytes that are no UTF-8 and every control character, C1's too, as
`\DDD` escapes, where it showed U+FFFD and escaped ASCII's controls
alone; characters of Unicode's format category (U+202E, U+200B) are
still shown as they are. Its batches go in DNS's canonical order.

Which 64 instances a browse keeps (SC-15) is decided by the coordinator
(2026-12-22, on the review of this decision): a device is its instances'
first label, without regard to case, and its instances stay together, the
one of the most preferred service first -- the browse is handed its
services in the order of preference, `_uscans._tcp` before `_uscan._tcp`.
The devices that offer the preferred service come before those that offer
only a less preferred one, so that a flood of plain instances, made up by
anyone on the link, crowds out no device that offers TLS (SC-14). Within
that, by label, and by name in the canonical order. The canonical order
alone would have kept every plain instance before any over TLS.

The threat feeds' own `Name` stays, for now, a text policy type beside
this crate's; roadmap M0.158 makes it a policy wrapper over
`atomos_dns::name::Name`, as DHCP's `DomainName` is (the coordinator,
2026-12-22).

A transaction signature's algorithm is never compressed (RFC 8945
section 4.2, RFC 3597 section 4): it is refused. No message is longer
than 65,535 bytes (RFC 1035 section 4.2): the reader refuses a longer one,
and so do the writer and `tsig::signed`. A message read writes again as
itself, byte for byte -- or, where names it held compressed make it
longer than 65,535 bytes written whole, is refused as too long; the
property tests and the fuzz target hold exactly that.
