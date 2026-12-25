# 0038 — atomos-dyndns speaks HTTPS and TSIG with the crates the build has

**Date:** 2026-10-18 · **Status:** superseded in part; amended 2026-12-23
(RFC 2136 over DNS over TLS) and 2026-12-24 (the zone's answer signed; a
primary by its address; a stream failed inside the handshake); accepted; since
2026-10-19 built for the GNU target and linked against the image's
libraries, so that no C is compiled for it ([decision
0039](0039-linked-against-debian.md)), and its cryptography superseded by
[0040](0040-openssl-everywhere.md): HMAC-SHA256, the id's randomness and
base64 are OpenSSL's, and the module installs `libssl3t64` with every block;
HTTPS is OpenSSL's too since [Q-237](../QUESTIONS.md#settled), through
`atomos-https` · **Paragraphs:** §3, §4, §5 · [decision
0033](0033-the-runtime-vault.md), [Q-135](../QUESTIONS.md#settled) ·
**Superseded in part by:** [0040](0040-openssl-everywhere.md);
[0125](0125-atomos-syscall.md)

> **Amended 2026-12-24** (block codecresidue, roadmap M3.240; the
> architecture review's round 18, R18-21): the SOA question that finds the
> zone is signed with the update's key and its answer believed only where
> the key signed it (RFC 8945 signs any message), as the update's answer
> is -- one forged SOA could otherwise send every update after it to a zone
> of the forger's choosing until the program starts anew. A zone kept from
> an earlier update that the server answers NOTZONE is asked for once more
> and the update sent there; only NOTZONE for a zone just asked for stops
> the keeping. FORMERR and NOTIMP stop it as REFUSED and NOTAUTH do: only
> a person mends them. An error code this client has no answer for -- a
> prerequisite's (NXDOMAIN, YXDOMAIN, YXRRSET, NXRRSET), which it never
> asks, or one RFC 2136 does not give -- is no reason to stop: it is asked
> again after dyndns2's wait for an answer it does not know. Each message
> goes over the stream after its two octets of length by `atomos_dns::tcp`,
> DNS's one framing (decision 0271).

> **Amended 2026-12-23** (block dnsintheclear; the coordinator's ruling of that
> day under STD-SEC-59, the owner's "everything leaving a machine is
> encrypted"): the RFC 2136 path no longer speaks DNS over TCP to port 53. Line
> K's acceptance run found the vault's virtual machine asking 198.19.0.1 on
> tcp/53 in the clear -- the SOA question that finds the zone and the
> TSIG-signed update, `atomos-dyndns`'s, byte for byte -- and
> `traffic:encrypted` failed on it. TSIG makes an update the key's; it hides
> nothing of it. Nor is it what §12 exempts by protocol: "DNS (DNSSEC)" is a
> question to a resolver whose answer DNSSEC validates, and DNSSEC signs no
> UPDATE and no question that finds a zone, while DNS over TLS carries both. So
> the question and the update go over DNS over TLS (RFC 7858, port 853 where the
> block names none), through the TLS client every HTTPS request of atomos's is
> made with (`atomos_cryptography::tls::Client`, the machine's trust store), the
> server checked by what the block names it by (RFC 8310's strict profile; how
> it is named, amended 2026-12-24 below); TSIG stays on top. A primary that
> speaks no TLS is told nothing, and the program says what the server needs.
> Whether a primary that speaks no TLS may be allowed in the clear -- a field
> and a warning -- is the owner's question; until it is answered there is no
> such field. The module installs `ca-certificates` with every block, and a
> test image tells the program the world's authority whichever way it keeps
> the domain.

> **Amended 2026-12-24** (block dyndnsrest; the coordinator's rulings on the
> independent review of block dnsintheclear): the block names the primary by a
> name or an IPv4 address, and its certificate proves either -- a name among its
> DNS names, an address among its address names (RFC 5280 section 4.2.1.6),
> which the TLS client checks wherever it is given an address. A host whose top
> label is all digits is an IPv4 address in full or refused -- `192.0.2.053`,
> which C's `inet_aton` would read as octal and connect to another host, among
> them -- and the check refuses port 53, DNS's in the clear, with the remedy
> that names DNS over TLS (the coordinator's ruling of 2026-12-24 04:00 on the
> review of block dyndnsrest). A stream that fails inside the handshake -- a
> bound passed, a reset -- is said as out of reach, never as a server without
> TLS. The open question above stays with the owner, beside the resolver's
> precedent: `tls_name: none` asks its resolvers in the clear, a weakening
> acknowledged as `dns-in-the-clear`.

> **Superseded in part 2026-12-20** by [decision 0125](0125-atomos-syscall.md)
> (the owner's A-2 of 2026-12-18; marked by reconciliation R-51): the
> kernel's interface is reached through `atomos-syscall` -- rustix 1.1.6
> adopted and trimmed, every `unsafe` of it in its `raw` module -- and no
> longer through the `rustix` crate this record names; what it says of the
> calls themselves stands.

## Context

Q-135 has a machine keep its domain pointing at its public address, by
dyndns2 over HTTPS or by a DNS UPDATE signed with TSIG (RFC 2136, RFC 8945),
from a program of its own on the target system that runs under systemd with
the one secret the keyring gives its unit. The program is built for the GNU
target against the image's libraries, as everything atomos puts on a machine is
([0039](0039-linked-against-debian.md)), and is the first such program
that makes requests to the outside: it needs an HTTP client with TLS, an
HMAC, randomness for a message's id nobody between can guess, and the
kernel's announcements of a changed address.

Debian's clients for this -- `ddclient`, in Perl, and `nsupdate`, BIND's --
are external commands, each with an interpreter or BIND's libraries on the
machine for one request every few minutes, and run by a timer or a polling
loop of their own rather than woken when the address changes.

## Decision

**A program of our own, `atomos-dyndns`, on crates the build already
compiles.** No crate is new to `Cargo.lock`:

- **`ureq`** 3 with **`rustls`** on **`ring`** and the machine's own trust
  store (`platform-verifier`), the same features `atomos-oci` asks registries
  with. On a Linux machine the verifier reads `/etc/ssl/certs/ca-certificates.crt`
  -- Debian's `ca-certificates`, which the module installs -- and refuses to
  connect where it finds no certificate at all. It verifies as `rustls` does
  everywhere else in atomos: no exception for a provider, no switch to turn it
  off. *Since Q-237* it is `atomos-https`: `ureq` with OpenSSL's TLS, the same
  store under `/etc/ssl/certs`, TLS 1.2 at the least, the host name checked --
  still no exception and no switch.
- **`ring`** for HMAC-SHA256, the TSIG algorithm RFC 8945 §6 says every
  implementation must have and the one `tsig-keygen` makes by default, and
  for the id's randomness.
- **`rustix`** (`net`, `time`) for a route netlink socket: a dump of the
  interface's addresses, and the kernel's announcement of each one added or
  taken away, which is how a PPPoE session's new address is noticed when it
  is there rather than at the next poll -- without `unsafe` code (§3).

The DNS messages it needs -- a name, an SOA question, the update, the TSIG
record -- are written by hand in a few hundred lines rather than with a DNS
library's whole model of DNS for four records, and are held to BIND: the update
this program signs carries, byte for byte, the MAC `nsupdate` signs the same
update with, and an answer `nsupdate` refuses is one this program refuses
(`crates/atomos-dyndns/tests/rfc2136.rs`, in the `mechanism` stage).

**No C is compiled for it.** Its TLS, its HMAC and its randomness are
OpenSSL's, Debian's `libssl3t64` and `libcrypto`, linked as shared objects
([0039](0039-linked-against-debian.md), [0040](0040-openssl-everywhere.md)).

*Alternatives:* `ddclient` or `nsupdate` run by a timer -- an interpreter or
BIND's libraries on every machine that keeps a domain, polling where the
kernel would say; `hickory-proto` for the DNS messages.

*To drop it:* the protocols are three modules (`dyndns2`, `update`, `tsig`)
behind one loop in `main.rs`; `nsupdate` and a provider's own answers are what
a replacement would be held to.

## Amendment (2026-12-24, block standardscrypto): TLS 1.3 alone

The provider is asked over TLS 1.3 alone, as every client of atomos's is
(D-20261222-2056-2, the owner's F8 (b), delegated to the coordinator on
2026-12-22 at 20:56): "TLS 1.2 at the least" above is withdrawn. A provider
that speaks TLS 1.2 alone is refused at its handshake, saying so: TLS 1.2 is
only an acknowledged exception for a named service, and none is granted.
The providers measured on 2026-12-24 are in [decision
0066](0066-post-quantum-key-exchange.md)'s amendment of that day.

## Amendment (2026-12-25, block declaredtls12): a provider of TLS 1.2 alone, acknowledged

A provider atomos measured speaking TLS 1.2 alone holds the build with
[`tls-1-2-alone`](../warnings/tls-1-2-alone.md) until the project
acknowledges it for that host, with a review day at most a year ahead
(Q-412); the build then writes `tls_1_2 <host>` in the program's settings,
and the program updates that provider over a client that speaks TLS 1.2 by
ECDHE with AES-256-GCM with that host alone
([decision 0066](0066-post-quantum-key-exchange.md)'s amendment of this
day). `address_from` and the zone's primary stay TLS 1.3's.
