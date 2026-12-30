---
type: explanation
---

# DNSSEC

A resolver that asks the internet for a name has no way to tell, from the
answer alone, whether it came from the zone's owner or from somebody who
answered first. The DNS Security Extensions, DNSSEC, let the owner sign
every answer, and let any resolver check the signature against one key it
already holds, the root's. This page explains how the signatures are made,
how trust runs down the tree from the root, how a resolver proves that a
name does not exist, and what DNSSEC does not protect.

This page builds on [DNS: names, resolvers and zones](dns.md),
[Hashes and hash trees](../cryptography/hashes-and-hash-trees.md) and
[Digital signatures](../cryptography/signatures.md).

## What is signed

DNSSEC signs data, not connections. The owner of a zone signs each set of
records of the same name and type, an *RRset*, once, and publishes the
signature in the zone beside it, as a record of the type **RRSIG**. An
RRSIG names the key that made it, the algorithm, and a window of time
outside which it is not valid, typically a few weeks. Because the signature
is part of the zone's data, it travels with the answer through every cache
and every resolver, and anybody can check it at any point.

The public keys are in the zone as well, as **DNSKEY** records. Most zones
have two roles of key:

- the **key-signing key**, KSK, which signs only the zone's set of
  DNSKEY records;
- the **zone-signing key**, ZSK, which signs everything else.

The split lets the owner change the zone-signing key often, without
involving the parent zone, and keep the key-signing key, which the parent
refers to, long and well protected. A zone may also use one key for both
roles.

The algorithms in use are numbered: 8 is RSA with SHA-256, 13 is ECDSA on
the curve P-256 with SHA-256, the most common in new zones, and 15 is
Ed25519. Which of them a resolver must be able to check is no longer
fixed in an RFC. Since RFC 9904, IANA's registry of the numbers, *DNS
Security Algorithm Numbers*, says it in its column *Implement for DNSSEC
Validation*, so that the list can change as algorithms age.

## A chain of trust from the root

{{#diagram dnssec-chain}}

A signature only helps if the resolver knows that the key is the owner's.
DNSSEC answers that the same way the DNS finds a zone: down the tree.

1. The parent zone publishes, beside the delegation, a **DS** record: the
   hash of the child's key-signing key. The parent signs the DS record with
   its own key, like any of its data.
2. A resolver that holds a key of the parent can therefore check the DS
   record, then check that the child's DNSKEY matches it, then check the
   child's signatures with that key.
3. At the top, the root zone's key-signing key is not vouched for by
   anybody. Every validating resolver holds it, or its hash, as its *trust
   anchor*. The root's key was replaced once, in 2018, and ICANN has prepared
   its next replacement with a key generated in 2024.

One key known in advance, the root's, thus lets a resolver check any signed
answer in the world. Following the chain needs several more queries, which
the resolver caches like any other answer.

## Validation: secure, insecure, bogus

A validating resolver puts every answer into one of three states.

- **Secure.** An unbroken chain of signatures leads from the trust anchor
  to the answer. The resolver passes it on and may set the *authenticated
  data* flag, AD, in its reply.
- **Insecure.** The chain ends at a delegation without a DS record: the
  parent proves that the child is not signed. Most zones of the internet are
  insecure, and their answers are passed on unchecked, as without DNSSEC.
- **Bogus.** A signature is missing where the chain says there must be one,
  is outside its window of time, or does not match. The resolver does not
  pass the answer on, but answers **SERVFAIL**, as if the zone could not be
  reached. A forged answer becomes a failed lookup, never a wrong one.

## Proving that a name does not exist

An answer that a name does not exist has to be signed too, or an attacker
could deny any name. But a zone cannot sign an answer for every name that
might be asked. DNSSEC therefore signs the gaps.

- **NSEC** records chain the zone's names in order. The record at
  `alpha.example.org` says that the next name is `delta.example.org`, and
  is signed. Asked for `bravo`, the server shows this record: there is
  nothing between `alpha` and `delta`.
- **NSEC3** does the same with hashes of the names in place of the names,
  so that the chain does not hand out the zone's contents to anybody who
  walks it.

RFC 8198 lets a resolver use a cached NSEC record to answer every name in
its gap itself, without asking again. This *aggressive use* of the gaps
cuts the load a flood of random names puts on a zone's servers.

## Keys over time

A signed zone is a process, not a state. Signatures expire and have to be
made again before they do. Keys are replaced by *rollovers*, in which the
new key is published, waited for until every cache has seen it, used, and
only then is the old one withdrawn. A key-signing key's rollover also
involves the parent, which has to publish the new DS record.

A resolver can follow a change of the root's key by itself, as RFC 5011
describes: a new key the old one signs is accepted after it has been seen
for thirty days. A resolver can also take its trust anchor from its
software's updates instead.

## Caveats

- **DNSSEC proves origin, not secrecy.** Every question and answer stays
  readable on the path. Privacy needs an encrypted transport, which is the
  subject of the [DNS](dns.md) page.
- **The last hop is not covered.** A resolver validates; the stub resolver
  of a client usually does not, and believes the AD flag of whoever answers.
  The link between client and resolver has to be trusted or protected.
- **Validation depends on the clock.** A signature is valid only within its
  window. A resolver whose clock is far wrong, such as a machine with a
  dead clock battery, finds every signed answer bogus, including the name
  of the time server it would set its clock by. [Time, NTP and NTS](time.md)
  explains the circle.
- **Mistakes take a zone off the internet.** An expired signature or a DS
  record that no longer matches makes the whole zone bogus for every
  validating resolver: its owner's mistake looks like an outage.
- **Most of the internet is unsigned.** Many large zones publish no DS
  record. Their answers are insecure and are protected by nothing but the
  resolver's own care.
- **Signed answers are large.** They can exceed the datagram size and fall
  back to TCP, and they make a resolver that answers anybody a better
  amplifier for a flood.

## Where atomos uses it

- The resolver of every network an atomos machine provides, Unbound,
  validates every answer against the root's key, which Debian's
  `dns-root-data` carries and a new image renews. A forged answer is refused
  for the machine and for every client it serves.
- A project can switch validation off, `dns.dnssec: false`, and every build
  then warns. [Acknowledge a warning](../../guides/projects/acknowledge-a-warning.md)
  describes how a project accepts a warning with its reason.
- Unbound refuses an unsigned answer where the parent zone says that the
  zone is signed, and uses cached NSEC records aggressively.
- Validation is what gives the [DNS threat protection](../../concepts/dns-threat-protection.md)
  its ground: a feed can refuse a name, but only DNSSEC proves that an
  allowed name's answer is the owner's.
- An atomos machine does not yet hold validation back until its clock is
  set. A machine whose clock is far behind refuses signed answers until
  the time service has set it.

## Specifications

- [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033), *DNS Security
  Introduction and Requirements*
- [RFC 4034](https://www.rfc-editor.org/rfc/rfc4034), *Resource Records for
  the DNS Security Extensions*
- [RFC 4035](https://www.rfc-editor.org/rfc/rfc4035), *Protocol
  Modifications for the DNS Security Extensions*
- [RFC 5155](https://www.rfc-editor.org/rfc/rfc5155), *DNS Security (DNSSEC)
  Hashed Authenticated Denial of Existence*
- [RFC 5011](https://www.rfc-editor.org/rfc/rfc5011), *Automated Updates of
  DNS Security (DNSSEC) Trust Anchors*
- [RFC 8198](https://www.rfc-editor.org/rfc/rfc8198), *Aggressive Use of
  DNSSEC-Validated Cache*
- [RFC 9904](https://www.rfc-editor.org/rfc/rfc9904), *DNSSEC
  Cryptographic Algorithm Recommendation Update Process*
- [DNS Security Algorithm Numbers](https://www.iana.org/assignments/dns-sec-alg-numbers),
  IANA's registry of the algorithms, with RFC 9904's recommendations
- [RFC 9364](https://www.rfc-editor.org/rfc/rfc9364), *DNS Security
  Extensions (DNSSEC)*, the overview of the documents that define it

## Related

- [DNS: names, resolvers and zones](dns.md), the system DNSSEC protects
- [Digital signatures](../cryptography/signatures.md), what a signature
  proves
- [Time, NTP and NTS](time.md), the clock every signature is judged by
- [Certificates and TLS](../cryptography/certificates-and-tls.md), a chain
  of trust of another kind
