# 0346 -- Certificate profiles: one encoder, the profile chosen by purpose

**Date:** 2026-12-24 · **Status:** proposed 2026-12-24 (pkiprofiles), for
the coordinator's intake · **Paragraphs:** §3 (cryptography's one crate),
§7a rule 17 (the owner table) · roadmap M18.1, M18.3 ·
[Q-345](../QUESTIONS.md#settled), [Q-365](../QUESTIONS.md#settled),
[Q-485](../QUESTIONS.md#settled), [Q-202](../QUESTIONS.md#settled),
decisions [0074](0074-the-cryptography-crate.md),
[0098](0098-versions-pushed-without-a-management-server.md),
[0261](0261-atomos-openssl-the-one-openssl-boundary.md) · the
architecture reviews r11 (R11-6) and r39 (R39-10)

## Context

Until this decision atomos made X.509 certificates in four places with
four vocabularies: `atomos-cryptography`'s `certificate::issue` (the
internal CA in the vault, the test world, the Secure Boot signer), the
vault's own `Purpose` of servers, peers and clients over it, a
self-signed certificate per name in the TLS module (the receiver of
pushed versions and the tests' servers), and an administrator's
admission certificate built field by field in the TLS module. Each said
for itself which key usage, extended key usage, names, constraints and
lifetime a certificate of its purpose carries, and the internal CA's
algorithm and lifetimes were written in code beside the policy row that
stated them (a root of ten years from now ends in 2036, past the row's
2035-12-31). The CA that Q-345 makes one service needs one place where
what a certificate of each purpose is gets said.

OpenSSL is linked by `atomos-cryptography` alone (0261, CONTRIBUTING
§3), so the encoder of a certificate stays there; what a certificate of a
purpose says is policy of the CA, and belongs beside it.

## Decision

1. **One encoder.** `atomos_cryptography::certificate::issue` is the one
   code of atomos that makes an X.509 certificate. Its request is typed:
   a subject's common name or none (then its alternative names are
   critical, RFC 5280 4.2.1.6), an `AlternativeName` of a DNS name, an
   address or a URI, a `Role` (an authority with its path length, or a
   leaf), an `ExtendedKeyUsage`, a permitted DNS subtree with every
   address excluded, and an `Issuer`: the key itself, an authority's
   certificate and key, or a key known by name alone (an administrator's).
2. **Profiles, chosen by purpose, in `atomos-pki`.** A
   `atomos_pki::profile::Profile` names what a certificate is for --
   the project's root, an intermediate for one `Usage` (serving, peering,
   client), a machine's leaf, a workload's X.509-SVID, an administrator's
   admission, a receiver's pinned certificate, a Secure Boot signer's,
   and the test world's authority and server -- and `profile::issue`
   turns it into the encoder's request. It refuses before anything is
   signed: an issuer of the wrong kind; a leaf under an intermediate of
   another usage than its own, a workload's SVID under any but the peers'
   (it serves both ends, and OpenSSL holds every intermediate's extended
   key usage to the handshake); a leaf's name that is an address, no
   host's name, or outside the project domain; a workload's SPIFFE ID of
   another trust domain, or one without a path (X.509-SVID, 2); a
   lifetime past its profile's bound. A machine's leaf has no subject:
   its names are its alternative names alone, critical, so that a
   machine's name of 63 bytes fits (a common name holds 64 in all).
3. **By construction.** The encoder is a refused method everywhere but
   `atomos-pki`'s profiles (ci/owners.tsv, Clippy's
   `disallowed-methods`): the test world's TLS server in the crate below
   the profiles and the breakers that sign what no profile would say why
   in an `expect`.
4. **The policy's algorithm and lifetimes, for the project's chain.**
   The project chain's profiles -- root, intermediate, leaf, workload --
   read `atomos_cryptography::policy::INTERNAL_CERTIFICATES`: ECDSA P-384
   with SHA-384 (Q-202), a root ten years and never past 2035-12-31 (NIST
   IR 8547), an intermediate a year and never past its root, a leaf or an
   SVID never past its intermediate, 159-bit serials. No crate writes them
   again. The profiles outside the chain -- the admission (an hour, the
   receiver's `admission::LONGEST`), the receiver's pinned certificate
   (a day), the Secure Boot signer and the test world's -- hold no policy
   row yet: their key is the caller's and their lifetime the profile's
   own, until their rows say otherwise (What waits).
5. **The project domain is the constraint** (Q-365):
   `atomos_pki::domain::ProjectDomain` holds the domain to a host's name
   (RFC 1123, the last label never of digits alone), and its matcher
   permits a name label by label, case-insensitively -- a text's suffix
   alone never. The root and every intermediate carry it as their name
   constraint -- the DNS subtree, and the one host a URI may name, the
   SPIFFE trust domain -- every address excluded, so that OpenSSL itself,
   in any verifier that trusts the root, refuses a name or an SVID outside
   it; the profiles refuse a leaf outside it; and a verification holds a leaf to it beside OpenSSL's own check,
   so that a chain to an anchor without the constraint vouches for no
   name outside it either: a host's leaf names host names alone, at least
   one, and OpenSSL never takes a subject's common name for a host
   (`X509_CHECK_FLAG_NEVER_CHECK_SUBJECT`).
6. **SPIFFE IDs** (`atomos_pki::spiffe::SpiffeId`) are read to the
   SPIFFE ID standard's grammar and refused rather than normalised; a
   workload's ID is of the project domain's trust domain.
7. **Chain verification for a profile** (`atomos_pki::verification`):
   OpenSSL's verifier against the anchors named and nothing else, asked
   the profile's handshake -- every extended key usage of the chain held
   to it, an intermediate's included -- and the host name; then the
   project domain's matcher, and a workload's one SPIFFE ID.
8. **The vault keeps custody, the profiles say the content.** The vault's
   `authority` module keeps the root's entry and the moments of issuing;
   its `Purpose` is gone into `atomos_pki::profile::Usage`. The receiver
   of pushed versions shows the pinned profile's certificate, made by its
   caller and handed to `tls::Receiver::new`, which a CA-issued
   certificate (M18.32) replaces without a change to the receiver.

## Consequences

- A certificate of a purpose is made one way; a reviewer reads one
  profile to know what every certificate of it says.
- A root made today ends on 2035-12-31, not ten years on: the policy row
  holds.
- The keyring refuses to issue a leaf for a name outside the instance's
  domain at the start, where before it issued one that verified nowhere.

## What waits (named for their rows)

- **The Secure Boot signer's key: a contradiction for the owner.** The
  policy's `SecureBoot` row (`policy.rs`, phase 2 item 13, Planned) says
  "RSA-4096; RSA-3072 for a machine whose firmware refuses 4096; never
  RSA-2048". Its own standing exception Ex1 says "UEFI 2.10 requires
  RSA-2048 alone". The code makes RSA-2048 db keys
  (`atomos-engine/src/secure_boot.rs`, citing Q-202) with no end. The
  firmware's side, by its source: the UEFI Specification 2.10 names
  RSA-2048 in its signature types -- `EFI_CERT_RSA2048_GUID` among the
  signature database's types (section 32.4.1) and
  `EFI_CERT_TYPE_RSA2048_SHA256` for authenticated variables (section 8.2)
  -- and requires no larger key; whether a firmware takes an X.509 db
  entry of a larger RSA key is the firmware's own (the row's "RSA-3072 for
  a machine whose firmware refuses 4096" presumes per-machine records).
  This block changes no key: the row, Ex1 and the code need one answer,
  the owner's, through the coordinator. Until then the
  `SecureBootSigner` profile takes the key its caller makes. (The section
  numbers are as recalled here, not re-read against the specification's
  text in this block.)

- **A project domain of one label refused** (the coordinator's ruling on
  Q-365, 2026-12-24: a registered domain or `home.arpa`, never `com` or
  `localhost`, whose constraint would permit every name below it). It
  waits on the test world: atomos-node's tests reach their receiver as
  `https://localhost:<port>`, and a name under `home.arpa` resolves on no
  build machine; how they reach it by such a name is asked.
- **Revocation lists** (M18.3's CRLs, M18.15): `atomos-openssl` binds
  none of OpenSSL's CRL calls yet; the encoder gains them in its one
  pattern (a generated declaration, one checked wrapper).

## External oracle and proof (fix round of 2026-12-24)

- **x509-limbo** (C2SP, Apache-2.0) is the verifier's external oracle:
  `crates/atomos-pki/tests/limbo.rs`, an oracle group of the mechanism
  stage behind the crate's `network` feature, fetches the corpus at a
  fixed revision and holds it to its SHA-256, judges every case the
  verifier can be asked -- a server's or a client's chain, a DNS name or
  none, without a chain depth or a revocation list -- and compares the
  verdicts; where they differ, `tests/fixtures/limbo/divergences.tsv`
  says why, and the list is held exact.
- **A Kani harness** of the matcher, `the_matcher_is_the_subtree_rule`
  under `#[cfg(kani)]` in `domain.rs`: every ASCII domain and name up to
  its bound against RFC 5280's subtree rule. Kani runs on the router's
  VM alone, in no stage (Q-642, M0.140); the exhaustive enumeration,
  the properties and the differential against OpenSSL's own constraint
  check stay the stages' tests of the matcher.

## A cluster's authorities (fold of 2026-12-25)

*Amended 2026-12-25 (foldtrainb, the fold of train B):* the k3s clusters
of [decision 0148](0148-k3s-the-cluster-of-a-site.md) landed beneath
this decision with five authorities of their own, each signed by its own
key and signing in its own name too (`digitalSignature` beside
`keyCertSign` and `cRLSign`, the encoder's `Role::AuthorityAndSigner`).
They are a tenth profile, `Profile::ClusterAuthority`: signed by its own
key, an authority with none below it, no names and no constraint, held
to the root's lifetimes (ten years, never past 2035-12-31), so that no
code beside the profiles says what a cluster's authority carries. The
clusters' authorities lived ten years from their making before, past the
policy row's last day, as the project's root did.

## Every alternative name read before it is written (2027-01-02)

*Amended 2027-01-02 (pkinames; findings norms-r45-2, norms-r45-3 and
norms-r59):* the test world's server profile wrote any text it was given
as a `dNSName`, an empty one and `bad name_` among them, which RFC 5280
(4.2.1.6) forbids and GnuTLS's `certtool` refuses to read, and the
certification request's writer shared the encoder's form of a name. Now
the encoder's and the request's `AlternativeName::Dns` holds a host's
name read by DNS's one rule (`atomos_dns::name::HostName`, decision
[0271](0271-dns-s-wire-format-read-once.md)), so that neither a
certificate nor a request can carry an empty or unreadable `dNSName`;
an alternative URI is held to be an absolute URI of RFC 3986, and a
request asking for another name is refused as it is read
(REQ-CRYPTO-294). Every profile reads its names so: item 5's host's name
is that rule's -- its last label no number as `inet_aton(3)` reads one,
`0x7f` among them -- and the test world's server reads each name as an
address or a host's name and refuses any other. The
list of x509-limbo's divergences gives each reason for every chain the
verifier judges: the project's, the test world's and Mozilla's
content-signature chain, whose trust rests on the one root its caller
names and the checks beside it, and it names the admission's leaf where
that departs. GnuTLS's `certtool` is an oracle beside OpenSSL's for every
name the profiles write. The matcher's Kani harness,
`the_matcher_is_the_subtree_rule`, now reaches its names through DNS's
one rule, not the profile's own label check it was last run over: it
waits for its run on the router's VM (Q-642), while the stages'
exhaustive enumeration of the matcher, the property and the differential
against OpenSSL's constraint check judge the matcher as it is now.

## Alternatives not taken

- **The encoder in `atomos-pki`**: it would link OpenSSL, which 0261
  allows `atomos-cryptography` alone.
- **The profiles in `atomos-cryptography`**: the crate chooses
  cryptography; what a CA vouches for, in which domain, for which
  handshake, is the CA's policy, and its CRLs, SPIFFE IDs and
  verification belong with it.
