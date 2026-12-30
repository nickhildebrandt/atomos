# 0321 -- The EU Trusted List as the trust anchors of signatures: `atomos-trusted-list`

**Date:** 2026-12-23 · **Status:** proposed 2026-12-23 by the trustedlist
block (roadmap M22.206; the PDF engine's PE-17b), for the coordinator's
review · **Paragraphs:** §4, §5, §5d rules 11 and 17, §7, §7a, §12 (amended
2026-12-30)

## Context

A signature of a PDF is judged against trust anchors. The coordinator
decided the anchors on 2026-12-22 (the PDF engine's question Q5, decision
0254 section 7 as pdfsyntax lands it): **the EU Trusted List and the
organisation's own CA** -- not the web's authorities (`ca-certificates`,
another purpose) and not Adobe's list (not redistributable). The research
(`pdfengine-research.md` Q5, strand D section 6.8) left open whether the
list is verified by atomos or only pinned by a hash; the brief of this
block settled it: **verified at build**. A list nobody verified would make
the anchors whatever a download said.

The EU Trusted List is not one file. The Commission publishes the list of
the lists (LOTL, `https://ec.europa.eu/tools/lotl/eu-lotl.xml`), which
points at each territory's list; every list is XML of ETSI TS 119 612
(V2.x) with an enveloped XAdES signature (ETSI EN 319 132-1, baseline B).
The LOTL is signed by certificates the Official Journal of the EU names; a
territory's list by the certificates the LOTL's pointer to it names.
OpenSSL verifies no XML signature, and no XML library is linked: an XML
signature is a structure around cryptography, like the CMS of decision
0254 (Q3), which CONTRIBUTING §4 lets atomos write, every primitive
OpenSSL's.

## Decision

1. **Exclusive XML Canonicalization 1.0 in `atomos-xml`** (W3C
   Recommendation of 18 July 2002, without comments): the reader keeps the
   document as written (`atomos_xml::document`: prefixes, declarations,
   attributes in order, text between elements, processing instructions,
   each element's place in document order), and `atomos_xml::canonical`
   renders the one subset shape an enveloped signature names -- the whole
   document or one element's subtree, at most one element left out --
   with the InclusiveNamespaces PrefixList. There is one walk through the
   tokeniser: `atomos_xml::read`, the resolved tree every other reader
   takes, is now made from the document as written, so the bounds and
   refusals are the same for both. An element's and an attribute's
   namespace is resolved from the declarations as the document records
   them, their references resolved -- the namespace canonicalisation
   renders -- so a URI spelled by a character reference names the same
   namespace to the reader and to the signature, and no part of a signed
   list can be put out of the reader's sight by spelling.
2. **A certificate and a signature verified by its key in
   `atomos-cryptography`** (`certificate`): one certificate read whole,
   no byte after it, its outer structure re-encoded by OpenSSL to the
   bytes received -- the `tbsCertificate` within is kept as received, as
   OpenSSL caches it, and is what the issuer's signature covers --, the
   digest of the certificate and of its key, the subject's country, and
   RSASSA-PKCS1-v1_5, RSASSA-PSS (an `id-RSASSA-PSS` key among them) and ECDSA with the
   standard's digests. The algorithm is the signer's, so it is held to a
   floor instead of the policy's row for what atomos signs: RSA of at least
   2048 bits, ECDSA on P-256, P-384 and P-521, SHA-256, -384 and -512; a
   signature beneath it is refused by name.
3. **A leaf crate, `atomos-trusted-list`**, with four modules:
   - `signature`: the profile of TS 119 612 clause 5.7.1 held exactly --
     one `ds:Signature` in the root; exclusive canonicalisation; exactly
     two references, the whole list through exactly the enveloped-signature
     transform and exclusive canonicalisation, and the signature's own
     `xades:SignedProperties` by an `Id` no other element carries; the
     signer the certificate of `ds:KeyInfo` whose digest the signed
     properties' `SigningCertificate(V2)` names; one
     `xades:QualifyingProperties` whose `Target` names the signature's `Id`;
     every reference with its `URI`; the signer one the caller trusts by the
     SHA-256 of its DER; an ECDSA value two integers as long as the curve's
     order. Anything else is refused by name
     before a digest is believed (signature wrapping: Somorovsky et al.,
     USENIX Security 2012).
   - `list`: the list read into types -- scheme, issue, next update,
     pointers with their signers, and the providers' services of the kinds
     a signature is validated by (qualified certificates, a national root,
     qualified OCSP and CRLs, the three kinds of time stamps), each with
     its certificates and its status history, each status with the
     qualifications of clause 5.5.9.2 it carries (below). A list is held
     back (`Unverified`) until its signature verifies: the LOTL against the
     signers pinned in `data/lotl-signers`, a territory's against those the
     verified LOTL names for it. A status, qualifier or criterion the
     reader does not know refuses the list; of two history entries from
     one instant, the one written nearer the current information is kept
     (TS 119 612 writes the history newest first; France's, the
     Netherlands', Romania's and Liechtenstein's lists write such pairs,
     the others held for no instant); a service whose history holds a
     status later than its current one is refused by name, since clause
     5.6 makes the current status the latest and which one held is then not
     known (no list of LOTL 400 writes one). A service's identity that is
     no certificate refuses the list -- each is read once, and its key's
     digest kept --, and the anchors assembled are read back from their
     file before they are given: the build ships nothing the image's
     reader refuses.
   - `anchors`: what an image ships, typed, as plain text a line a fact,
     read back at run time by one reader that reads no XML -- the
     territories with their services, each territory without a list
     acceptable named `missing`, and the organisation's certificates; each
     certificate read once, a line that holds no certificate refused by
     its number. And the judgment (`Anchors::judged`): an issuer is granted
     only by a service of the kind asked holding its key whose status at
     the signing time counts as granted, a period holding from its
     instant, inclusive, to the next one's. Before eIDAS applied (1 July
     2016, 00:00 UTC) `undersupervision`, `supervisionincessation`,
     `accredited` and `setbynationallaw` count as granted, as ETSI TS
     119 615 maps those statuses; from then on `granted` alone. A grant is
     `Granted` where the period carries no qualification and `Conditional`
     where it carries one: the qualifications of clause 5.5.9.2 (the 13
     qualifiers -- `QCWithSSCD`, `QCForESig`, `NotQualified` and the
     others -- under a criteria list asserting `all`, `atLeastOne` or
     `none` of key usage bits, policy identifiers, extended key usages,
     subject attributes and nested lists) are read and shipped whole, and
     until they are judged against the certificate (roadmap M22.307) the
     validator says "qualified" for no certificate whose service carries
     one. An issuer matched by no grant is `NotGranted` where its
     territory's list is among the anchors and `Unknown` where it is
     missing -- by its subject's country, Greece as the EU's `EL` and the
     United Kingdom as `UK` -- or where it names no country and some list
     is missing: the validator never says "not qualified" for "not
     known". The period's usages (`ForeSignatures`, `ForeSeals`,
     `ForWebSiteAuthentication`) are shipped for the validator to apply.
   - `instant`: XML Schema's `dateTime` as the lists write it, in UTC.
4. **The LOTL's signers are the six certificates OJ C/2026/1944 (15 April
   2026) publishes**, pinned by the SHA-256 of each. The publication's
   text, fetched from the Publications Office, is a test fixture, and a
   test holds the pins to the certificates its annex prints and the
   LOTL's location to the one it names. Pinned by digest, not by
   certificate, because the pins are what the crate compiles into every
   image, and the certificates name Commission staff: a digest pins the
   same trust and ships no personal data. The test fixtures -- the
   publication and the LOTL, which carry those certificates as published
   -- are kept in the repository to hold the code to the real documents
   and are shipped in no image. A change of the signers is a change of
   the file, reviewed like code, and of the fixture it is held to.
5. **A list is believed while it is current** (the coordinator,
   2026-12-23): its signature is its authenticity, whatever the
   transport, so a list fetched over HTTP verifies like one over HTTPS;
   and a list verified is still refused when its next update lies before
   the build's instant (`SOURCE_DATE_EPOCH`), when it is closed (no next
   update), or when its sequence number is below the highest the lock
   list took before under a signer its authority still names
   (`List::current`; amended 2026-12-30, below). A territory without a
   list acceptable is shipped as missing by name, and the validator says
   so for a certificate from there; no territory fails the whole build.
6. **The organisation's own CA** is a second set of anchors in the same
   file, `organisation` lines, handed in by whoever assembles the anchors.

## What the measurements say

Measured on 2026-12-23 on the build host, a release build, against the
LOTL of sequence number 400 and every territory's list it points at in
XML, as served that day:

- **30 of the 31 lists verified**, and the LOTL. Cyprus's address answers
  every client with a web application firewall's challenge page (`403`,
  HTML), here and from a build VM; Slovakia's list is published at an
  `http://` address alone, its `https://` host showing an expired
  certificate (it verified, fetched over HTTP); Portugal's reset the
  connection on three attempts, here and from a build VM, and answered on
  the next five.
- The signatures: RSA with SHA-512 (24 lists), RSA with SHA-256 (Iceland,
  Italy), ECDSA (Hungary with SHA-256, Greece and Slovenia with SHA-512),
  RSA-PSS with SHA-256 by an `id-RSASSA-PSS` key (Germany).
- Reading and verifying the 29 lists fetched in the first pass (32 MB)
  took 0.92 s; their anchors are 8.9 MB of text, 16,134 lines, read back
  in 14 ms.
- The 16 cases of the canonicalisation's lab are rendered byte for byte
  alike: 13 of atomos's own, made by libxml2 2.9.14 through lxml 5.4.0
  (the canonicaliser xmlsec1 links), and three of W3C's interoperability
  case `merlin-exc-c14n-one` (the object whole, the object under the
  PrefixList `bar #default`, and the `SignedInfo`), held to the outputs
  W3C published. libxml2 through lxml renders the first and the third
  alike too; the second it renders without the default namespace, as
  lxml does not pass `#default` on.
- OJ C/2026/1944's annex prints six certificates; their SHA-256 are the
  six pins, and it names the LOTL at
  `https://ec.europa.eu/tools/lotl/eu-lotl.xml`.
- The 30 lists of LOTL 400 that verified carry 2,806 `Qualifications`
  elements and 2,755 qualifications are kept with the services kept: 13
  qualifiers, criteria lists asserting `atLeastOne` 2,014 times, `all`
  839 and `none` 52, 99 of them nested; the other criteria are extended
  key usages and subject attributes alone. Policy identifiers are
  written plain, as `urn:oid:`, as `oid:` (Italy's) and with spaces
  around them (Spain's, France's); the reader keeps the bare identifier.
  The anchors of all 30 are 9.46 MB, assembled in 244 ms and read back in
  212 ms, equal.

## Alternatives

- **Pinning the lists by a hash alone**, unverified: refused by the brief
  and by the reason above; a hash says only that the file is the one
  downloaded.
- **xmlsec1 or libxml2 linked:** a second XML stack beside `atomos-xml`
  (decision 0248) and a C library for a structure CONTRIBUTING §4 lets
  atomos write; held instead to libxml2's output as the lab.
- **Verifying at run time:** the validator would read XML from the network
  or the disk in its helper; at build, the image carries typed data and the
  run time reads no XML.
- **Pinning the LOTL's signers as certificates:** the same trust, and
  personal data -- Commission staff's names -- compiled into every image.
- **Taking the pins from the LOTL's pointer to itself:** the LOTL would
  vouch for its own signers; the Official Journal is the publication the
  Commission makes for that purpose.

## Decided by the coordinator (2026-12-23)

- **Where the lists come from:** the signature is the authenticity,
  whatever the transport; a stale, closed or older list is refused, a
  territory without an acceptable list is shipped as missing by name and
  said unknown by the validator, and no territory fails the whole build
  (decision 5 above). The build step that fetches the lists through the
  lock list, holds each with `List::current` and lays the file down with
  the signature validator's component is roadmap M22.308; which images
  carry the anchors is the validator's component's (the Document
  Viewer's).
- **Before eIDAS** and **the qualifiers of clause 5.5.9.2**: both read now
  (decision 3). Judging a qualification's criteria against a
  certificate -- its key usage, policies, extended key usages and subject
  attributes, and the `QcStatements` of its qualifiers -- is roadmap
  M22.307; until it lands, `Conditional` stands for every service that
  carries a qualification.

## Consequences

- `atomos-xml` keeps the document as written; its resolved tree is made
  from it. `read`'s bounds are the same, with processing instructions now
  counted against the bound of elements (they are kept); its refusals
  gain two: a namespace declaration's value is read as an attribute's
  value is, so an undeclared entity in it is refused; and a processing
  instruction that is no UTF-8 is refused. Every reader of escl, the
  OpenRaster stack and the other XML formats is held to these.
- `atomos-cryptography` verifies signatures others made, by a certificate.
- The fuzz targets `read_trusted_list`, `canonicalise_xml` and
  `read_trust_anchors` hold the three readers.
- The validator (M22.205) reads the anchors with `Anchors::read` and judges
  with `Anchors::judged`, says the age of the anchors from the issues they
  carry, and says a missing territory's certificate unknown.
- The build step (M22.308) holds every list with `List::current` against
  `SOURCE_DATE_EPOCH` and the lock list's sequence numbers, each kept with
  the signer it was taken under (`Locked`, amended 2026-12-30).

## Amended 2026-12-28 (trustedlistport): one certificate, and the foreign algorithms

The block was written on rust-openssl directly and laid on no line; it is
carried onto `atomos-openssl`, the one boundary to OpenSSL (decision
0261), and onto `atomos-xml` as develop has it since, with these changes
to decisions 1 and 2:

- **One certificate.** `atomos-cryptography` keeps one `Certificate`,
  the one that issues and verifies chains: decision 2's reading and
  verifying are its methods -- `read_der`, now held to DER for every
  caller (no byte after it, the outer structure re-encoded to the bytes
  received); `digest` of its DER by the digest a format names
  (`digest::Sha2`, the crate's one type of a format's SHA-2); `key_digest`;
  `subject`; `country`; and `verifies`. No second certificate type, and no
  crate but `atomos-openssl` calls OpenSSL.
- **The foreign algorithms by type** (the owner, D-20261224-1413-3: a
  signature someone else made is verified with every algorithm in common
  use, RSA-PSS and P-521 included; atomos signs with its highest standard
  alone). `certificate::Algorithm` -- PKCS #1 v1.5, PSS and ECDSA over a
  `Sha2` -- is taken by a key's one verification of a named algorithm,
  `PublicKey::verifies` (the coordinator's ruling of 2026-12-28), which
  `Certificate::verifies` calls through the certificate's key and of
  which `PublicKey::verify_rsa_with`, OpenPGP's PKCS #1 v1.5, is a case;
  by nothing that signs;
  the floor is the policy's row `Purpose::ForeignSignatures` (EX-5), its
  profile `FOREIGN_SIGNATURES` the code reads: RSA of 2048 bits and more,
  ECDSA on `NistCurve`'s P-256, P-384 and P-521. In the binding, P-521's
  identifier, the kind of a key restricted to PSS and PSS's padding are a
  class of their own, verified and never made (decision 0261's table of
  what the binding offers), and PSS is set by a verifier's
  `set_rsa_pss` alone: a signer has no such setter. An ECDSA signature's
  two integers are written as DER by the crate's one DER writer
  (`public_key::ecdsa_signature`), not by OpenSSL's `ECDSA_SIG`.
- **The document on develop's reader.** `atomos-xml`'s reader had since
  gained places (`Location`), a comment kept for the element after it,
  `read_declared` and the refusals of XML 1.0's fatal errors; the document
  as written carries them all (each element's place and comment), and
  `read` and `read_declared` resolve it, so decision 1's one walk holds.
  Of the refusals decision 1 named, a processing instruction that is no
  UTF-8 is refused by the reader's own check that the whole document is
  UTF-8; the bound of elements counting processing instructions and an
  undeclared entity in a namespace declaration's value remain this
  decision's.
- **Reserved namespaces on the value resolved.** A namespace declaration
  is judged by the namespace its value resolves to, so that a reference
  spells neither of XML's reserved namespaces past the reader's check
  (Namespaces in XML 1.0, section 3); a prefix bound to no namespace
  (`xmlns:p=""`), which only XML 1.1 allows, is refused with them.
- **The signer's validity at the build's instant** (the coordinator's
  ruling of 2026-12-28, on the block's review): a list whose signer's
  certificate is not valid at `SOURCE_DATE_EPOCH` -- before its
  `notBefore` or after its `notAfter`, both included as RFC 5280 says --
  is refused by `List::current`, by the certificate's subject, its
  SHA-256 and the day it begins or ends (EN 319 102-1's check of the
  signer). The pinned signers of the list of the lists expire from
  2027-04-26 on; a list one of them signs after that is refused until
  `data/lotl-signers` follows the Official Journal's next publication,
  rather than believed on a key nobody guards as a live one.

## Amended 2026-12-30 (boundedhighest): the lock kept per signer

Decision 5 held a list to the one sequence number the lock list took
before, whoever signed it. attack-r18 (finding attack-r18-2) showed what
that keeps: whoever holds a copy of one territory's signing key signs a
list numbered `u64::MAX`, the build takes it -- its signature holds -- and
every later genuine list of that territory is refused as older, also
after the list of the lists names another signer, until the lock list is
edited by hand. It is TUF 1.0.37's fast-forward attack (section 5.3.11),
whose remedy there is to forget the version numbers kept when the keys
that signed them are rotated. CONTRIBUTING §12 states the rule for every
value a reader keeps from signed or peer input (C-KEPT-1); here it reads:

- **A lock is a sequence number with its signer.** The lock list keeps
  each number with the SHA-256 of the certificate of the list it was
  taken of and that list's territory
  (`atomos_trusted_list::list::Locked`, made by `List::locked` from the
  list taken, or read back from the lock list with all three), never a
  number alone.
- **A list is held to the highest number locked under a signer its
  authority names now** -- the pinned signers for the list of the lists,
  the list of the lists' for a territory's, both as the list was verified
  against them (`List::current`). TS 119 612 counts on across one
  territory's signers (clause 5.3.2: never re-cycled to a value lower than
  the list in force), and the list of the lists often names two or more
  at once, so a list older than one taken under any of them is refused.
- **A lock taken under a signer the authority no longer names stops
  counting.** That is atomos's re-base, a departure from TS 119 612,
  which states none: the territory's next list after a change of signer
  is taken whatever number a signer named no more locked. A replay of a
  genuine list of a signer no longer named is refused all the same, by
  its signature, as the list of the lists names that signer no more.
  What the departure costs: once a signer is no longer named, a genuine
  but older list of a signer still named, signed before the dropped
  signer's newer one, is taken again where its own number is above every
  lock under the signers named -- only while its next update has not
  passed, so for the weeks a list is issued for at the most, and only of
  a signer the territory still trusts. That is the price of a re-base
  that needs no hand on the lock list; refusing it would need the order
  of every signer's lists, which TS 119 612 does not give.
- **A lock is of its territory.** Each entry names the territory of the
  list it was taken of, and a list is held to its own territory's
  entries alone, so that a signer two territories name, or a lock list
  given whole, carries no territory's number over to another's.

REQ-SIGN-159 says it. The build step that keeps the lock list (M22.308)
writes and reads its entries as `Locked`, so that no number is kept apart
from its signer.
