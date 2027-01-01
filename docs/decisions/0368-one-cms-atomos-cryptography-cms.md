# 0368 -- One CMS: `atomos-cryptography::cms`, its DER of its own over OpenSSL's signatures

**Date:** 2026-12-25 · **Status:** proposed 2026-12-25 (block
codecowners), for the coordinator's acceptance; the coordinator's brief
asks for the module (archreview-r22 R22-8 and r23 R23-5, the owner's
23:56 switch, D-20261222-2356), how it is built is the builder's ·
**Paragraphs:** §4, §5d rule 17, §7, §7a · **Amends:**
[0037](0037-authenticode.md) (the `SignedData` is this module's),
[0074](0074-the-cryptography-crate.md) (a module, `cms`, and the crate's
private `der`) · **Builds on:**
[0261](0261-atomos-openssl-the-one-openssl-boundary.md),
[0254](0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
§7 · **Requirements:** REQ-SIGN-195 to REQ-SIGN-199

## Context

CMS's `SignedData` (RFC 5652; PKCS #7 version 1.5 before it) was written
in one place and planned in four more. `atomos-engine`'s `secure_boot.rs`
wrote two by hand -- Authenticode's, which firmware reads in a UKI, and
the one a kernel module carries after it -- on `engine/src/der.rs`, a
DER writer of its own. 03-pdfverify planned "atomos's own DER reader of
CMS", 04-pdfsign `atomos-cryptography::cms` for PAdES, ESS and RFC
3161's timestamps, 05-bootkeysets the PKCS #7 of EFI's authenticated
variables, and 47-planesigner1 the leaf certificate in every Authenticode
signature; none of them knew the others (archreview-r22, F-1). The
owner's PDF decision of 2026-12-22 23:56 makes a PDF signature ECDSA
P-384 today and adds a post-quantum co-signature once the PDF standard
publishes it; the review asked that the switch be a row of the policy,
not a project (P2), with the post-quantum signatures read from the first
day.

## Decision

**One module, `atomos_cryptography::cms`, reads and writes `SignedData`;
every format that carries one builds on it.**

1. **Moved, not written again.** `der.rs` is the crate's private `der`,
   its writer as it was and a reader added; Authenticode's
   `SpcIndirectDataContent`, its attributes and its `SignedData`, and the
   module signature's `SignedData`, are the module's, byte for byte what
   they were: the engine's tests against `sbverify`, OVMF, OpenSSL and the
   kernel's `sign-file` are unchanged. `secure_boot.rs` keeps the keys,
   what Secure Boot and the kernel ask of them and the module appendix's
   framing (`sign_module`, which leaves with the exit from Debian,
   archreview-r23), and asks `cms` for the structure. The PE half --
   what Authenticode covers, the certificate table -- stays
   `atomos_image::authenticode`'s. PKCS #1's RSA public key, which the
   PCR policy key is named by, is `key::PublicKey::rsa_pkcs1`, on the same
   `der`.
   *Amended 2027-01-01* (testsalonegone3; the coordinator's ruling of
   2026-12-29 19:05, code comes with what calls it): that method had no
   caller and is gone; the writer is the function
   `public_key::rsa_pkcs1`, whose bytes `public_key::rsa_fingerprint`
   hashes for the engine's and the TPM's PCR policy keys, on the same
   `der`.
2. **Its DER is its own; every digest and signature is OpenSSL's.**
   CONTRIBUTING §4 lets a structure around cryptography be written field
   by field, tested against the standard tool that reads it; Q-205 has
   OpenSSL do what it can. Here it cannot, measured on atomos-build19 on
   2026-12-25 with Debian's OpenSSL 3.5.10:
   - `atomos-openssl` binds no CMS and no PKCS #7: decision 0261 left
     both modules out. Binding them is symbols through the generator and
     the `deps/binding` job, a safe layer of `unsafe` under exception OS,
     and its tests -- for a library that still could not do the rest;
   - OpenSSL's CMS signs ML-DSA-87 only with signed attributes and a
     digest named (`-md sha512`; without it, "no default digest"),
     refuses ML-DSA without attributes ("provider signature not
     supported"), and knows no composite signature at all;
   - `CMS_sign` adds a signing time and S/MIME capabilities unless told
     otherwise, and orders what it writes by its own rules: Authenticode's
     and the module's bytes must stay the bytes `sign-file` and the
     firmware's verifier are held to (§13).
3. **The algorithm is data.** `policy::CmsSignature` names each signature
   a `SignerInfo` may be made with and the digests it may name;
   `policy::CMS` says which the reader verifies -- RSA PKCS #1 v1.5 over
   SHA-256 and ECDSA P-384 with SHA-384, as today's writers make them,
   ML-DSA-44, -65 and -87 as RFC 9882 puts them in CMS, and RFC 10073's
   composite as draft-ietf-lamps-cms-composite-sigs does -- and which the
   writer writes: RSA (EX-1) and ECDSA P-384 (0254 §7). **`written` is the
   owner's switch**: the day the PDF standard publishes the post-quantum
   co-signature, the composite is added to it and nothing else changes;
   the writer writes it already, under a profile with the switch set, and
   its tests prove it.
4. **A writer of signers anywhere.** A `Draft` is a `SignedData` before
   its signatures: it says what each signer signs (`to_be_signed`), takes
   signatures made elsewhere -- a TPM, a token, `atomos-signer` --
   (`finish`), or signs with keys held here (`sign`). A signer is named by
   issuer and serial number or by its key's identifier (version 3); a
   `SignedData` may have several signers, so a co-signature is a second
   signer. Signed attributes are the content's type and digest and nothing
   else (no signing time: the same bytes for the same content and key).
5. **A reader of DER in every value it reads.** `cms::read` refuses BER
   in the values it reads (an indefinite length, a length not in its
   fewest bytes, a set of digests, signers or attributes out of DER's
   order), any version but 1 and 3, a content type, digest or signature
   algorithm it does not know, parameters other than the standard's,
   revocation information, signed attributes without the content's type
   and digest or with a type twice, a signer's digest its algorithm is not
   made with or the `SignedData` does not list, and a content other than
   id-data signed without attributes -- each with its words and the byte
   it stands at. What it hands on whole it holds to its tag and its length
   and reads no further: a signer's issuer and serial number (a serial in
   more bytes than DER's fewest is taken as written, and names no
   certificate), the values of an attribute other than the content's type
   and digest, and the certificates it carries -- which it reads in the
   order they come, since OpenSSL's PKCS #7, and so `sbsign` and
   `osslsigncode`, writes them as an unsorted `SEQUENCE OF`.
   `SignedData::verify` believes the signer at an index of its own
   signers only over its content with a key of its algorithm, in a
   signature the policy verifies. A fuzz target, `read_cms`, feeds the
   reader.

### Threat model (the reader faces input from outside)

Nothing in production hands the reader bytes yet: `atomos install` holds
an Authenticode signature to the bytes its own writer makes for the db
certificate (`Vouching::vouches_for` rebuilds the `SignedData` with
`Draft::finish` and compares), and reads none. Its first reader from
outside is a PDF's signature (03-pdfverify), and later an EFI variable or
a timestamp reply. Spoofing: a signer is believed only by the key the
caller gives -- the reader trusts no certificate it carries, and
`certificate` merely finds the one the signer names, which the caller
trusts only once it has validated its chain. Tampering: the digest of the
content is compared with the signed attribute, and the signature is over
the attributes exactly as they were read. Repudiation: not the module's
(the PDF validator's report). Information disclosure: nothing secret is
read. Denial of service: each value is read once, a set's order checked
against the value before it and an attribute's type looked up among
those before it in a sorted set, so the time grows with the input no
faster than n log n and the memory in proportion to it; lengths beyond
four bytes are refused, and the reader is fuzzed. Elevation of privilege:
none; it runs in the process that asked, in the PDF verifier's confined
helper once 03-pdfverify builds it.

## Alternatives

- **OpenSSL's CMS, bound**: the measured limits above, and the cost of
  re-opening what decision 0261 closed.
- **RustCrypto's `cms` and `der`**: decision 0037's answer still holds --
  more crates for one structure -- and they would be a second reader of
  ASN.1 beside OpenSSL's for certificates.
- **The post-quantum part later**: the PDF switch would become a project
  again, and a post-quantum PDF signature would be unreadable until then
  (archreview-r22 P2).

## Consequences

- 03-pdfverify reads CMS through `cms::read` and adds what PAdES needs
  (the signing-certificate attribute, the timestamp token in an unsigned
  attribute, revocation information); 04-pdfsign adds the ESS attribute
  and RFC 3161's structures, and a person's ML-DSA key when the PDF text
  lists it -- the writer writes no pure ML-DSA today, as the policy has
  no ML-DSA key outside the composite (RFC 10073 section 9.3);
  05-bootkeysets writes EFI's `SignedData` with it (a bare `SignedData`
  without its `ContentInfo`, as `sbvarsign` writes it, is one function
  more); 47-planesigner1 carries the leaf's chain as the draft's
  certificates.
- What could not be read here is said: the text of RFC 9882 and of the
  composite draft was out of this lane's reach (its web access refused).
  RFC 9882's points are held to OpenSSL's implementation of it (fixtures
  it made, and the oracle tests); the composite's -- its identifier's
  parameters absent, SHA-512 as the CMS digest because it is the
  composite's pre-hash, the empty context -- follow the draft as the
  review summarised it, and the first lane that reads the draft checks
  them: each is one arm of `CmsSignature` or one constant of
  `signature.rs`.

*To drop it:* the module is `cms/` and `der.rs`; a replacement is held to
`openssl cms -verify`, OpenSSL's own ML-DSA `SignedData`, `sbverify`, the
firmware and `sign-file`, as this one is.
