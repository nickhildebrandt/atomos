# 0322 -- CBOR, read and written once: `atomos-cbor`

**Date:** 2026-12-23 · **Status:** proposed 2026-12-23 by the cbor block
(architecture review r25, item R25-10), for the coordinator's review ·
**Paragraphs:** §4, §5, §5d rules 11, 17 and 28, §7, §7a rule 6

## Context

Four queued blocks each planned a CBOR reader of their own: the
attestation's evidence (03-attestation1, "deterministic CBOR, one
reader, one writer"), ACME's `device-attest-01` and its WebAuthn `tpm`
attestation object (47-acme), WebAuthn itself (47-identitycrypto3, "a
CBOR reader of atomos's own for the definite-length subset authenticators
write"), and the passkey store and its device relay, which read and write
CTAP2 (13-passkeystore, 14-passkeydevice). No CBOR crate was in the
workspace. The owner's rule of 2026-12-23, 03:09: never two pieces of code
for one format. So the codec comes first, once, and the four take it.

What they need of it, from their specifications:

- CTAP 2.1 section 8: every message in CTAP2's canonical form -- the
  shortest integers and lengths, definite lengths, a map's keys by major
  type, then length, then bytes, no tag -- "without duplicate map keys";
  four levels of nesting and a message size the authenticator states.
- WebAuthn Level 3: the attestation object, a map of the format, the
  statement and the authenticator data; and inside the authenticator data
  the credential's COSE key, followed by the extensions if there are any,
  so that the reader must say where the first item ends.
- atomos's evidence: a deterministic encoding, so that what is signed is
  one byte string for one value (RFC 8949 section 4.2.1).
- Every byte of these may come from anybody: an authenticator plugged in,
  a relying party, a peer.

## Decision

`atomos-cbor`, a crate depending on nothing of this project, holds CBOR
(RFC 8949) for every crate that reads or writes it. It does no input or
output.

- **Reading** (`read`, `read_first`): any well-formed data item of
  definite length, major types 0 to 7, in whatever serialisation its
  writer chose; integers from -2^64 to 2^64 - 1 exact; text held to
  UTF-8; half, single and double floats widened exactly on their bits, a
  NaN's payload kept. A caller states an `Admission`: the depth (arrays,
  maps and tags nested, the outermost counted, as CTAP2 counts its four
  levels), the most bytes the item may take, the tag numbers it admits,
  whether it admits floats, and the form it requires, if any; what CTAP2
  admits (four levels, the message size the authenticator states, no
  tag, no float, its canonical form) is stated once, `Admission::ctap2`,
  so that no two readers of CTAP2 admit different things. Refused,
  each with a fault of its own and the byte it was found at: an
  indefinite length; every way RFC 8949 appendix F lists of not being
  well-formed; text that is not UTF-8; a map's key equivalent to another
  (section 5.6.1: `0.0` and `-0.0`, one integer in two writings); a tag or
  a float not admitted; nesting or length past the admission. `read_first`
  reads the first item of a longer input and says the byte after it.
- **Tags**: refused unless a caller admits them by number; one admitted
  is read as its number and any content. The codec holds RFC 8949's
  generic data model alone: whether the content is what the tag's own
  definition asks (text for a date, tag 0; a byte string for a bignum,
  tags 2 and 3), and the tag's own preferred serialisation (section 3.4:
  a bignum without leading zeroes, and as an integer where one holds it),
  are the admitting caller's. `c2 42 00 01` reads as tag 2 over `h'0001'`
  and is reported in the deterministic form. CTAP2 admits no tag, and neither
  WebAuthn's objects nor COSE's keys carry one; a caller that admits one
  (the attestation's evidence, if its schema takes any) checks it.
- **Forms** (`Form`): `Deterministic`, RFC 8949 section 4.2.1's core
  deterministic encoding, keys in the bytewise order of their encodings;
  and `Ctap2Canonical`, CTAP 2.1 section 8's form, keys by major type,
  length and bytes, no tag. Both use the preferred serialisation at the
  generic data model, a float in the narrowest width that holds it
  exactly included, a tag's own being its caller's (above). The reader
  reports the first departure from each form it finds, reading in the
  input's order (`Forms`) -- an item's head and all inside it before its
  place among a map's keys, so not always the lowest byte that departs --
  and refuses the input at that same departure where the caller requires
  the form.
- **Writing** (`write`): one writer, the form one parameter; a map's keys
  put in the form's order by the one comparison the reader checks them
  with (`Form::compare_keys`). A tag in CTAP2's form is refused at the
  byte it would be written at.
- **Values** (`Value`): integers, bytes, text, arrays, maps (`Map`, each
  key once, held in one vector), tags, `false`, `true`, `null`,
  `undefined`, simple values of no meaning of their own (`Simple`, which
  cannot hold a reserved one) and floats (`Float`). Equality is section
  5.6.1's equivalence of keys.
- **Memory**: in proportion to the bytes read, never to a count a head
  states: a value is 32 bytes, every item takes at least one byte of
  input, and an array or a map grows as its items are read -- room made
  for a stated count, even capped by the bytes left, would be made by
  every container of a nesting at once, from the same bytes (255 levels
  over a mebibyte asked for 8 GB in the review of this block).

**Why no indefinite length.** Nothing atomos reads uses it: CTAP2's form
makes every item definite, authenticators write WebAuthn's objects in
that form, and the deterministic form forbids it. Refusing it removes a
second grammar from a reader of hostile input -- chunked strings, a
break that may stand only where an item could -- and every item's length
is known from its head before anything is allocated for it.

**CTAP2's floats.** CTAP 2.1 counts a float's width as part of its value
and changes no float's representation. This crate holds RFC 8949's data
model, where the width is the serialisation's, and holds a float to the
narrowest width in CTAP2's form too, so that in both forms an input is in
the form exactly when writing its value in it gives back the same bytes.
No command or response of CTAP 2.1 carries a float.

**The reference.** The differential test §7a rule 6 asks of every
implementation of an established format holds this crate to Python's
`cbor2` 5.6.5 as Debian 13 packages it (`python3-cbor2`, MIT): its
answers recorded once, with their origin, as fixtures beside the test
(`tests/fixtures/reference/`, recorded by `make-fixtures.py` there), so
that no foreign code is a dependency of anything, built or shipped
(D-20261227-1953, 2026-12-28). Where the two read, they read the same
value and stop at the same byte; where this crate refuses an item as not
well-formed or not valid, cbor2 refuses it too -- over every input of one
and two bytes and a spread of three, 2,048 serialisations of values
generated from RFC 8949 and IEEE 754 alone, and 2,048 bytes broken from
them. The differences are named in the test: this crate refuses
indefinite lengths, keys twice, tags not admitted and nesting past the
admission; cbor2 reads `f8 14` as simple value 20 and refuses `f8 18` to
`f8 1f` with an error of the wrong kind, reads a stray break as a value,
drops a half NaN's payload and quiets a single signalling NaN, merges
keys Python counts equal, and calls a length past 2^63-1 invalid where
the input is cut short. Until 2026-12-28 the reference was `ciborium`
0.2.2, a development dependency of this crate; its comparison found two
defects of ciborium's (`f8 14` to `f8 17` read as `false`, `true`, `null`
and `undefined`, against RFC 8949 section 3.3; a signalling NaN quieted
as it widens) and none of this crate's. cbor2's recorded answers compare
what ciborium's data model could not hold: simple values, `undefined`,
tags 2 and 3, and where each reader stops.

## Alternatives

- **A codec in each of the four blocks**: four readers held to four
  subsets, which the owner's rule of 03:09 forbids.
- **A crate from crates.io as the codec** (`ciborium`, `minicbor`,
  `serde_cbor`): `serde_cbor` is unmaintained. `ciborium` and `minicbor`
  read indefinite lengths and leave a key twice to their caller; ciborium
  writes a map in the order it is handed and sorts keys, where a caller
  asks, only in RFC 7049's length-first order (its `CanonicalValue`),
  neither RFC 8949 section 4.2.1's nor CTAP2's, and checks no input
  against a form; and it reads `f8 14` as `false` (see the reference
  above). Each would be a reader of hostile input held to bounds atomos
  does not set, wrapped in a second layer that checks what the first let
  through. A reader of hostile input is one atomos
  holds to its own bounds and fuzzes (decisions 0089 and 0271's
  reasoning, §7).
- **Two writers, one a form**: one writer whose form is a parameter keeps
  the two orders from drifting apart in anything but the order itself.
- **Reading indefinite lengths and normalising them**: a second grammar
  for an input no peer of atomos sends.
- **Holding a float's width, as CTAP2 counts it**: a value would then be
  written in more than one way in the deterministic form, or a float read
  wider than it needs could not be written deterministically at all.

## Consequences

Every CBOR item atomos reads is held to the same rules by one reader that
is fuzzed (`read_cbor`), property-tested (any serialisation of a value
reads as the value, and is in a form exactly when the form writes it as
the same bytes; a value written in a form reads back in that form) and
held to RFC 8949's appendices A and F, WebAuthn Level 3's attestation
objects of every format (section 16), CTAP's complete encodings of its
two commands and their responses (CTAP 2.0 section 6.1; CTAP 2.1 keeps
them in diagnostic notation alone) and CTAP 2.1's sample of a U2F
registration (section 10.2). The blocks that read COSE keys and attestation statements --
47-identitycrypto3, 47-acme, 03-attestation1, 13-passkeystore and
14-passkeydevice -- build on it, and none keeps a reader of its own. A
relying party that wants an attestation object read exactly as an
authenticator wrote it reads it with no form required: a foreign
authenticator's object in another order is read all the same, and the
departure is reported.
