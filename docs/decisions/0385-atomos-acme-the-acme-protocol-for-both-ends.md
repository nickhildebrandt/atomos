# 0385 -- ACME for both ends, as protocol alone: `atomos-acme`

**Date:** 2026-12-25 · **Status:** proposed 2026-12-25 by the acme block
(roadmap M18.5; the brief 47-acme, carrierbriefs2, archreview-r16 R16-7),
for the coordinator's review; amended 2026-12-28 (below: its messages are
atomos-http's, roadmap M3.326) · **Paragraphs:** §4, §5, §5d rule 11, §7,
§7a rules 6, 13 and 18

## Context

atomos CA's ACME server (Q-345, roadmap M18.7) and the client that renews a
device's certificate against a fresh TPM quote (Q-485; `atomos-certificate`,
roadmap M18.10) speak one protocol, RFC 8555, with three additions: ACME
Renewal Information (RFC 9773), so that a device renews in the window the
CA suggests; `device-attest-01` (draft-ietf-acme-device-attest), the
challenge a device answers with its TPM's attestation; and External Account
Binding (RFC 8555 section 7.3.4), with which an external client's ACME
client on a Linux machine atomos does not build binds its account (roadmap
M18.14). The edge's public names
(07-edgecertificates, held on the owner's answer hc-2) would take the same
client against Let's Encrypt.

Q-484 (the owner, 2026-12-16) dropped codes, single-use tokens and grant
files from a device's admission: a device is admitted by its TPM and the
administrators' admission register (the block cahost), never by a code. The research
(enrolment-state-of-the-art.md section 4.4) had made EAB the carrier of
that code; roadmap M18.5 still names EAB. Q-484 wins: EAB stays for the
clients a standard makes bind an account, and admits no device.

## Decision

One library crate, `atomos-acme`, both ends, protocol only: no input or
output, no clock and no randomness of its own -- the transport, the time,
the store and the randomness are the caller's.

1. **The objects** of RFC 8555 section 7.1 as typed values read and written
   by serde_json, as atomos reads JSON everywhere: a member the crate does
   not know is passed over (RFC 8555 section 7.1), an instant is RFC 3339,
   a refusal names its line and column (C-REFUSALS-1). Problem documents
   (RFC 7807) carry the ACME error registry's types and the HTTP status
   each is answered with.
2. **The JWS** of RFC 8555 section 6.2: the flattened serialization alone,
   one signature, no unprotected header, the payload attached, exactly one
   of `jwk` and `kid`, a nonce and the URL. Two algorithms, each ECDSA with
   the digest of its curve's strength: `ES384` on P-384, atomos's one
   classical curve, and `ES256` on P-256, what every PC Client TPM offers --
   a key inside a TPM signs with what the TPM offers (the policy's EX-3).
   Every signature, digest, MAC and base64url is atomos-cryptography's
   (decision 0074): its base64url reader is strict -- one text for one byte
   string -- and it gains the reading of a point's coordinates from a key
   (`public_key::ecc_point`), what a JWK writes.
3. **The client** is an automaton driven by its caller: it says what to
   send, how long to wait and which challenge to answer, and is handed
   each response. Its signer is a trait (`jws::Signer`) returning the two
   integers of an ECDSA signature, as a TPM gives them, so that the device
   signs through its TPM and the crate never holds a key. `badNonce` is
   answered by signing again with the refusal's nonce, at most three times
   in a row; a resource in processing is asked for again after its
   `Retry-After`, at most the plan's patience times.
4. **The server** is a pure function from a request, a `Store` and an
   `Authority` to a response and the work the caller is to do: a
   challenge's validation, an order's issuance, each settled by the caller
   when done. A request is verified before anything of it is believed --
   its media type, its form, the URL it was signed for, its nonce taken back once, the
   account its `kid` names, the signature by that account's key, the
   account valid -- and each resource is read only by the account it
   belongs to. Every transition of an account, order, authorization and
   challenge is a function of `status`, following RFC 8555 section 7.1.6;
   an order's and an authorization's state are derived from what they hold
   and the time whenever they are read, and a record the store lost is the
   server's failure, never left out. The authority judges a finalization's
   certificate signing request before the order is processing, so that a
   refused one is `badCSR` and leaves it ready. A nonce carries its own
   validity: a number the store draws, the second it was handed out and an
   HMAC-SHA256 over both by a key of the server's, good for the server's
   lifetime of nonces. The store keeps only the nonces spent, each until
   it would have run out, so that a flood of anonymous requests for nonces
   makes it keep nothing and drops no client's nonce, and what it keeps is
   bounded by the signed requests of one lifetime.
5. **`device-attest-01`** is implemented as draft-ietf-acme-device-attest-03
   writes it: the payload `{"attObj": ...}`, a WebAuthn attestation object
   of the `tpm` format, read by atomos-cbor in any definite serialisation
   and written by atomos in RFC 8949's deterministic form. atomos's devices
   add `atomosQuote` -- `TPM2_Quote`'s `TPMS_ATTEST` and signature by the
   same attestation key -- the extension both ends own (research section
   4.4). The qualifying data both `TPM2_Certify` and `TPM2_Quote` sign is
   the SHA-256 of the key authorization. The reader judges the form alone;
   the evidence is the CA's to judge on the TPM's verifier.
6. **ARI**: the certificate identifier of RFC 9773 section 4.1, the
   `renewalInfo` resource on both ends, a window whose end is after its
   start, and a renewal time drawn uniformly from it; `replaces` on a new
   order.
7. **EAB** with `HS256`, the policy's one MAC, for external clients
   alone (roadmap M18.14): an ACME client on a Linux machine atomos does
   not build -- lego, whose account key is `ec256` unless told otherwise
   (v4.21.0 `cmd/flags.go` 97-100, `cmd/setup.go` 32-33) and which binds
   with `--eab --kid --hmac`; the directory's `externalAccountRequired`
   makes the server refuse an account without one. The server verifies a
   binding and the client makes none: a device is admitted by its TPM and
   carries no code (Q-484), and an external client brings its own.
8. The server's reference store and authority, and a software signer
   whose DER signature atomos-cryptography reads back into its integers
   (`public_key::ecdsa_integers`, over OpenSSL's `ECDSA_SIG`), are the
   `harness` feature's, which no program enables: the tests and the fuzz
   target `drive_acme_server` drive the server with them.

## Alternatives

- **A JOSE crate** (`josekit`, `jsonwebtoken`, `biscuit`): each brings its
  own cryptography backend or OpenSSL binding, which decision 0261 forbids;
  ACME's JWS is a small, fixed subset that atomos-cryptography already
  verifies.
- **An ACME crate** (`instant-acme`, `acme2`, `acme-lib`): clients only,
  async, each with its own HTTP and cryptography stack; none has a server
  half, `device-attest-01` or a signer that a TPM can be.
- **The server's transitions inside the CA**: the CA would hold the
  protocol, and an external client's and the device's interoperability
  would be tested only through it. One crate tests both ends against each other.

## Consequences

- cahost1 (M18.7) builds the CA's ACME server on `server::Server` with its
  embedded store and the TPM's verifier; 46-nodecore and
  `atomos-certificate` (M18.10) drive `client::Client` over atomos-https
  with the device signer.
- Not here, and left for what follows: `keyChange` (RFC 8555 section
  7.3.5) and `revokeCert` (section 7.6), which the directory does not name
  until the CA serves them; `newAuthz` (pre-authorization, section 7.4.1);
  an account's `orders` list (section 7.1.2.1), which RFC 8555 marks
  required and Let's Encrypt's Boulder does not serve either: no client of atomos
  reads it, and the account object leaves it out until the CA serves the
  list.
- No RSA account keys, ruled 2026-12-26: the policy's signature
  algorithms are not widened for one outside client, the server takes
  ES256 and ES384 alone. cert-manager v1.22.0's ACME issuer takes an RSA
  account key alone (`pkg/issuer/acme/setup.go` lines 192-202 assert
  `*rsa.PrivateKey` and refuse any other key; `createAccountPrivateKey`
  makes RSA), so it reaches the authority without an ACME account,
  through cert-manager's external issuer interface: a controller of
  atomos's answers its CertificateRequests from the authority after the
  cluster's own identity of the asker (roadmap M18.13).
- The server's lifetime of nonces and its key are the CA's to set (M18.7);
  the key may change only where the CA accepts that the nonces handed out
  before are refused once, with `badNonce`, which every client answers.
- The recorded exchanges with real peers (§7a rule 18: Pebble, lego,
  Let's Encrypt's staging) are roadmap M18.52, carried by
  M5.3 and M18.7: Debian 13's `lego` is built with Go 1.21, whose TLS
  offers no ML-KEM hybrid group, so it completes no handshake with
  atomos's TLS server.

### Threat model (STRIDE, §7a rule 13)

| Threat | Where | What holds it |
| --- | --- | --- |
| Spoofing: a request in another account's name | `kid` | the signature is checked with the key of the account `kid` names; every resource is read by its own account alone |
| Spoofing: a device admitted by a code | EAB | EAB admits no device (Q-484); a device is admitted by its TPM and the administrators' admission register |
| Spoofing: a nonce made up | nonce | a nonce is taken only under the server's MAC; one that is changed, made up or run out is `badNonce` |
| Tampering: a request changed on its way | the JWS | the signature covers the protected header and the payload; base64url is read in its one form, so the bytes compared are the bytes signed |
| Tampering: a request sent to another resource | `url` | the protected header's URL must be the URL the request reached |
| Repudiation: a request replayed | nonce | a nonce is spent once and held spent until it runs out; a request sent again is `badNonce` |
| Information disclosure: another account's order or certificate | the store | each resource names its account; another account is `unauthorized` |
| Denial of service: nonces drawn without end | the store | a nonce carries its own validity, so the store keeps none handed out -- only the spent ones, each until it runs out, so as many as the signed requests of one lifetime |
| Denial of service: a body that costs | the readers | bounded readers: serde_json's recursion limit, atomos-cbor's depth and length bounds (`attestation::LENGTH`); the rate limits are the listener's (§12) |
| Elevation of privilege: a challenge validated without proof | the transitions | a challenge is valid only when the caller settles it; an order is finalized only when every authorization is valid |

## Amendment of 2026-12-28: the messages are atomos-http's

The crate first carried an HTTP message model of its own -- a method, a
request of a URL, a media type and a body, a response of a status, pairs of
names and values and a body -- and read a `Retry-After` by jiff's RFC 2822
parser, which reads neither obsolete form RFC 9110 section 5.6.7 has a
recipient read. The owner's one message model (D-20261226-1648) and his
rule that each core technology exists once (D-20261226-2153) take both
away (the brief 05-acmehttp, roadmap M3.326):

- **The server** is handed the request as atomos-http's server read it,
  `atomos_http::server::Inbound` -- its head, the one canonical authority it
  asks and its target's form -- with its body, and answers
  `atomos_http::Response`, a head whose framing fields the HTTP server
  writes, with a body. A request reaches a resource where it asks the
  base's authority and a path below the base's, in origin form or absolute
  (RFC 9112 section 3.2); `Server::new` takes only an `https` base a
  request line holds, so that every field the server writes reads. A
  problem of the authority's whose status HTTP has not is no answer:
  `handle` says so, and the CA answers `500`.
- **The client** says what to send as `client::Exchange`: the URL, an
  `atomos_http::Request` in origin form with `Host` and a POST's
  `Content-Type`, and the body; a URL the CA names that is no `https` URL
  stops it (`Failure::Unaddressed`). It is handed `atomos_http::Response`,
  the body and the moment the response came, and reads `Retry-After` by
  `atomos_http::retry_after`, atomos's one reader of it and of HTTP dates,
  which moved from atomos-https into atomos-http; a wait is a number of
  seconds from that moment.
- **The media types** the protocol's bodies are sent as stay the
  crate's constants (`media`); the one a message's `Content-Type` names is
  read by atomos-http's one reader of media types
  (`atomos_http::Fields::media_type`: the field once, read by
  `atomos_http::MediaType`, its type and subtype as tokens and its
  parameters by the one reader of parameters), never by a reader of the
  crate's own; `media::is` holds it to a constant by `MediaType::is`.
