---
type: explanation
---

# Certificates and TLS

A signature proves that a key signed, and a key agreement gives a secret
with whoever holds a key, but neither says whose key it is. A certificate
binds a public key to a name, signed by someone the verifier already
trusts. TLS uses certificates to open a connection that is encrypted and
whose other end has proved its name. This page explains what a certificate
says, how a chain of certificates is checked, how TLS 1.3 sets up a
connection in one round trip, and where the whole system is weaker than it
looks.

This page builds on [Public keys and key agreement](key-agreement.md) and
[Digital signatures](signatures.md).

## What a certificate says

A certificate is a signed statement: *this public key belongs to this
name, for this period, for these purposes*. The format nearly everyone uses
is X.509, profiled for the internet by RFC 5280. Its main fields:

| Field | What it holds |
| --- | --- |
| Subject | whom the key belongs to |
| Subject alternative name | the names the certificate is valid for: host names, addresses |
| Subject public key | the public key, and its algorithm |
| Issuer | who signed the certificate |
| Validity | not before, not after: the period it is valid in |
| Serial number | the issuer's number for it, unique per issuer |
| Key usage, extended key usage | what the key may do: sign, agree keys; serve TLS, authenticate a client |
| Basic constraints | whether it may itself issue certificates, and how deep |
| Name constraints | for an issuer, the names it may issue for |
| Signature | the issuer's signature over every other field |

The issuer is a *certificate authority*, a CA. Its own public key is in
turn named by a certificate, and so on up to a *root*: a self-signed
certificate that the verifier trusts because it is in its *trust store*,
installed with the operating system or configured by hand.

## Checking a chain

{{#diagram certificates-and-tls}}

A server presents its own certificate and the intermediate certificates
between it and a root. The verifier builds the chain and checks, for every
link:

1. the signature on each certificate verifies under the issuer's public
   key, up to a root in the trust store;
2. every certificate is within its validity period, by the verifier's
   clock;
3. every issuer is allowed to issue (basic constraints), within its name
   constraints;
4. the key usage allows what the key is about to do;
5. the name the verifier wanted is among the leaf's alternative names;
6. no certificate in the chain is revoked, where revocation is checked.

The fifth step is the one most often forgotten by software, and without it
any valid certificate for any name passes.

### Revocation and short lives

A certificate whose key is stolen has to stop being trusted before it
expires. The classic means are a *revocation list* the CA publishes and
OCSP, a service that answers whether one certificate is revoked. Both
depend on the verifier reaching the CA, and most browsers treat an
unanswered check as a pass, which an attacker who blocks the check exploits.
The better answer is a short life: a certificate valid for days, or for
minutes, needs no revocation, because it expires before revocation would
reach anybody.
A third way keeps the list on the verifier: a compact set of every
revocation, fetched ahead of time, which is asked without contacting
anybody while a connection opens. Firefox does this with Mozilla's CRLite,
and every atomos machine does the same for all its programs
([Revoked certificates](../../concepts/revoked-certificates.md)).

### Public and private authorities

The *web PKI* is the set of public CAs every browser trusts, held to the
CA/Browser Forum's baseline requirements. Any one of them can issue a
certificate for any name on the internet, which is its great weakness: in
2011 the Dutch CA DigiNotar was broken into and issued certificates for
Google's names that were used against Iranian users. Certificate
Transparency (RFC 6962) now requires public certificates to be logged in
public, so that a wrongly issued one is seen.

An organisation's own machines need not trust the web PKI at all. A
*private CA* trusted only by those machines, and allowed only the
organisation's names, gives each of them certificates no outside authority
can forge.

## TLS 1.3

TLS, *Transport Layer Security*, protects a connection over TCP. Its
current version, 1.3 (RFC 8446 of 2018, now RFC 9846), removed every
algorithm and option of earlier versions that had been broken or that only
added risk, and needs one round trip to set up a connection.

{{#diagram certificates-and-tls-handshake}}

1. **ClientHello.** The client sends a random value, the versions and
   cipher suites it supports, the groups it can agree keys in, and already a
   *key share*: an ephemeral public key in the group it expects the server
   to choose. It also names the server it wants, *server name indication*.
2. **ServerHello.** The server picks a cipher suite and a group and sends
   its own key share. Both sides now compute the shared secret and derive
   handshake keys from it. Everything that follows is encrypted.
3. **Certificate and CertificateVerify.** The server sends its certificate
   chain and a signature, with the certificate's key, over a hash of every
   message exchanged so far, the *transcript*. This proves that the holder
   of the certified key took part in this very exchange, and it binds the
   key shares: a man in the middle who replaced them would make the
   signature fail.
4. **Finished.** Each side sends a MAC over the transcript under a key from
   the handshake, proving that it saw the same messages. Then both derive
   the keys for the data that follows.

If the client's key share was in a group the server does not accept, the
server answers with a *HelloRetryRequest* naming the group it wants, and
the client sends its hello again: a second round trip.

### Mutual TLS

The server may also ask the client for a certificate, and the client then
sends its own chain and CertificateVerify. This *mutual TLS* proves both
ends to each other and replaces passwords between machines: a machine is
admitted because its certificate chains to a CA the server trusts and names
what the server expects.

### TLS 1.2

TLS 1.2 (2008) is still common. It is safe when it agrees its key by
ephemeral elliptic-curve Diffie-Hellman and encrypts with an AEAD, and
unsafe in many of its other configurations: key transport under RSA with
no forward secrecy, CBC suites with padding oracles, old hashes.

## Caveats

- **Any trusted CA can issue for any name.** A trust store with a hundred
  public roots is as strong as the weakest; name constraints and private
  CAs narrow it.
- **The clock matters.** Validity is checked against the verifier's clock.
  A machine whose clock is wrong refuses good certificates or accepts
  expired ones, as [Time, NTP and NTS](../services/time.md) explains.
- **Revocation is unreliable.** Short-lived certificates are more
  dependable than revocation checks.
- **TLS protects the channel, not the ends.** Data is in the clear inside
  each endpoint.
- **Some of the handshake shows.** The server's name is sent in the clear
  in the ClientHello unless both sides use Encrypted Client Hello, and the
  sizes and timing of traffic remain visible.
- **The name has to be checked.** A client that accepts any valid
  certificate without comparing the name is open to anyone with a
  certificate for any name.

## Where atomos uses it

- atomos runs one internal CA, with a P-384 key, which issues
  the certificates its machines use among themselves; a move to ML-DSA is
  planned once the software on both ends supports it.
- `atomos publish` reaches a machine over mutual TLS with a certificate
  issued by the administrator's key for that one machine and one purpose,
  valid for fifteen minutes, so that no revocation is needed, as
  [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  explains.
- The two members of a router pair share their DHCP leases over TLS with
  certificates of atomos's CA, as [Router pairs](../../concepts/router-pairs.md)
  describes, together with what of a pair is still planned.
- atomos's TLS clients speak TLS 1.3 alone and agree their keys in a
  post-quantum hybrid alone, with no classical group, unless the project
  declares an exception named for one server, as
  [Post-quantum cryptography](post-quantum.md) explains.

## Specifications

- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280), *Internet X.509
  Public Key Infrastructure Certificate and Certificate Revocation List
  (CRL) Profile*
- [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846), *The Transport Layer
  Security (TLS) Protocol Version 1.3*
- [RFC 6960](https://www.rfc-editor.org/rfc/rfc6960), *X.509 Internet
  Public Key Infrastructure Online Certificate Status Protocol (OCSP)*
- [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962), *Certificate
  Transparency*, version 1 (RFC 9162's 2.0 is experimental)
- [CA/Browser Forum Baseline
  Requirements](https://cabforum.org/working-groups/server/baseline-requirements/documents/),
  the rules for public certificate authorities

## Related

- [Digital signatures](signatures.md)
- [Public keys and key agreement](key-agreement.md)
- [HTTPS, reverse proxies and ACME](../services/https-and-acme.md), how a
  web server obtains a public certificate
- [SSH and its keys](../services/ssh.md), certificates in SSH's own format
