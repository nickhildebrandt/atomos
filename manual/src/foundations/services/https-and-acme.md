---
type: explanation
---

# HTTPS, reverse proxies and ACME

A web service has to be reachable by name, prove that it is the service of
that name, and keep what it exchanges with a browser secret. HTTPS is HTTP
carried inside TLS; a reverse proxy puts many services behind one address
and one place where TLS ends; and the Automatic Certificate Management
Environment, ACME, lets a server obtain the certificate it proves itself
with, and renew it, without a person. This page explains how the three fit
together, how a certificate authority checks that a server controls a name
before it signs, and where each step can be misled.

This page builds on [TCP, UDP and ports](../networking/tcp-and-udp.md),
[DNS: names, resolvers and zones](dns.md) and
[Certificates and TLS](../cryptography/certificates-and-tls.md).

## HTTP and HTTPS

HTTP is a protocol of requests and responses. A client sends a *method*
such as `GET` or `POST`, a path, and *header fields*, among them `Host`,
which names the site it wants; the server answers with a status code, such
as `200` or `404`, header fields of its own and a body. RFC 9110 defines
what the messages mean, independent of how they travel. HTTP/1.1 writes
them as lines of text over TCP, HTTP/2 as binary frames over one TCP
connection, HTTP/3 over QUIC, on UDP.

HTTPS is HTTP inside a TLS connection, by default on port 443. Before a
single byte of HTTP is sent, the TLS handshake proves to the browser that
the server holds the private key of a certificate for the name in the
address bar, and agrees on keys that encrypt everything after. Two TLS
extensions matter here:

- **Server Name Indication**, SNI, carries the host name in the client's
  first message, so that a server with many names can choose which
  certificate to show.
- **ALPN**, the negotiation of the protocol inside TLS, lets both sides agree
  on HTTP/2 or HTTP/1.1 within the same handshake.

A site served over HTTPS can tell browsers never to use plain HTTP for it
again, by the header `Strict-Transport-Security`, HSTS. A browser that has
seen it refuses an unencrypted connection to the site for the time the
header names, which closes the gap of the very first, unencrypted request.

## Reverse proxies

{{#diagram https-and-acme-proxy}}

A *reverse proxy* stands in front of one or more services and answers
clients in their place. A client connects to the proxy, which ends the TLS
connection, reads the request, chooses a service by the host name and the
path, and forwards the request to it, usually over a network the outside
cannot reach. What a proxy gives:

- **One place for TLS.** Certificates, protocol versions and ciphers are set
  once, at the proxy, not in every service.
- **Many services behind one address.** The `Host` header and SNI tell the
  proxy which service is meant.
- **A guard in front.** The proxy can limit how many requests a sender may
  make, how large a request may be and how long it may take, and refuse
  what is malformed before a service parses it.

The service behind the proxy no longer sees the client's address, only the
proxy's. Proxies therefore pass the original address on in a header,
`Forwarded` by RFC 7239 or the older `X-Forwarded-For`. Such a header is
only as trustworthy as whoever wrote it: a proxy believes it only from
another proxy it knows, and otherwise overwrites it.

## Certificates for public names

A browser believes a certificate if it was signed by a certificate
authority, CA, that the browser's trust store holds, or by one such a CA
vouches for. The CAs browsers trust agree, through the CA/Browser Forum,
on what they must check before they sign. For a *domain-validated*
certificate, the only kind ACME issues, the CA checks one thing: that the
applicant controls the name, right now.

Certificates have a limited life, so that a stolen key or a mistaken
certificate stops working on its own. The forum shortens the maximum step
by step, from 398 days to 47 days by 2029, which no person can keep up
with by hand. Renewal has to be automatic.

Every certificate a public CA issues is also written into public,
append-only *Certificate Transparency* logs, which browsers require. A
domain owner can watch the logs and see every certificate issued for their
names, including one they did not ask for.

## ACME

ACME, RFC 8555, is the protocol by which a server, the *ACME client*, asks
a CA's ACME server for a certificate. The Internet Security Research Group
designed it for its free public CA, which has issued certificates by it
since 2015; other public CAs and private ones speak it too. Every request is a JSON object signed with the client's
*account key*, so that the CA knows which account asks, and nobody can
replay or change a request.

{{#diagram https-and-acme-order}}

1. **Account.** The client creates an account once, with its account key.
2. **Order.** It places an *order* for the names it wants in the
   certificate.
3. **Authorisation.** For each name, the CA answers with *challenges*: ways
   the client can prove control of the name. The client completes one.
4. **Validation.** The CA checks the challenge from its own side, from
   several places on the internet, so that an attacker who controls the
   path near the CA cannot fake it.
5. **Finalise.** The client sends a certificate signing request, a CSR,
   with the public key the certificate is to hold, and the CA signs.
6. **Certificate.** The client downloads it and installs it, and repeats
   the whole order well before it expires, typically at two thirds of its
   life.

The three challenge types:

| Challenge | How the client proves control | Needs |
| --- | --- | --- |
| `http-01` | serves a token at `http://<name>/.well-known/acme-challenge/<token>` | port 80 reachable from the internet |
| `dns-01` | publishes a TXT record `_acme-challenge.<name>` | the right to change the zone; the only way to a wildcard certificate |
| `tls-alpn-01` | answers a TLS connection on port 443 with a special certificate, by ALPN `acme-tls/1` (RFC 8737) | port 443 reachable from the internet |

A CA can also be named in the domain's own DNS: a **CAA** record lists the
CAs that may issue for the name, and every public CA must check it before
it issues.

## Private certificate authorities

Names that only an organisation's own networks reach, such as an internal
service's, cannot be validated by a public CA, which cannot reach them. An
organisation runs its own CA for them, whose root its own machines trust,
and an ACME server of its own lets the same automatic renewal work inside.
Such a CA's key is as valuable as all the names it can sign for, and must be
kept accordingly.

## Caveats

- **A certificate proves control, not honesty.** A domain-validated
  certificate says that whoever asked controlled the name at that moment.
  It says nothing about who they are or what the site does.
- **Whoever controls the path to the CA, or the DNS, controls issuance.**
  An attacker who can change the zone, or answer for a name from where the
  CA validates, can obtain a valid certificate. DNSSEC, CAA records,
  validation from several places and watching the Certificate Transparency
  logs make this harder, not impossible.
- **The DNS credentials are a key to every name.** A server that holds a
  key to change the zone for `dns-01` can obtain a certificate for any name
  in it.
- **Transparency is public.** Every name in a public certificate becomes
  public, including the names of internal services; those belong in a
  private CA's certificates.
- **Forwarded headers lie.** A service that trusts `X-Forwarded-For` from
  anybody lets every client choose the address it is logged and limited
  under.
- **Two parsers disagree.** Where a proxy and the service behind it read the
  length of a request differently, one request can hide another, *request
  smuggling*. A proxy that normalises what it forwards, and refuses what is
  ambiguous, prevents it.
- **Renewal fails quietly.** A certificate that did not renew works until
  the day it expires. Renewal has to be monitored.

## Where atomos uses it

- An administrator's `atomos publish` reaches a machine over TLS 1.3 with
  certificates on both sides, valid for minutes and issued for that one
  machine, as [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  explains. No public CA takes part.
- The ingress for web services is planned. Traefik is to be the reverse
  proxy in the cluster and cert-manager its ACME client, against public CAs for
  public names and against atomos's own CA for internal ones, and
  [Expose a service](../../guides/services/expose-a-service.md) is to
  describe it.
- What the ingress serves is decided before it is built, TLS 1.3 alone with
  the hybrid post-quantum key agreement, HSTS, bounded request bodies, a
  limit per sender, and forwarded headers trusted from no address.
- atomos's own CA, planned, is one service of atomos's that also answers
  ACME, so that machines renew internal certificates the same way public
  ones are renewed; [Trust and keys](../../concepts/trust-and-keys.md)
  explains the keys it rests on.

## Specifications

- [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110), *HTTP Semantics*
- [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112), *HTTP/1.1*, and
  [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113), *HTTP/2*
- [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446), *The Transport Layer
  Security (TLS) Protocol Version 1.3*
- [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797), *HTTP Strict Transport
  Security (HSTS)*
- [RFC 7239](https://www.rfc-editor.org/rfc/rfc7239), *Forwarded HTTP
  Extension*
- [RFC 8555](https://www.rfc-editor.org/rfc/rfc8555), *Automatic Certificate
  Management Environment (ACME)*
- [RFC 8737](https://www.rfc-editor.org/rfc/rfc8737), *ACME TLS ALPN
  Challenge Extension*
- [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659), *DNS Certification
  Authority Authorization (CAA) Resource Record*
- [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162), *Certificate
  Transparency Version 2.0*
- [The CA/Browser Forum's Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/requirements/),
  what a public CA checks before it issues

## Related

- [Certificates and TLS](../cryptography/certificates-and-tls.md), how a
  certificate and the TLS handshake work
- [DNS: names, resolvers and zones](dns.md), the names a certificate is for
- [Post-quantum cryptography](../cryptography/post-quantum.md), the key
  agreement the ingress requires
- [Containers and Kubernetes](../availability/containers-and-kubernetes.md),
  where the ingress runs
