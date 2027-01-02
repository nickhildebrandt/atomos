---
type: explanation
---

# OAuth 2.0 and OpenID Connect

A web app that wants to know who is using it, or to act on a
person's behalf at another service, should never see that person's
password. OAuth 2.0 lets an app, the *client*, obtain a token from
an *authorisation server* that the person has signed in to; OpenID Connect
adds to it a signed statement of who the person is. This page explains the
flow most apps use, the checks that keep it safe, and which parts
of the specifications atomos speaks and which it refuses.

This page builds on [HTTPS, reverse proxies and ACME](https-and-acme.md)
and [Certificates and TLS](../cryptography/certificates-and-tls.md).

## The authorisation code flow

{{#diagram oauth-and-openid-connect-code-flow}}

The client sends the person's browser to the authorisation server with a
request: which client it is, where the answer is to go, its *redirect URI*,
and what it asks for, its *scope*. The server signs the person in, asks
them to agree where it must, and sends the browser back to the redirect URI
with a short-lived *authorisation code*. The client then exchanges the code
at the server's token endpoint, proving who it is, for an *access token*,
often a *refresh token* that obtains the next access token later, and,
with OpenID Connect, an *ID token* that names the person.

Three values bind the steps together:

- **PKCE**, proof key for code exchange (RFC 7636). The client makes a
  random *verifier*, sends only its SHA-256 digest, the *challenge*, with
  the request, and the verifier itself with the code. Whoever steals the
  code on its way through the browser cannot exchange it without the
  verifier.
- **`state`**, which the client chooses and gets back unchanged, tying the
  answer to the request it made.
- **`iss`** in the answer (RFC 9207), which names the server that answered,
  so that a client talking to several servers cannot be sent one server's
  code as if it came from another.

A client may also push its request to the server first, over a direct
connection (RFC 9126), and send the browser only a reference to it, so that
nothing in the request can be changed or read on the way.

## How a client proves itself

A client that can keep a secret is *confidential*; a native app on
a person's device cannot and is *public*. A confidential client proves who
it is at the token endpoint by one of:

- a shared secret, sent in the `Authorization` header or in the form;
- a *client assertion* (RFC 7523), a short-lived token it signs with its
  own private key, addressed to the server and used once;
- a TLS client certificate (RFC 8705).

A public client proves nothing at the token endpoint; PKCE and an exact
redirect URI are what protect it.

## Other grants and endpoints

Besides the code, a token endpoint takes a refresh token, the *device
code* of a device without a browser, such as a television, whose person
signs in on a second device (RFC 8628), and the *client credentials* of a
client acting for itself. *Introspection* (RFC 7662) tells a service
whether a token is still good and what it carries; *revocation* (RFC 7009)
ends a token early. A server publishes its endpoints, keys and abilities as
*metadata* at a well-known address (RFC 8414, OpenID Connect Discovery),
and when a person signs out, it can tell each client by a *logout token*
sent directly, not through the browser (OpenID Connect Back-Channel
Logout).

## Caveats

- **A redirect URI matched loosely is a stolen code.** A server that
  admits a prefix, a wildcard or a different path lets an attacker name a
  redirect URI of their own; only an exact comparison is safe, with the one
  exception of a loopback port, which a native app chooses at run
  time.
- **A token is a bearer's.** Whoever holds an access token can use it, so
  it must be short-lived, travel only over TLS and never be written to a
  log.
- **The browser is not a safe channel.** Everything that passes through it,
  the request and the code, can be read by what runs there; PKCE, `state`,
  `iss` and pushed requests are each an answer to that.
- **A signed token is only as good as its checks.** A signature over the
  wrong audience, an expired time or a replayed identifier is still a
  valid signature.

## Where atomos uses it

Built so far is one part of atomos, the crate `atomos-oauth`: it reads and
writes every request and response of these endpoints and checks each as
the specifications ask, as pure functions that do no input or output of
their own. atomos Identity, the provider that signs a project's people in
to its workloads, is to serve the endpoints through it, and atomos's Unix
client is to sign in through it; both are planned (roadmap M6.12 and
M6.14), so no atomos machine answers an authorisation or token request
yet. [Administrators and rights](../../concepts/administrators-and-rights.md)
explains what Identity decides of a project's administrators. What the
crate speaks follows the security best current practice, RFC 9700, and
leaves out what that practice advises against:

| Specification | What atomos speaks | What atomos refuses |
| --- | --- | --- |
| RFC 6749, OAuth 2.0 | the authorisation code, refresh token and client credentials grants; the error responses | the implicit grant, the password grant, any response type but `code`, a parameter given twice, the client credentials of a public client |
| RFC 7636, PKCE | the `S256` method, required with every authorisation request | `plain`, a request without a challenge, a verifier shorter than 43 or longer than 128 characters |
| RFC 9207, issuer identification | `iss` in every authorisation response | a response without `iss`, or from another issuer |
| RFC 9126, pushed authorisation requests | the pushed request and the reference to it | a pushed request that itself refers to another |
| RFC 8628, device authorisation | the device request, its response and the device code grant | a verification address that is not HTTPS, names no host, or holds user information or a fragment |
| RFC 7662 and RFC 7009 | introspection and revocation | -- |
| RFC 8414 and OpenID Connect Discovery | the provider's metadata | an issuer that is not HTTPS, holds a query or fragment, or differs from the one asked; an endpoint that is not HTTPS, names no host, or holds user information or a fragment |
| RFC 7591, client metadata | a client's metadata as configuration delivers it | response types but `code`, grants and response types that contradict, a code client without redirect URIs, a key set's or a logout endpoint's address that is not HTTPS or holds a fragment |
| RFC 7523 and RFC 10070, client assertions | `private_key_jwt`, signed by ES384; ES256 once the cryptography policy admits P-256 for it | an audience other than the issuer alone, an expired or long-lived assertion, one without `jti` or with one seen before, RS256 for now |
| RFC 8705, TLS client certificates | `tls_client_auth` with exactly one name of the certificate | -- |
| OpenID Connect Back-Channel Logout | the logout token and its checks | a token with a nonce, without the logout event, naming neither subject nor session, expired, valid for longer than the client keeps identifiers, or with a `jti` seen before |
| RFC 8252 and RFC 9700, redirect URIs | exact comparison; `http` on a loopback address, where any port matches; a private scheme in reverse domain order | `http` elsewhere, a fragment, a private scheme without a dot |
| RFC 9449, DPoP | -- | not spoken |

A token's signature goes through atomos's own JSON Web Signature, which
has no algorithm `none` at all; a token that claims it cannot be read.
Remembering which assertions and logout tokens were already seen is the
server's work: the crate asks the caller whether a `jti` is new and refuses
the token when it is not.

## Specifications

- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749), *The OAuth 2.0
  Authorization Framework*
- [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), *Proof Key for Code
  Exchange by OAuth Public Clients*
- [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), *Best Current Practice
  for OAuth 2.0 Security*
- [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252), *OAuth 2.0 for Native
  Apps*
- [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207), *OAuth 2.0
  Authorization Server Issuer Identification*
- [RFC 9126](https://www.rfc-editor.org/rfc/rfc9126), *OAuth 2.0 Pushed
  Authorization Requests*
- [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628), *OAuth 2.0 Device
  Authorization Grant*
- [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662), *OAuth 2.0 Token
  Introspection*, and [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009),
  *OAuth 2.0 Token Revocation*
- [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414), *OAuth 2.0
  Authorization Server Metadata*
- [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591), *OAuth 2.0 Dynamic
  Client Registration Protocol*
- [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523), *JSON Web Token (JWT)
  Profile for OAuth 2.0 Client Authentication and Authorization Grants*,
  and [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070), which updates
  its audience
- [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705), *OAuth 2.0 Mutual-TLS
  Client Authentication and Certificate-Bound Access Tokens*
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html),
  [Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)
  and [Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)

## Related

- [HTTPS, reverse proxies and ACME](https-and-acme.md), the TLS every
  exchange here runs over
- [Certificates and TLS](../cryptography/certificates-and-tls.md), the
  certificates a client may prove itself with
- [Trust and keys](../../concepts/trust-and-keys.md), the keys atomos signs
  with
