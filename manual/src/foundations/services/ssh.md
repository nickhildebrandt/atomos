---
type: explanation
---

# SSH and its keys

Administering a machine over a network means typing commands on it from
somewhere else, over networks nobody controls. The Secure Shell protocol,
SSH, gives such a session an encrypted channel, proves to the client that it
reached the right server, and proves to the server who the user is. This
page explains the protocol's three layers, how the two sides agree on keys,
how hosts and users are authenticated by keys, why certificates scale where
lists of keys do not, and what goes wrong in practice.

This page builds on [Public keys and key agreement](../cryptography/key-agreement.md)
and [Digital signatures](../cryptography/signatures.md).

## Three layers

Tatu Ylonen wrote SSH in 1995 to replace `telnet` and `rlogin`, which sent
passwords across the network in the clear. Its second version, standardised
in 2006 as RFCs 4251 to 4254, is the one in use. It runs over one TCP
connection, by default to port 22, and is built in three layers.

- The **transport layer** sets up the encrypted channel: it agrees on
  algorithms, makes a shared secret by key exchange, proves the server's
  identity with its *host key*, and from then on encrypts and authenticates
  every packet.
- The **user authentication layer** runs inside that channel and proves who
  the user is: by public key, by password, or by other methods.
- The **connection layer** multiplexes *channels* over the one connection: an
  interactive shell, a single command, a file transfer by SFTP, or a
  forwarded TCP port.

## The handshake

{{#diagram ssh-handshake}}

1. **Versions.** Each side sends a line naming its protocol version and
   software, such as `SSH-2.0-OpenSSH_10.0`.
2. **Algorithm negotiation.** Each side sends `KEXINIT`, the lists of
   algorithms it supports for key exchange, host keys, ciphers and message
   authentication, in its order of preference. The first algorithm of the
   client's list that the server also supports wins in each category.
3. **Key exchange.** The client sends its ephemeral public value; the server
   answers with its own, its host key, and a signature by the host key over
   a hash of everything exchanged so far, the *exchange hash*. Both derive
   the same shared secret, from which both directions' keys follow. The
   signature proves that the server holds the host key's private half, and
   that nobody in between changed the negotiation.
4. **New keys.** Both send `NEWKEYS`, and everything after is encrypted.
5. **User authentication.** The client asks for the `ssh-userauth` service
   and proves its user, then opens channels.

The ephemeral values are thrown away after the handshake, so a host key
stolen later does not decrypt a recorded session: the protocol has
*forward secrecy*. A long session repeats the key exchange from time to
time, after an amount of data that depends on the cipher.

Key exchange algorithms have moved with cryptography. Diffie-Hellman over
large prime fields gave way to `curve25519-sha256`, X25519 key agreement,
RFC 8731. Against a future quantum computer that could break X25519 from a
recording, OpenSSH added hybrid methods that combine X25519 with a
post-quantum key encapsulation: `sntrup761x25519-sha512` from version 9.0
and `mlkem768x25519-sha256`, with the standardised ML-KEM, from version
9.9, the default since 10.0. [Post-quantum cryptography](../cryptography/post-quantum.md)
explains why both halves are kept.

## Host keys and the first connection

The client has to know the server's host key to tell a genuine server from
an impostor. OpenSSH keeps the keys it has seen in `~/.ssh/known_hosts`,
by host name. On the first connection to a host it knows nothing, shows the
key's *fingerprint*, a hash of the key such as
`SHA256:` followed by 43 characters, and asks whether to trust it. This is
*trust on first use*: the first connection is unprotected, every later one
is protected against a changed key. A key that changes after that stops the
connection with a loud warning.

Few people compare the fingerprint they are shown with one they got by
another way, so in practice the first connection decides. There are better
ways: publish the fingerprints in DNS as **SSHFP** records signed by
DNSSEC, or have a certificate authority sign the host keys, as below.

## User authentication by key

With public key authentication, the user holds a key pair, today usually
Ed25519. The server holds the public half in the user's
`~/.ssh/authorized_keys`. The client proves that it holds the private half
by signing the session's exchange hash, so the signature cannot be
replayed in another session. No secret crosses the network, and a server
that is an impostor learns nothing it could use elsewhere, unlike a
password typed into it.

Each line of `authorized_keys` can restrict its key: `from=` limits where
it may be used, `command=` forces one program instead of a shell whatever
the client asks, and `no-port-forwarding` and similar options take away
what the key need not do.

An *agent* holds the private keys in memory and signs on the client's
behalf, so the key is decrypted once per session of work. A hardware token
can hold the key so that it never leaves the device, with the key types
`sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com`.

## Certificates

Lists of keys do not scale. Every server needs every user's key, every
client every server's key, and removing a person means finding every line
that names their key. OpenSSH's certificates replace the lists with one
signer.

{{#diagram ssh-certificates}}

An SSH *certificate authority* is a key pair whose only job is to sign other
keys. A certificate is a public key with the authority's signature over it
and over:

- **the type**, user or host;
- **principals**, the user names or host names it is valid for;
- **a validity period**, from and until;
- **critical options**, such as `force-command` and `source-address`, which
  a server must enforce or refuse the certificate;
- **extensions**, such as `permit-pty` or `permit-port-forwarding`, which
  grant what the certificate allows.

A server trusts every user certificate the authority signed, by one line
naming it, `TrustedUserCAKeys`, and checks the principal against the
account. A client trusts every host certificate the authority signed, by one
line `@cert-authority` in `known_hosts`, which ends trust on first use. A
certificate valid for minutes or hours needs no revocation: by the time
anybody could misuse it, it has expired. Longer ones are revoked by a *key
revocation list*, KRL, which every server has to be given.

These certificates are not X.509, which TLS uses. OpenSSH defines its own compact format,
described in its `PROTOCOL.certkeys` document, and no chain of authorities.

## Caveats

- **The first connection is unprotected** where only trust on first use
  protects it.
- **Keys accumulate.** An `authorized_keys` file collects keys of people who
  left long ago, and nobody can say who has access. Access granted by key
  never expires on its own.
- **An agent forwarded is an agent lent.** A user who forwards their agent
  to a server lets anybody who is root there sign with their keys for as
  long as the session lasts.
- **The protocol has had flaws.** The Terrapin attack of 2023,
  CVE-2023-48795, let an attacker on the path delete messages at the start
  of the encrypted channel with some cipher modes. Both ends had to be
  updated to the *strict key exchange* that closes it.
- **Passwords invite guessing.** A server reachable from the internet that
  accepts passwords is asked millions of them. Only keys stop that.
- **Certificates depend on the clock.** A certificate is valid from and
  until a time, so a server whose clock is wrong refuses valid ones or
  accepts expired ones.

## Where atomos uses it

- An atomos machine runs an SSH server only where its configuration names
  the accounts that may log in, by key alone, with no older algorithms and
  nothing forwarded, as [Add users and SSH keys](../../guides/users/add-users-and-ssh-keys.md)
  describes.
- Each machine makes its own Ed25519 host key on its first start; a machine
  with a pool keeps it in its vault, so that it survives an update.
- An administrator's rights are no login: the right to look is to read a
  machine's state from afar, never as an account on it, as
  [Administrators and their rights](../../concepts/administrators-and-rights.md)
  explains.
- Every machine's host key is certified by the project's own SSH host
  authority, whose key lies in the project's vault and never on a machine:
  an administrator vouches for a machine's key once, by its fingerprint on
  the machine's console (`atomos ssh admit`), and every build an owner runs
  certifies it for a year for the machine's names -- below the project's
  domain, where it has one. `atomos ssh trust` has an administrator's client
  take every machine of the project by its certificate, and refuse, never
  ask about, a key of the project's names the authority did not certify --
  a `@cert-authority` line in `known_hosts`, and a file of settings it
  includes first in `~/.ssh/config`. A revoked key is in every image's key
  revocation list, and refused on the administrators' computers too. A
  certificate is issued again in its last two months; an automatic update,
  which cannot open the vault, ships the one the machine has and says how
  long it holds. A rotation of the authority trusts the old one beside the
  new until every machine is built again and `atomos key retire
  ssh-host-authority` ends it.
- The key exchange is `mlkem768x25519-sha256` alone, the highest the
  image's OpenSSH offers, and the cipher AES-256 in GCM alone, for every
  client and between atomos's machines: a client older than OpenSSH 9.9
  cannot connect, and is told that the server offers no key exchange it
  has.
- Short-lived user certificates for administrators in place of keys on
  accounts are decided and planned.

## Specifications

- [RFC 4251](https://www.rfc-editor.org/rfc/rfc4251), *The Secure Shell
  (SSH) Protocol Architecture*
- [RFC 4252](https://www.rfc-editor.org/rfc/rfc4252), *The Secure Shell
  (SSH) Authentication Protocol*
- [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253), *The Secure Shell
  (SSH) Transport Layer Protocol*
- [RFC 4254](https://www.rfc-editor.org/rfc/rfc4254), *The Secure Shell
  (SSH) Connection Protocol*
- [RFC 8731](https://www.rfc-editor.org/rfc/rfc8731), *Secure Shell (SSH)
  Key Exchange Method Using Curve25519 and Curve448*
- [RFC 4255](https://www.rfc-editor.org/rfc/rfc4255), *Using DNS to
  Securely Publish Secure Shell (SSH) Key Fingerprints*
- [OpenSSH's PROTOCOL.certkeys](https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.certkeys?rev=HEAD),
  the format of its certificates
- [OpenSSH's PROTOCOL.krl](https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.krl?rev=HEAD),
  the format of its key revocation lists
- [CVE-2023-48795](https://www.cve.org/CVERecord?id=CVE-2023-48795), the
  Terrapin attack on the start of the encrypted channel

## Related

- [Public keys and key agreement](../cryptography/key-agreement.md), the
  key exchange SSH begins with
- [Certificates and TLS](../cryptography/certificates-and-tls.md), the other
  kind of certificate
- [Post-quantum cryptography](../cryptography/post-quantum.md), the hybrid
  key exchange
- [Time, NTP and NTS](time.md), the clock certificates are judged by
