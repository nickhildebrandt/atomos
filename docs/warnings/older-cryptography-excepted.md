# older-cryptography-excepted

**A server or a site is let in without a post-quantum key exchange.** ·
Category: security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding), for
the server or the site it names.

## What it says

The project's file names a server in `cryptographic_exceptions` that its
machines ask (`server:`), or a site they serve (`served:`), the one
protocol it is for -- TLS or SSH, by the address's scheme (`https://`,
`ssh://`) or `protocol:`; a site's is TLS -- and what it allows there:

- `classical_key_agreement`: the key is agreed in a classical group --
  X25519, P-384 or P-256 -- after the post-quantum ones, under TLS 1.3 and
  its 256-bit suites;
- `tls_1_2`: TLS 1.2 as well, its key agreed by ECDHE in one of those
  groups under a 256-bit AEAD suite, for a server that speaks nothing newer
  -- a server's over TLS alone: no server of atomos's speaks TLS 1.2, so a
  site's is refused, and SSH has none.

A server's exception over SSH is the machine's SSH client's: towards that
server alone it asks for `curve25519-sha256`, `ecdh-sha2-nistp384`,
`ecdh-sha2-nistp256` and `diffie-hellman-group16-sha512` after
`mlkem768x25519-sha256`, and for AES-128-GCM and AES in CTR mode beside
HMAC-SHA-256 after the register's cipher and MAC, in a `Host` block of the
server's name in `/etc/ssh/ssh_config` -- never a group exchange, whose
modulus OpenSSH's client takes from 2048 bits, nor group 14, SHA-1 or
`umac-64` ([the machine's own client](../modules/ssh.md#the-machines-own-client)).
An exception for a server's HTTPS never opens its SSH, nor the other way:
the finding of one over SSH is its own, by the subject `ssh://<host>` and
`protocol: ssh` among its facts, and is acknowledged apart.

Everything else is asked as atomos asks: the highest post-quantum exchange,
SecP384r1MLKEM1024, between atomos's machines alone; towards the outside
that one and X25519MLKEM768 (decision 0066 as amended by D-20261227-1555-8).
An exception names one host, by its name in lower case or -- a device
reached by its address -- its IPv4 address, never a wildcard, a network, a
machine or every server; and every machine of the project applies it, to
that host alone (D-20261227-2253-12, Q-412).

An exception is what a person adds for a system of their own or of their
choice -- a printer, a foreign S3, a provider they have an account with.
What atomos itself fetches is no exception and needs none: the servers it
approves below the strict exchange, each with what it fetches there and
why -- the sources of a build at GitHub, GNU, GnuPG, MPFR and SourceForge, the registries'
images, one threat feed, Let's Encrypt -- are constants of the product
([what atomos approves](../downloads.md#what-atomos-approves-below-the-strict-key-exchange)),
and time servers are asked at their category's own minimum, the classical
groups after the post-quantum ones, which no exception changes (the
owner's answer of 2026-12-29 to he-1). An exception naming either is
refused, as it would let in nothing.

## Why it is held

A key agreed without a post-quantum exchange holds only until a quantum
computer breaks the classical curve. Whoever records the connection today
-- anybody on the way: the network, the provider, every router between --
keeps it, and reads everything that was sent over it then, years from now:
"harvest now, decrypt later". TLS 1.2 also shows the certificates and more
of the handshake to everybody on the way.

Without the exception the connection is refused, and the refusal names the
server, what it offered and the field to write: nothing falls back to an
older exchange by itself. A build's own fetches -- the registries,
archives and downloads its recipes name, beyond those atomos approves --
are made as the machine that builds, never as the project being built: a
refusal of one names the line to write in that machine's
`/etc/atomos/cryptographic-exceptions`, which on an atomos machine its own
project declares and acknowledges here.

## What to do

Ask the server's operator for a post-quantum key exchange --
X25519MLKEM768 is enough towards a server of the world's, and for SSH
`mlkem768x25519-sha256`, which OpenSSH has offered since 9.9 -- or take
another server of the same trust that has one. Where none can be had yet,
name that server alone and acknowledge it, with what you know:

```yaml
cryptographic_exceptions:
  - server: s3.storage.example.net
    protocol: tls
    allows: classical_key_agreement
acknowledge:
  - warning: older-cryptography-excepted
    subject: s3.storage.example.net
    digest: <the digest its refusal says>
    because: the offsite store's S3 has no post-quantum exchange yet; what we send it is sealed before it leaves
    expires: 2027-06-30
```

An acknowledgement of it answers for a year at the most (Q-412): it names
its last day, `expires:`, no more than 365 days ahead. Without one, or with
a later day, the finding holds and the build is refused, saying the latest
day to write; after its last day the exception is reviewed again -- the
server asked once more whether it has a post-quantum exchange by now -- and
acknowledged anew, or the build is refused.

A site the project serves is named the same way, `served:` and the name its
visitors ask for -- the name its certificate is for -- where devices that
have no post-quantum exchange -- an NTS client of a network's devices --
must still be served. The servers of atomos's that serve the outside read
it; today that is the clock's NTS key exchange (`atomos-time serve`), which
speaks TLS 1.3 alone (RFC 8915 section 3), so a site allows
`classical_key_agreement` alone. The server reads each visitor's hello
for the name it asks for (TLS's `server_name`) and serves it by that
site's exception: a certificate for the sites of several networks serves
the devices of one by its own exception and the others strictly, and a
refusal names the site the visitor asked for. A visitor that asks for no
name of the certificate's is a visitor of its first. Every other server
of atomos's reads none: its refusal says so, and names no field.
