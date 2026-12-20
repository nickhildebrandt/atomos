# 0038 — atomos-dyndns speaks HTTPS and TSIG with the crates the build has

**Date:** 2026-10-18 · **Status:** accepted; since 2026-10-19 built for the GNU target and linked
against the image's libraries rather than static against musl, so `clang` compiles nothing
for it ([decision 0039](0039-linked-against-debian.md)), and its cryptography superseded by
[0040](0040-openssl-everywhere.md): HMAC-SHA256, the id's randomness and base64 are OpenSSL's,
and the module installs `libssl3t64` with every block; HTTPS is OpenSSL's
too since [Q-237](../QUESTIONS.md#settled), through `atomos-https` · **Paragraphs:** §3, §4, §5 ·
[decision 0033](0033-the-runtime-vault.md), [Q-135](../QUESTIONS.md#settled)

> **Superseded in part 2026-12-20** by [decision 0125](0125-atomos-syscall.md)
> (the owner's A-2 of 2026-12-18; marked by reconciliation R-51): the
> kernel's interface is reached through `atomos-syscall` -- rustix 1.1.6
> adopted and trimmed, every `unsafe` of it in its `raw` module -- and no
> longer through the `rustix` crate this record names; what it says of the
> calls themselves stands.

## Context

Q-135 has a machine keep its domain pointing at its public address, by
dyndns2 over HTTPS or by a DNS UPDATE signed with TSIG (RFC 2136, RFC 8945),
from a program of its own on the target system that runs under systemd with
the one secret the keyring gives its unit. The program is static against musl,
as everything atomos puts on a machine is (§5), and is the first such program
that makes requests to the outside: it needs an HTTP client with TLS, an
HMAC, randomness for a message's id nobody between can guess, and the
kernel's announcements of a changed address.

Debian's clients for this -- `ddclient`, in Perl, and `nsupdate`, BIND's --
are external commands, each with an interpreter or BIND's libraries on the
machine for one request every few minutes, and run by a timer or a polling
loop of their own rather than woken when the address changes.

## Decision

**A program of our own, `atomos-dyndns`, on crates the build already
compiles.** No crate is new to `Cargo.lock`:

- **`ureq`** 3 with **`rustls`** on **`ring`** and the machine's own trust
  store (`platform-verifier`), the same features `atomos-oci` asks registries
  with. On a Linux machine the verifier reads `/etc/ssl/certs/ca-certificates.crt`
  -- Debian's `ca-certificates`, which the module installs -- and refuses to
  connect where it finds no certificate at all. It verifies as `rustls` does
  everywhere else in atomos: no exception for a provider, no switch to turn it
  off. *Since Q-237* it is `atomos-https`: `ureq` with OpenSSL's TLS, the same
  store under `/etc/ssl/certs`, TLS 1.2 at the least, the host name checked --
  still no exception and no switch.
- **`ring`** for HMAC-SHA256, the TSIG algorithm RFC 8945 §6 says every
  implementation must have and the one `tsig-keygen` makes by default, and
  for the id's randomness.
- **`rustix`** (`net`, `time`) for a route netlink socket: a dump of the
  interface's addresses, and the kernel's announcement of each one added or
  taken away, which is how a PPPoE session's new address is noticed when it
  is there rather than at the next poll -- without `unsafe` code (§3).

The DNS messages it needs -- a name, an SOA question, the update, the TSIG
record -- are written by hand in a few hundred lines rather than with a DNS
library's whole model of DNS for four records, and are held to BIND: the update
this program signs carries, byte for byte, the MAC `nsupdate` signs the same
update with, and an answer `nsupdate` refuses is one this program refuses
(`crates/atomos-dyndns/tests/rfc2136.rs`, in the `mechanism` stage).

**`ring`'s C is compiled by `clang` for the musl target**
(`CC_x86_64_unknown_linux_musl` in `.cargo/config.toml`). The `cc` crate
would otherwise look for `x86_64-linux-musl-gcc` or `musl-gcc`, a wrapper a
build machine has only with `musl-tools` installed for it; `clang` targets
musl from the one installation, with the same `-march=x86-64-v3` the rest of
the C is compiled with. It is the one C in a static program so far.

The program is 2.0 MB static, stripped, with fat LTO; `atomos-keyring` is
2.1 MB.

*Alternatives:* `ddclient` or `nsupdate` run by a timer -- an interpreter or
BIND's libraries on every machine that keeps a domain, polling where the
kernel would say; `hickory-proto` for the DNS messages; `musl-gcc`
(`musl-tools`), one more package on the build machine beside the `clang` it
has.

*To drop it:* the protocols are three modules (`dyndns2`, `update`, `tsig`)
behind one loop in `main.rs`; `nsupdate` and a provider's own answers are what
a replacement would be held to.
