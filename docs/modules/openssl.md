# openssl

## Summary

The machine's one OpenSSL configuration, on every image (roadmap M4.25, the
cryptography standard's section 3.5). Every image carries OpenSSL -- systemd
links it -- and every program that speaks TLS through it starts each
connection from `openssl.cnf`'s `system_default`. Left to OpenSSL's defaults,
a program that says nothing of its own TLS would offer TLS 1.2, the suites of
128 bits and `ffdhe2048`, and a release could change them unseen
([decision 0066](../decisions/0066-post-quantum-key-exchange.md): groups are
never left to the default). This module writes the file from the policy, once:

```text
openssl_conf = atomos

[atomos]
ssl_conf = atomos_tls

[atomos_tls]
system_default = atomos_system_default

[atomos_system_default]
MinProtocol = TLSv1.3
Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
Groups = SecP384r1MLKEM1024:*X25519MLKEM768
Options = -TxCertificateCompression, -RxCertificateCompression
```

TLS 1.3 as the floor, its two suites of 256 bits
(`atomos_cryptography::policy::TLS13_SUITES`) and the groups a client of
atomos's offers a server that is not atomos's (`atomos_cryptography::tls::GROUPS`,
the policy's `TLS_FOREIGN`): the highest level, `SecP384r1MLKEM1024`, listed
first without a share -- a server that prefers it asks for it -- and the
middle level, `X25519MLKEM768`, with its share sent at once (the `*`); no
classical group, which only a declared exception allows (decision 0066 as
amended).
And no certificate compressed, sent or received (RFC 8879; decision 0261,
item 5): no peer is asked for a certificate that is inflated before
anything of it is authenticated. The policy's own lists, rendered by
`atomos_cryptography::tls::system`, never spelled a second time.

Today the file alone keeps certificate compression off, for atomos's own
programs too: atomos-openssl switches off only compression of the records
(`SSL_OP_NO_COMPRESSION`). Once tlscontext (roadmap M4.217) lands, the
binding switches certificate compression off on every context it makes,
after OpenSSL has read this file, and for atomos's own programs it decides
then; the file still decides it for every other program. The file's test
holds a context made under it to OpenSSL's two bits: today only the file
can have set them, and once the binding sets them on every context the test
no longer tells the file from the binding -- it says then only that the
bits are set.

A program that says its own version, suites or groups as it makes its TLS
context keeps what it said: OpenSSL applies `system_default` as the context
is made and every setting after it over it. atomos's own clients and servers
say theirs (`atomos_cryptography::tls`), and so does a connection declared to
need TLS 1.2 -- the one road to TLS 1.2 (Q-411, Q-412), which the file does
not open for anyone else. A program that says nothing -- Unbound asking its
resolvers, whose `unbound.conf(5)` at 1.26.3 (Debian 13's package, read on
2026-12-27) has `tls-*` options for ciphers, suites and versions and none
for a group or a curve -- speaks the standard.

## Parameters

None, and there will not be one
([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)): a
machine whose TLS is OpenSSL's defaults is not one this project builds, and a
program whose TLS differs says so in its own configuration, where its reader
sees it.

## Prerequisites

[`system-file`](system-file.md), which writes the file and the link with the
header that names their writer, and [`apt`](apt.md), whose `dpkg` settings
leave both paths to this module.

## Declared ports

None: a file, read by every program that speaks TLS through OpenSSL.

## Hardening

**One file, for every program.** `/etc/ssl/openssl.cnf`, where OpenSSL's own
install lays it (`--openssldir=/etc/ssl`) and Debian's `openssl` package does,
and `/usr/lib/ssl/openssl.cnf`, where Debian's `libssl` reads it (its
`OPENSSLDIR`), a link to the first as that package makes one -- so the file is
read whether or not the image holds the package. dpkg unpacks neither
(`path-exclude`, [`apt`](apt.md)): no package installed before or after this
module's step takes the policy back.

**No program is handed another.** A unit that would set `OPENSSL_CONF`,
`OPENSSL_MODULES` or `OPENSSL_ENGINES` -- another file, or other code to load
as OpenSSL's -- is refused where the unit is made ([the unit
module](systemd-unit.md#no-unit-hands-openssl-another-policy)). A copy over
either path is refused where the configuration is read
([`files`](files.md), where the hardening lives).

**No provider, no include.** The file activates no provider and includes no
other file: a provider activated here is loaded into every program on the
machine, where the legacy provider is loaded in a library context of its own
by the programs the rulings name ([the recipes](../build/recipes.md)).

## Tests

| Test | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `the_machine_s_configuration_says_the_policy_s_tls_and_nothing_else` | L1 | The rendered file, read section by section: `openssl_conf` leads to `ssl_conf`, which leads to `system_default`, which says exactly the floor, the suites and the groups -- the policy's own lists as the oracle -- and no other section, provider or include (REQ-SEC-244) | The file says the standard and nothing OpenSSL would load besides |
| `a_program_that_says_nothing_itself_speaks_the_machine_s_tls_and_one_that_says_its_own_keeps_it` | L1 | A client that sets nothing, under the file, against `openssl s_server`: TLS 1.3 with the 256-bit suite, the groups offered as the server reports them, the hybrid first; refused by a server of TLS 1.2 alone, of a 128-bit suite alone, of `ffdhe2048` alone; a client that sets TLS 1.2 as its own minimum reaches the TLS 1.2 server. Under an empty file all three servers are reached (REQ-SEC-245) | OpenSSL reads the file, holds a silent program to it, and lets a program's own word stand |
| `unbound_s_tls_has_the_machine_s_openssl_policy_and_no_other` | L1 | A router over TLS and one in the clear: the file written with its header, the policy rendered, and Debian's link to it (REQ-SEC-248) | Every image carries the file, whatever its resolvers |
| `unbound_asks_over_tls_as_the_build_says_or_not_at_all` | oracle | The built Unbound, with the machine's file and nothing of its own, asks a stand-in resolver: the server reports the groups its hello offered, the hybrid first; a server of TLS 1.2 alone refused, and answered once Debian's link is hidden (an empty file system over `/usr/lib/ssl`) | A program with no option for its groups offers the machine's, and the file -- not Unbound's own `tls-protocols` -- holds it to TLS 1.3 |
| `whose_openssl_configuration` (in the `apt` oracle) | oracle | Real dpkg, `ca-certificates` (which brings `openssl`) installed after this module's step and before it: the file is the module's either way, and the link the link (REQ-SEC-247) | No package step takes the policy back |
| `files`' refusal of both paths | L1 | `files[].to` either path refused, a file beside them taken (REQ-SEC-247) | No copy replaces the policy |
| The unit builder's refusal | L1 | See [the unit module](systemd-unit.md#tests) (REQ-SEC-246) | No unit hands OpenSSL another policy |

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `system:openssl-policy` | L3 | OpenSSL's own server and client, neither told a version, a suite or a group, over a socket of the claim's own: the server's page (`s_server -www`) says exactly the policy's two suites in common and the client's hello offering the policy's groups in its order, the hybrid first | Debian's `libssl` on the booted machine reads the file through its link and holds a program that says nothing to TLS 1.3 at the least -- a lower least version would offer TLS 1.2's suites, which the server has in common -- with the standard's suites and groups. The breaker lays an empty file over `/etc/ssl/openssl.cnf`, which either `libssl` -- Debian's through its link, OpenSSL's own build where it is -- reaches, and OpenSSL's defaults speak: the suite of 128 bits and `ffdhe2048` among them |

The claim is made of every image, from no field ("(always)"). It runs the
`openssl` program, which Debian's `ca-certificates` brings onto every image
today; the first image of atomos's own base carries it once OpenSSL's recipe
lays `/usr/bin/openssl` there, and until then the claim is listed among the
first image's claims that run a program it lacks (atomos-config's
`claimed_programs`). Its script is held by the test
`every_image_asks_its_openssl_what_a_program_that_says_nothing_offers`
(atomos-config), run by the build machine's OpenSSL under the machine's file
and under `/dev/null`, as the breaker leaves it. Not yet asked on the booted machine: the hello's
order as a resolver's server records it, and 00-declaredtls12's declared
connection (roadmap M4.25's waits).

## Pitfalls

**A file over it is refused**, with where the hardening lives as the reason:

```yaml refused files.to
# gw01.atomos.yaml
files:
  - from: ./openssl.cnf
    to: /etc/ssl/openssl.cnf
    mode: "0644"
```

**The `openssl` command's own defaults are not in it.** Debian's file
carries sections for `openssl req` and `openssl ca` -- `v3_ca`, the
extensions that make a self-signed certificate an authority's --, which the
machine's file leaves out: on the machine, `openssl req -x509` says an
authority's extensions only where they are asked for (`-addext
basicConstraints=critical,CA:TRUE`). atomos makes no certificate with the
command -- its authorities are `atomos-pki`'s --, and its tests say every
extension they need.

**A program that needs TLS 1.2 says so itself**, in its own configuration
and declared as the exception it is (Q-411, Q-412): the machine's floor is
not lowered for it.

**A refused handshake says so, in OpenSSL's words.** A program that says
nothing of its own TLS, asking a server that agrees none of the file's
groups -- no hybrid with ML-KEM, a classical group alone -- ends with the
server's alert 40, which curl, `openssl s_client` and every program that
prints OpenSSL's error say as `ssl/tls alert handshake failure` (the
server's own log: `no suitable key share`); a server that speaks nothing
newer than TLS 1.2 with alert 70, `tlsv1 alert protocol version` (the
server's: `unsupported protocol`). Both measured on 2026-12-30 with
OpenSSL 3.5.10 against servers of each kind. Neither is lowered for here:
the one road to such a server is an exception declared for it, by its
name, in the project's `cryptographic_exceptions`
([decision 0066](../decisions/0066-post-quantum-key-exchange.md), the
[project file's reference](../schema/reference/atomos.project.yaml)),
which atomos's own clients read and apply to that server alone. A program
that is not atomos's reads no exception: one that must reach such a
server says its version or groups in its own configuration, for that
server, as the exception names it -- and the machine's resolvers can have
none (the [unbound](unbound.md#over-tls) module).

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

## See also

- [unbound](unbound.md#over-tls) -- the resolver whose groups the file decides
- [systemd-unit](systemd-unit.md#no-unit-hands-openssl-another-policy) -- the
  variables no unit sets
- [files](files.md) -- the paths no copy replaces
- [what every image has](../build/what-every-image-has.md)
