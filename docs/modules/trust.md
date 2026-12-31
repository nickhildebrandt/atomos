# trust

## Summary

The instance's own root among a machine's authorities (round 15). Where a
machine of a [project](../planning/projects.md) serves its clock over NTS with a
certificate of the internal CA, or the project names a receiver of its
telemetry, every machine of the project is to ask it as a device that was
given the root does — derived, nobody writes it. This module
puts the root, as the build that made it wrote it and ended by a line break,
among the machine's own authorities,
`/usr/local/share/ca-certificates/atomos-instance.crt`, and writes the bundle
every client reads, `/etc/ssl/certs/ca-certificates.crt`, and the directory
OpenSSL looks a root up in by the hash of its subject, `/etc/ssl/certs`: curl,
OpenSSL, GnuTLS and the Rust programs alike. atomos's own clients
(`atomos_cryptography::tls::trust`) look the root up in the directory, and
leave the bundle beside it unread: both are written from one list, and a
client looks up the roots its servers' chains ask for rather than parsing all
of them (decision 0261, amended 2026-12-26).

**The bundle is written as Debian's `update-ca-certificates` writes it**, byte
for byte, for the same roots, by the module's own code
(`atomos_modules::trust::bundle`), and no program runs for it:

- the roots in the program's order: the distribution's, under
  `/usr/share/ca-certificates`, then the machine's own, under
  `/usr/local/share/ca-certificates`, each by its path, byte by byte;
- the bundle, every root's file in that order, each ended by a line break;
- a link `<name>.pem` to each root's file, named as the program names it — the
  file's name without `.crt`, a space and a comma made `_`, a parenthesis `=`;
- a link `<hash>.<n>` to each of those, as `openssl rehash` names it: the hash
  of the certificate's subject (OpenSSL's `X509_NAME_hash`,
  `atomos_cryptography::tls::trust::Hashed`) and its count among those whose
  subjects share it, in the order of the links' names; a certificate already
  linked by its hash is not linked again.

The roots are read as the program reads them: every `.crt` file under the
two directories, however deep, a link that ends at a file read as that file.
The directory is left as a fresh run of the program leaves it: every link
into the roots' directories taken away, however deep, and every link by a hash
in the directory itself, before the bundle and the links are written, and
every link left ending nowhere after.

The distribution's roots are those Debian's `ca-certificates` ships,
installed through the package module, until atomos reads Mozilla's own list.
A later run of the package's own trigger, under the package module's grant
(§15.5), finds nothing to change while the package is installed. What the
program would read besides the roots is held to what the bundle is written
as, and the build refused, naming it, where it is not:

- the package's list, `/etc/ca-certificates.conf`, names every root the
  package ships, in their order, and leaves none out -- as the package writes
  it when it is installed;
- no other package laid a hook of the program's in
  `/etc/ca-certificates/update.d` (Java's keystore, say), which no program
  runs to tell of the root;
- no link among the roots' files ends at a directory, which the program
  would look for roots in;
- no file of `/etc/ssl/certs` but the bundle and the roots' links holds a
  certificate or a revocation list of its own that `openssl rehash` would
  link by its hash (ssl-cert's snakeoil, a package's `.pem`): the directory is
  written with the roots' links alone;
- every root's file is one certificate.

**The project's declared cryptographic exceptions** are this module's to
write as well, where the project declares any over TLS: each server or
site the project's `cryptographic_exceptions` names over TLS, by its host,
with what it allows below atomos's cryptography, acknowledged
([`older-cryptography-excepted`](../warnings/older-cryptography-excepted.md)),
goes into `/etc/atomos/cryptographic-exceptions` -- one over SSH is the
[SSH client's](ssh.md#the-machines-own-client), never this file's -- written by
`atomos_cryptography::tls::Exceptions` alone. Every client of the machine's
(`tls::Client::machine`; the time client asks at its category's minimum
and reads none) and `atomos-time serve` read it; no program keeps a list of its own ([decision
0066](../decisions/0066-post-quantum-key-exchange.md) as amended on
2026-12-28). Which server is asked how is what the machine trusts, as its
authorities are. Where the project declares none, no file is written.

## Parameters

None ([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
a machine of a project does not choose to trust the project. What decides it:

| What | Where | What it does here |
| --- | --- | --- |
| A clock served over NTS | any single machine of the project that serves a network, where the instance has a domain and the machine's vault opens at boot: its certificate is the internal CA's (Q-263), and every machine on a network it runs asks it first (Q-243, [time](time.md)) | Every machine of the project trusts the root, a class's devices among them |
| A telemetry receiver | the project's `telemetry.to`, under the project's domain: every machine that ships its journal checks the receiver against the root alone; one outside the domain is checked against the authority the project names for it instead ([telemetry](telemetry.md), decision 0122) | Under the domain, every machine of the project trusts the root, a class's devices among them; outside it, the receiver derives no trust of the root |
| The root's certificate | `atomos.project.keys/ca-root.crt` beside the project file, or the directory `--keys` names — where the build that makes the root writes it ([the CLI](../../manual/src/concepts/what-a-build-delivers.md)) | Read by `validate` and `build`; not there, the image trusts nothing of the instance's and [`instance-root-not-made`](../warnings/instance-root-not-made.md) says so |

`validate` and `build` say it under `trust`: the instance's root, or nothing
of the instance's yet, with the clocks it is for.

## Prerequisites

[`apt`](apt.md): `ca-certificates` is installed through the package module
like every other ([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)).
[`system-file`](system-file.md) writes the root, as a value: a certificate
with a comment before it is text in front of an authority.

## Declared ports

None.

## Hardening

Nothing runs: the bundle and its links are files the module writes. No
program is run in the build sandbox for them, and the module could not hand
the sandbox one: the three doors that make a grant are the module kit's
alone, so a call from this module does not compile, and each way through
them -- the dpkg step, a package atomos built, a recipe, the image's cache
builders' step -- is refused by the `clippy` stage in every file the owner
table does not grant it, this module's among them (CONTRIBUTING §3,
roadmap M15.127). What it asks of dpkg is `ca-certificates` by name,
through the package module. The golden test holds that every program its
build runs is the package module's dpkg.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/golden.rs`: a machine of a
project whose router serves its clock over NTS, built with the root bound,
writes the root, the bundle and its two links (golden `trust/root`), installs
`ca-certificates`, and the sandbox runs nothing but the package module's
dpkg; a root without a last line break is written with one, and is the
bundle's member whole; built without a root, it writes nothing. The writer's
own tests (`trust/bundle.rs`): each link named by the hash of its target's
subject, two subjects of one hash counted `.0` and `.1`, the bundle's order
and line breaks, a certificate given twice linked once, what the program
would not read refused by its path; and as properties, the bundle read back is
the roots given and each is found by its hash, and the bundle is the
distribution's roots and then the machine's, each in its paths' order,
whatever their names (the writer takes the roots as a set, by path, so the
order they are given in cannot change a byte). The module's own
(`trust/mod.rs`): a path followed through its links as the kernel follows
them, the roots read as the program finds them, the package's list held to
them, a hook refused, a certificate or revocation list of its own in the
directory refused, and the directory left as a fresh run leaves it.

**Oracle.** `update_ca_certificates_puts_the_package_s_roots_and_the_module_s_as_the_module_writes_them`
(`crates/atomos-modules/tests/trust.rs`, the mechanism stage): Debian's
`update-ca-certificates --fresh`, in a user and mount namespace over
directories of the test's own, over every root of the `ca-certificates`
package installed on the build machine, the root the module wrote and, beside
it, two roots whose subjects share a hash, one of the package's given again,
names the program changes for their links, one a directory down and a link to
one of them — the bundle and every link equal to the module's, byte for byte; then the claim's
own command holds, broken by the claim's own breaker it fails with the root's
file still there, mended it holds again and the directory is as it was.

**Derived claims**, from the project's entry of the first machine that serves
its clock over NTS (`atomos.project.yaml: machines.name:<line>:<column>`), made
only where the root was there to give:

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `trust:root_installed` | L1 | `/usr/local/share/ca-certificates/atomos-instance.crt` is the root, whole | The authority is where Debian takes a local one from |
| `trust:root_trusted` | L3 | `openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt` of the root: a self-signed root verifies against a bundle only where the bundle holds it, or the directory OpenSSL looks in by default links it by its hash | Every client reading the bundle or the directory trusts the instance's servers. Broken by setting aside every member of the bundle that is the root's file, byte for byte, and the link by its hash that names the root's own link, the root's file left where it is; a bundle with no such member, or no such link, fails the breaker |
| `trust:root_lasts` | L3 | `openssl x509 -checkend` of the root, sixty days in seconds: it does not end before then | It fails from the day `atomos validate` and `atomos build` begin to say the root ends ([`ca-root-ending`](../warnings/ca-root-ending.md)), on every machine that trusts it, while there is time to renew it (Q-162). Broken by laying a root that ends in thirty days over it |

**Scenario.** `a_desk_keeps_its_clock_through_the_router_it_goes_out_by`
(`crates/atomos-cli/tests/qemu.rs`): the desk of the `behind` fixture, with
the router booted beside it -- its vault opened by its hypervisor, its clock
served over NTS with the certificate the keyring issued -- holds both claims,
asks the router's clock first and synchronises from it, and holds the
project's test that the certificate the router shows on 4460 is trusted.
`a_desk_trusts_the_instance_s_root_until_its_member_and_link_are_set_aside`
(the same file) tests the same desk with every claim broken: `trust:root_trusted`
and `trust:root_lasts` hold, fail while their breakers have set the root
aside or laid one that ends sooner, and hold again once mended.

## Pitfalls

**A root made after the build is not in the image.** The root is read when
the machine is built, after the build has made it where the project's vault
lacks it: the build of the machine whose clock is certified by it makes it,
and so does that of any machine whose vault opens at boot. A machine with no
vault of its own built before then trusts nothing of the instance's -- the
warning says so -- until it is built again.

**Chromium does not read the bundle.** A kiosk's browser keeps its own
authorities; it is given the root with the browser's own settings, round 15's
Chromium work (V10).

## Example

A project whose router serves its network NTS, the instance having a domain
and the router's vault opening from its hypervisor, so that the desk beside it
trusts the root (the `behind` fixture of the acceptance tests):

```text
$ atomos build behind/desk.atomos.yaml
...
│ Decision      Decided                          Why                                               │
...
│ trust         the instance's root, among the   the clock of router is served with a certificate  │
│               authorities every client here    of the internal CA, and every machine of the      │
│               reads                            project may ask it                                │
...
```

## See also

- [time](time.md) — the clock served over NTS, and how its certificate is issued
- [projects](../planning/projects.md#derivation) — the derivation
