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
OpenSSL, GnuTLS and the Rust programs alike. On every image, with a root or
none, it writes the bundle and atomos's own store, `/etc/atomos/roots.pem`,
the one store atomos's own programs read there: the same roots, but never an
organisation's authority (Q-568). Where that store is not -- a build
machine, a distribution atomos did not make -- atomos's own clients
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
  runs to tell of the root -- and so no organisation's authority reaches
  Java's keystore, whose verifier would trust it for every name (measured,
  [decision 0391](../decisions/0391-an-organisation-s-authority-held-to-the-project-s-domain-by-a-cross-certified-anchor.md));
- no link among the roots' files ends at a directory, which the program
  would look for roots in;
- no file of `/etc/ssl/certs` but the bundle and the roots' links holds a
  certificate or a revocation list of its own that `openssl rehash` would
  link by its hash (ssl-cert's snakeoil, a package's `.pem`): the directory is
  written with the roots' links alone;
- every root's file is one certificate.

**The project's declared cryptographic exceptions** are this module's to
write as well, where the project declares any: each server or site the
project's `cryptographic_exceptions` names, with what it allows below
atomos's cryptography, acknowledged
([`older-cryptography-excepted`](../warnings/older-cryptography-excepted.md)),
goes into `/etc/atomos/cryptographic-exceptions`, written by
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
| The organisation's own authorities | the project's `authorities`, each a certificate in PEM, under its `domain` ([the schema](../schema/README.md#the-organisations-own-authorities-for-its-domain-alone)) | Every machine of the project trusts each for the domain alone -- narrower where its own name constraints are -- by the anchor the build made for it: its people's programs and its browser by its policy; never atomos's own fetches, nor Java's keystore; containers not yet (roadmap M18.53) |

An organisation's own authority is refused for now: `validate` and `build`
refuse a project that names `authorities`, because a program that checks a
certificate by OpenSSL, curl among them, would accept a name outside the
project's domain below it, so it is not trusted until that is closed
([decision 0391](../decisions/0391-an-organisation-s-authority-held-to-the-project-s-domain-by-a-cross-certified-anchor.md)'s
amendment of 2027-01-02); no image carries one meanwhile.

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
bundle's member whole; built without a root, it lays nothing of the
instance's, and atomos's own store is written all the same, the bundle's
roots byte for byte. The writer's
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

And of each organisation's authority the project names, from its line of
`authorities` (`atomos.project.yaml: authorities:<line>`), by its file stem
-- its SHA-256 fingerprint in lower-case hexadecimal -- and of the browser,
where the image carries it:

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `trust:authority_trusted/<stem>` | L3 | `openssl verify -no-CApath -no-CAstore -CAfile /etc/ssl/certs/ca-certificates.crt` of its cross-certificate -- that file alone, `/usr/local/share/ca-certificates/atomos-authority-<stem>.crt` | The people's bundle holds the anchor that holds the authority to the domain. Broken by laying atomos's own store over the bundle |
| `trust:authority_not_atomos_s/<stem>` | L3 | the same, against `/etc/atomos/roots.pem`: refused, `unable to get local issuer certificate` | atomos's own store holds nothing of the organisation's (Q-568). Broken by laying the people's bundle over it |
| `trust:authority_lasts/<stem>` | L3 | `openssl x509 -checkend` of the cross-certificate, sixty days in seconds | It fails sixty days before the authority ends, as the root's does. Broken by laying a certificate that ends in thirty days over it |
| `trust:browser_told` | L1 | `/etc/chromium/policies/managed/atomos-authorities.json` is the policy, whole | The browser is told the instance's root and every authority with the names each counts for |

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
`an_organisation_s_authority_opens_its_domain_s_sites_and_no_other_in_browser_and_curl`
(`crates/atomos-cli/tests/qemu/certified_organised.rs`): a desktop machine of a
project under `office.example.com` that names, in its file, an
organisation's authority whose own name constraints permit the wider
`example.com`; a person serves a site of the domain and `shop.example.com`,
each with a certificate of the authority, and opens them: the domain's site
opens in Chromium, by curl and by GnuTLS's client, the name outside is
refused by all three -- GnuTLS takes the cross-certificate for the anchor,
so it shows the cross-certificate itself holds the domain -- and OpenSSL's
client held to atomos's own store refuses the domain's site too. Broken --
the authority itself laid over the bundle, the anchor and the
cross-certificate, and Chromium told it by `CACertificates`, with no
domain -- the name outside opens in all three; mended, it is refused again.

## Pitfalls

**A root made after the build is not in the image.** The root is read when
the machine is built, after the build has made it where the project's vault
lacks it: the build of the machine whose clock is certified by it makes it,
and so does that of any machine whose vault opens at boot. A machine with no
vault of its own built before then trusts nothing of the instance's -- the
warning says so -- until it is built again.

**Chromium does not read the bundle.** Debian's Chromium verifies by
Chrome's own root store and the person's NSS database, and reads no file of
`/etc/ssl` (Chromium 156, read on 2026-12-25). It is told the instance's
root and every authority of the organisation's by its managed policy,
`CACertificatesWithConstraints`, each with the project's domain the one
name it permits -- where the image carries the browser and the project has
a domain.

**An organisation's authority counts for the project's domain alone**
(D-20261224-1413-11), and where its own name constraints are narrower, for
what the two hold in common: the build makes an anchor of its own that
permits the domain, certifies the authority's name and key again under it
(RFC 4158's cross-certificate) with the domain's constraints, narrowed by
the authority's own, and drops the anchor's key; the pair is kept beside
the project's keys, `authorities/<stem>.<domain>.pem`, and every build
ships the same two. The cross-certificate carries the constraints as well
as the anchor because GnuTLS and NSS take the first certificate they trust
for the anchor, and stop there. An authority whose own constraints leave
no name of the domain is refused by `validate`. A pair whose constraints
are not those is refused when it is read back. The authority itself is
never laid among the roots. atomos's own programs read
`/etc/atomos/roots.pem`, the same roots without the pair, written on every
image (Q-568).

**What the pair holds, form by form** (OpenSSL 3.5.10 and GnuTLS 3.8.9,
measured 2027-01-01;
[decision 0391](../decisions/0391-an-organisation-s-authority-held-to-the-project-s-domain-by-a-cross-certified-anchor.md)'s
amendment). A constraint holds only the forms of name it lists, so the
pair lists the domain in every form a library holds to a subtree the
domain can be written as: DNS names, the hosts of URIs and of mailboxes at
the domain and below it, and no address. Both libraries refuse a DNS name,
a common name with a dot written as a host's name, an address or a
mailbox -- in the alternative names or the subject's `emailAddress` --
outside the domain; OpenSSL also a URI's host and an `SmtpUTF8Mailbox`,
which GnuTLS holds to no subtree; GnuTLS also a common name without a dot
(`CN=intranet`), which OpenSSL takes for a host's name unconstrained where
no DNS name stands beside it, and a wildcard common name with no
alternative name beside it (`CN=*.evil.com`), which OpenSSL 3.5.10 and
curl 8.14.1 take below the pair.
Neither holds the subject's own name, an SRV-ID or any other `otherName`.
A program that trusts a certificate by a form its library does not hold
trusts the organisation's for whatever it names. Whether a common name
counts as a host's name is each program's own call to OpenSSL, which no
configuration of the machine's sets. Three refusals within: GnuTLS refuses
a certificate whose common name is no name of the domain and that carries
no DNS name, as a person's certificate for mail may be; OpenSSL a URI of
no host (`urn:`); webpki, by its source, every certificate with a URI or a
mailbox among its names.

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
