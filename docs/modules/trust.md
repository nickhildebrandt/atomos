# trust

## Summary

The instance's own root among a machine's authorities (round 15). Where a
machine of a [project](../planning/projects.md) serves a site with a
certificate of the internal CA, every machine of the project is to reach it as
a device that was given the root does — derived, nobody writes it. This module
puts the root, as `atomos vault ca` made it, where Debian's `ca-certificates`
takes a local authority from, `/usr/local/share/ca-certificates/atomos-instance.crt`,
and Debian's own `update-ca-certificates` puts it in the bundle every client
reads, `/etc/ssl/certs/ca-certificates.crt`: curl, OpenSSL, GnuTLS and the
Rust programs alike.

## Parameters

None ([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
a machine of a project does not choose to trust the project. What decides it:

| What | Where | What it does here |
| --- | --- | --- |
| A site with a certificate of the internal CA | any single machine of the project: a service on a `port`, not `proxied: false`, not `certificate: public` ([caddy](caddy.md)) | Every machine of the project trusts the root, a class's devices among them |
| The root's certificate | `atomos.project.keys/ca-root.crt` beside the project file, or the directory `--keys` names — where `atomos vault ca` writes it ([the CLI](../cli.md)) | Read by `validate` and `build`; not there, the image trusts nothing of the instance's and [`instance-root-not-made`](../warnings/instance-root-not-made.md) says so |

`validate` and `build` say it under `trust`: the instance's root, or nothing
of the instance's yet, with the sites it is for.

## Prerequisites

[`apt`](apt.md): `ca-certificates` is installed through the package module
like every other ([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)).
[`system-file`](system-file.md) writes the root, as a value: a certificate
with a comment before it is text in front of an authority.

## Declared ports

None.

## Hardening

Nothing runs: the bundle is made in the build sandbox, by Debian's program,
and is files.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/golden.rs`: the router of a
project whose file server serves a site of the internal CA, built with the
root bound, writes the root and nothing else (golden `trust/root`), installs
`ca-certificates` and asks for `update-ca-certificates`; built without a root,
it writes nothing and asks nothing.

**Oracle.** `update_ca_certificates_puts_the_root_the_module_writes_in_the_bundle_its_claim_asks`
(`crates/atomos-modules/tests/trust.rs`): the file the module wrote, a root
OpenSSL made, put where Debian's `update-ca-certificates` reads it, in a user
and mount namespace over directories of the test's own; before the bundle is
made the claim's own command fails, made it holds, broken by the claim's own
breaker it fails, mended it holds again.

**Derived claims**, from the project's entry of the first machine that serves
a site of the internal CA (`atomos.project.yaml: machines.name:<line>`), made
only where the root was there to give:

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `trust:root_installed` | L1 | `/usr/local/share/ca-certificates/atomos-instance.crt` is the root, whole | The authority is where Debian takes a local one from |
| `trust:root_trusted` | L3 | `openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt` of the root: a self-signed root verifies against a bundle only where the bundle holds it | Every client reading the bundle trusts the instance's sites. Broken by taking the root aside and making the bundle afresh |

**Scenario.** The QEMU acceptance test boots the office gateway, whose
project's file server serves its wiki with a certificate of the internal CA,
built with a root in its keys directory, and requires both claims to hold;
the breaking run breaks and mends `trust:root_trusted`.

## Pitfalls

**A root made after the build is not in the image.** The root is read when
the machine is built: `atomos vault ca` first, then the build — the warning
says so until then.

**Chromium does not read the bundle.** A kiosk's browser keeps its own
authorities; it is given the root with the browser's own settings, round 15's
Chromium work (V10).

## Example

The office: the file server's wiki is a site of the internal CA, so the
gateway trusts the root as much as the file server does
([the project](../../examples/office/atomos.project.yaml)):

```text
$ atomos vault ca examples/office
$ atomos build examples/office/gateway.atomos.yaml
...
│ trust        the instance's root, among the  because files's wiki is served with a certificate
│              authorities every client here   of the internal CA, and every machine of the
│              reads                           project may reach it
```

## See also

- [caddy](caddy.md) — the sites of the internal CA, and how they are issued
- [`internal-certificate`](../warnings/internal-certificate.md) — the devices outside the project, which are told to trust the root by their management
- [projects](../planning/projects.md#derivation) — the derivation
