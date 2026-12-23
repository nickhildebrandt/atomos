# trust

## Summary

The instance's own root among a machine's authorities (round 15). Where a
machine of a [project](../planning/projects.md) serves its clock over NTS with a
certificate of the internal CA, or the project names a receiver of its
telemetry, every machine of the project is to ask it as a device that was
given the root does — derived, nobody writes it. This module
puts the root, as the build that made it wrote it, where Debian's `ca-certificates`
takes a local authority from, `/usr/local/share/ca-certificates/atomos-instance.crt`,
and Debian's own `update-ca-certificates` puts it in the bundle every client
reads, `/etc/ssl/certs/ca-certificates.crt`: curl, OpenSSL, GnuTLS and the
Rust programs alike.

## Parameters

None ([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
a machine of a project does not choose to trust the project. What decides it:

| What | Where | What it does here |
| --- | --- | --- |
| A clock served over NTS | any single machine of the project that serves a network, where the instance has a domain and the machine's vault opens at boot: its certificate is the internal CA's (Q-263), and every machine on a network it runs asks it first (Q-243, [time](time.md)) | Every machine of the project trusts the root, a class's devices among them |
| A telemetry receiver | the project's `telemetry.to`, under the project's domain: every machine that ships its journal checks the receiver against the root alone; one outside the domain is checked against the authority the project names for it instead ([telemetry](telemetry.md), decision 0122) | Under the domain, every machine of the project trusts the root, a class's devices among them; outside it, the receiver derives no trust of the root |
| The root's certificate | `atomos.project.keys/ca-root.crt` beside the project file, or the directory `--keys` names — where the build that makes the root writes it ([the CLI](../cli.md#atomos-build-config)) | Read by `validate` and `build`; not there, the image trusts nothing of the instance's and [`instance-root-not-made`](../warnings/instance-root-not-made.md) says so |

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

Nothing runs: the bundle is made in the build sandbox, by Debian's program,
and is files.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/golden.rs`: a machine of a
project whose router serves its clock over NTS, built with the root bound, writes the root and nothing else (golden `trust/root`), installs
`ca-certificates` and asks for `update-ca-certificates`; built without a root,
it writes nothing and asks nothing.

**Oracle.** `update_ca_certificates_puts_the_root_the_module_writes_in_the_bundle_its_claim_asks`
(`crates/atomos-modules/tests/trust.rs`): the file the module wrote, a root
OpenSSL made, put where Debian's `update-ca-certificates` reads it, in a user
and mount namespace over directories of the test's own; before the bundle is
made the claim's own command fails, made it holds, broken by the claim's own
breaker it fails, mended it holds again.

**Derived claims**, from the project's entry of the first machine that serves
its clock over NTS (`atomos.project.yaml: machines.name:<line>`), made
only where the root was there to give:

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `trust:root_installed` | L1 | `/usr/local/share/ca-certificates/atomos-instance.crt` is the root, whole | The authority is where Debian takes a local one from |
| `trust:root_trusted` | L3 | `openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt` of the root: a self-signed root verifies against a bundle only where the bundle holds it | Every client reading the bundle trusts the instance's servers. Broken by taking the root aside and making the bundle afresh |
| `trust:root_lasts` | L3 | `openssl x509 -checkend` of the root, sixty days in seconds: it does not end before then | It fails from the day [the keyring's watch](../boot/atomos-keyring.md#the-expiry-watch) on the issuing machine begins to say the root ends, on every machine that trusts it, while there is time to renew it (Q-162). Broken by laying a root that ends in thirty days over it |

**Scenario.** `a_desk_keeps_its_clock_through_the_router_it_goes_out_by`
(`crates/atomos-cli/tests/qemu.rs`): the desk of the `behind` fixture, with
the router booted beside it -- its vault opened by its hypervisor, its clock
served over NTS with the certificate the keyring issued -- holds both claims,
asks the router's clock first and synchronises from it, and holds the
project's test that the certificate the router shows on 4460 is trusted.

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
│ trust        the instance's root, among the  because the clock of router is served with
│              authorities every client here   a certificate of the internal CA, and every
│              reads                           machine of the project may ask it
```

## See also

- [time](time.md) — the clock served over NTS, and how its certificate is issued
- [projects](../planning/projects.md#derivation) — the derivation
