# Warnings

Every warning an atomos command raises is one entry of one catalogue
(CONTRIBUTING §6a, the owner's rule of 2026-10-18;
[decision 0042](../decisions/0042-the-warnings-catalogue.md)): an identifier,
a category, and a page here that says what it says, why it warns and what to
do. A command says each with its identifier --

```
warning[clients-isolated-on-a-wire]: the clients of "lan" are isolated (networks.clients, line 9), and this machine keeps apart only what passes through it: ...
```

-- all of them together at the end of what it says, and the build's record
keeps them ([the record](../build/manifest.md)). A warning without an entry,
or an entry nothing raises, is a defect the `docs` stage refuses.

## The categories

| Category | What it is about |
| --- | --- |
| security | The machine is less safe than it could be, or than it looks |
| configuration sense | The configuration says something it likely does not mean, or that the machine cannot keep |
| not built yet | What the configuration says and nothing builds yet |
| the build | What the build machine could not do for this build: the archive, the cache |
| the test | What a test could not show |

## Acknowledging a warning

A warning the configuration decided -- its own words, not the archive's answer
or the cache -- may be acknowledged: by its identifier, and only with a reason
beside it (Q-225).

```yaml
acknowledge:
  - warning: clients-isolated-on-a-wire
    because: the switch keeps every port of the guest VLAN apart
```

`because` is required, and is a sentence -- three words at the least; an
acknowledgement without one is refused, and so is one of a warning that
cannot be acknowledged, or of an identifier that is no warning at all. An
acknowledged warning is not said as a warning any more: the command says that
it was acknowledged, and why, and the record keeps both. One that nothing
raises is a warning of its own,
[`acknowledged-but-not-raised`](acknowledged-but-not-raised.md). An error is
never a warning, and cannot be acknowledged.

## Settings that weaken the machine

Some warnings say that a setting makes the machine weaker than it would be
without it: names passed on without their signatures checked, root over SSH, a service's own port on the internet, a pool that
does not repair what it finds. Each is a **build error until the
configuration acknowledges it**, with its reason (round 15, rule 3.1):
`atomos validate` and `atomos build` refuse it at the setting's line, saying
the acknowledgement that lets it build. Acknowledged, it is said with its
reason at every build, as every acknowledged warning is. They are marked
*required* in the catalogue below.

## The catalogue

| Identifier | Category | What it warns of | Acknowledgeable |
| --- | --- | --- | --- |
| [`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md) | security | Isolated clients on a wire reach each other through the switch | yes |
| [`internal-certificate`](internal-certificate.md) | security | A site is served with a certificate of the internal CA | yes |
| [`instance-root-not-made`](instance-root-not-made.md) | security | The project's machines are to trust a root that is not made yet | no |
| [`vault-entry-unused`](vault-entry-unused.md) | security | The project's vault holds an entry no machine refers to | no |
| [`caa-missing`](caa-missing.md) | security | No CAA record says who may issue a site's certificate | yes |
| [`public-site`](public-site.md) | security | A site is reachable from the internet | yes |
| [`service-on-the-internet`](service-on-the-internet.md) | security | A service's own port is reachable from the internet | yes, required |
| [`pool-without-integrity`](pool-without-integrity.md) | security | A pool finds its checksum errors and does not repair them | yes, required |
| [`root-over-ssh`](root-over-ssh.md) | security | Root may log in over SSH, by key | yes, required |
| [`dns-without-dnssec`](dns-without-dnssec.md) | security | Names are passed on without their signatures checked | yes, required |
| [`writable-container-root`](writable-container-root.md) | security | A container may write to its own root | yes, required |
| [`node-without-pnpm`](node-without-pnpm.md) | security | A web app is built on Node without pnpm | yes |
| [`archive-not-asked`](archive-not-asked.md) | security | The archive could not be asked: security updates since may be missing | no |
| [`archive-never-answered`](archive-never-answered.md) | security | The archive has never answered on this machine | no |
| [`packages-not-checked`](packages-not-checked.md) | security | Packages from the cache were not checked against the archive | no |
| [`packages-without-checksum`](packages-without-checksum.md) | security | Installed packages are recorded without a checksum | no |
| [`account-id-displaced`](account-id-displaced.md) | configuration sense | An account has another id than its name leads to | yes |
| [`account-id-held-by-the-image`](account-id-held-by-the-image.md) | configuration sense | An account's id is held by one the image already had | yes |
| [`raw-image-is-only-the-esp`](raw-image-is-only-the-esp.md) | configuration sense | The raw image is a boot stick, not an installed system | yes |
| [`certificate-not-kept`](certificate-not-kept.md) | configuration sense | A site's certificate is asked for again at every boot | yes |
| [`databases-in-memory`](databases-in-memory.md) | configuration sense | PostgreSQL keeps its databases in memory, and loses them at every reboot | yes |
| [`public-name-unknown`](public-name-unknown.md) | configuration sense | A site of Let's Encrypt's has no address in public DNS | yes |
| [`caa-refuses-lets-encrypt`](caa-refuses-lets-encrypt.md) | configuration sense | A CAA record keeps Let's Encrypt from issuing a site's certificate | yes |
| [`acknowledged-but-not-raised`](acknowledged-but-not-raised.md) | configuration sense | A warning is acknowledged that nothing raises | no |
| [`unbuilt-live-installer`](unbuilt-live-installer.md) | not built yet | The live installer is not built yet | yes |
| [`unbuilt-storage-pools`](unbuilt-storage-pools.md) | not built yet | An installation's pools are not made yet | yes |
| [`unbuilt-network-ports`](unbuilt-network-ports.md) | not built yet | A network without a port does not come up | yes |
| [`unbuilt-vault-at-boot`](unbuilt-vault-at-boot.md) | not built yet | The vault is not opened at boot | yes |
| [`unbuilt-backup`](unbuilt-backup.md) | not built yet | The machine is not backed up yet | yes |
| [`unbuilt-ssh-host-key`](unbuilt-ssh-host-key.md) | not built yet | The SSH host key is not kept from one boot to the next | yes |
| [`debian-support-ending`](debian-support-ending.md) | the build | The Debian this atomos builds on nears the end of its security support | no |
| [`no-rescue-shell`](no-rescue-shell.md) | the build | The initramfs carries no rescue shell | no |
| [`indexes-unread`](indexes-unread.md) | the build | The archive's package indexes could not be read | no |
| [`not-kept`](not-kept.md) | the build | Something built was not kept in the cache | no |
| [`not-tested`](not-tested.md) | the test | The image was built and not tested | no |
| [`prober-doubts-itself`](prober-doubts-itself.md) | the test | The prober's claims about itself did not all hold | no |
