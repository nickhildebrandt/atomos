# Decided, not built yet

What the owner has decided and nobody has built yet, in full, so that the
decision outlives the question that asked for it. An entry leaves this page in
the change that builds it, for the place it then lives — a decision record, a
module's page, the schema — and the [questions' index](../QUESTIONS.md#settled)
points there instead.

Answered 2026-10-07 unless an entry says otherwise.

*Amended 2026-12-24* (transitionrecords; [decision 0300](../decisions/0300-the-exit-from-debian.md)
as amended; the owner, D-20261224-0207, D-20261224-0210): an entry below that
names Debian as the source of a component -- the shim (Q-137),
PostgreSQL (Q-141), the prober's root (Q-144), dbus (Q-165), GNOME 48,
Chromium's wrapper -- reads under the exit from Debian:
the images keep Debian's package until the roadmap M24 stage that builds the
component, no new work meanwhile only serves Debian's package, and the build
environment and the development environments are the only Debian that
stays.

*Amended 2026-12-29* (decidedpage; the coordinator's ruling of
2026-12-29 13:20 on the owner's principle "Never forget, reconcile
nightly"): no entry is written here by hand any more. A decision of the
owner's enters this page only through the coordination's register: the
page's last entry, "From the register: decided, not yet in a record", is
written each day by the register's tool and holds every decision of his
that no record names yet, until the record that takes it names its id.
So every decision of his that the register holds is in the repository
within a day of being taken; one whose registered text is not fit for
the public repository -- not English, a quotation, or naming what the
repository does not hold -- stays off the page, its id alone named there,
until the register gives it a text that is. The entries above it stay, and each leaves as the first
paragraph says. A row of that entry's table is the decision's own entry for the
obsolete list's rule (`contract/obsolete`), which is meant: a decision of
his is recorded once it stands there.

---

## Q-085 — Six output formats, several per build, and `write-image`

**Built:** the formats `uki`, `qcow2`, `vmdk`, `vhd` and `raw`, several per build,
written in parallel (Q-110) — [decision 0027](../decisions/0027-every-disk-from-one-layout.md) —
and `atomos write-image` ([the CLI](../../manual/src/reference/commands.md)). **Left:** `live_installer`,
which waits for the installer and the live image.

**Superseded in part (2026-12-09):** the live installer is the project's,
made at any time and carrying every installable image of the project in its
newest build, not a
format in a machine's `output:` list (Q-324); `write-image` becomes the one
command that writes a target, a live image or the live installer onto a
medium, building first what is not built or has changed (Q-323, Q-324).

**Changed again (2026-12-13):** no live image of another kind; the installer
image is built like any atomos system, slots, verity, TPM and Secure Boot,
with the installer role on top (Q-405, [decision 0063](../decisions/0063-one-machine-type.md)).

**Changed again (2026-12-20):** every delivery goes through the installer,
which lays a disk out in the disk's own logical sectors, 512 bytes or 4096
([decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)).
`atomos write-image` is removed with no alias; `atomos installer write`
writes the project's installer medium -- every machine whose target is an
installation, as Q-324 decided -- onto a device or into a file. The
ESP-only `raw` of an installation and `live_installer` are refused in a
configuration; `raw` stays a virtual machine's format.

**Changed again (2026-12-20):** a build writes no disk, and the
configuration names no format: a virtual machine's disk is the installer's,
`atomos installer write <file> <machine>`, written in the format the file's
ending names -- `.qcow2`, `.vmdk`, `.vhd`, `.img` or `.raw` -- and in the
logical sectors `--sector-size` says its hypervisor presents
([decision 0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md)).

**Changed again (2026-12-22, M11.12):** no format per hypervisor (Q-427,
the owner's voice of 2026-12-13; Hyper-V not supported, Q-425): the disk is
one sparse raw image, `.img` or `.raw`, and beside it a flat VMDK descriptor
VMware reads it through; the `qcow2`, `vmdk` and `vhd` writers of a delivery
are removed, decision 0141 amended. What follows is the record of 2026-10.

**The formats:** `uki`, `qcow2`, `vmdk`, `vhd`, `live_installer`, `raw`. The
system is built once and wrapped in every format the `output:` list names.

- `raw` is the GPT disk the qcow2 writer already lays out, written sparse. For a
  target that is installed, a `raw` image holds only the ESP — a boot stick, not
  an installed system — and the build **says so loudly** (§6a), so that nobody
  takes one for the other. That the installer is missing from it is no special
  case: the virtual formats have none either.
- `vhd` is `raw` and a 512-byte footer: fixed VHD, the one Azure takes.
- `vmdk` is built now, not later.
- `qemu-img` is the oracle for every disk format (§7).

Dropped: giving atomos a finished UKI to wrap into a live image. `live_installer`
is a target in the list like any other, and several targets build in one run.

**`atomos write-image <source> <destination>`** writes a `raw` or
`live_installer` image onto a device, with progress — what `dd` does, comfortable
and visible. It is no entry in the YAML or the `output:` list: building and
putting an image on a device are separate acts. Whether it lives in the CLI or a
crate of its own is decided by which is cleaner. Writing to a block device needs
root; that is **checked, and said clearly, before anything is written**, never
discovered halfway.

---

The entries below were answered 2026-10-10.

## Q-115 — The vault at boot

**Changed since** (reconciliation R-52, 2026-12-20): point 1 no longer holds as written. The seal is made under a signed PCR policy, re-signed for each image rather than sealed again from the open vault at every update ([decision 0065](../decisions/0065-the-signed-pcr-policy.md)); every machine has a TPM and every project its keys ([Q-405](../QUESTIONS.md#settled)); and atomos's own TPM code is planned as `atomos-tpm` (roadmap M18.4), so "no TPM code of atomos's own" is withdrawn. The vault is encrypted per administrator, with no passphrase ([Q-350](../QUESTIONS.md#settled)), so point 2's `password` asks nothing of a vault; how a machine is unlocked is the owner's final decision of 2026-12-18 ([Q-585](../QUESTIONS.md#settled)). Points 3 and 4 stand.

**Built:** the early unit and `atomos-keyring` holding the open vault (points 2
and 3, by the passphrase and by a VM's hypervisor credential — [decision
0031](../decisions/0031-the-vault-opened-at-boot.md)), and NetworkManager's two
secrets through the keyring ([decision
0032](../decisions/0032-networkmanager-asks-the-keyring.md)), and the table of
services and their entries with the socket (point 4), with its first customer,
`sshd`'s host key ([decision 0033](../decisions/0033-the-runtime-vault.md)).
**Left:** the installer's seal and opening by it (point 1, with the
installer).

**Changed 2026-12-23** (D-20261223-0242, [decision
0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md) as
amended): point 1 and point 2's `tpm` half are built otherwise. atomos Setup
seals the vault's passphrase once, at installation, in its final form, on
every ESP of the boot set -- a sealed data object of the TPM's made through
atomos's own TPM code (`atomos_tpm::vault::seal`), not a `systemd-creds`
credential -- and nothing on the machine seals it again or copies it at the
first start; an update's image opens it under its own signed policy. The
early unit alone opens it, before any pool is read, and hands the unlock
key to the keyring, which never opens the seal (changed 2026-12-29, roadmap
M4.60, decision 0258 as amended; before, the keyring's unit and the early
unit each opened it before `sysinit.target`); no `LoadCredentialEncrypted=`
hands it a key. Left: Setup's
own sealing (M8.24, M8.30), for which `atomos test` stands in.

All four points as recommended. In what order they can be built:
[the vault at boot](the-vault-at-boot.md).

1. **The installer** seals the vault's opening key as a **systemd credential**
   — `systemd-creds encrypt --with-key=tpm2`, bound to the PCRs that measure the
   firmware and the UKI. Every update, which changes the UKI and so the
   measurement, seals it again from the open vault before the new image boots.
   **No TPM code of atomos's own.**
2. **An early unit of atomos's asks**, before anything that needs a secret:
   with `password`, `systemd-ask-password` on the console and the serial line;
   with `tpm`, `LoadCredentialEncrypted=` hands it the key. A seal that does not
   open stops the machine and says why — **never** a fallback to the passphrase
   (§6a).
3. **`atomos-keyring` holds the open vault** — the one process with the master
   keys in memory (`atomos-cryptography`'s `SecretBox`, `zeroize`), confined like every unit, answering on
   a Unix socket only.
4. **The build writes a table** — each entry and the unit allowed it — from the
   `vault:` references and the modules that consume them. The keyring asks the
   **kernel** which unit is on the other end of the socket (the peer's cgroup),
   **never what it says it is**. NetworkManager's two secrets go through a secret
   agent of atomos's that asks the same way.

---

The entries below were answered 2026-10-11.

## Q-123 — The vault block, and what a VM's credential holds

**Superseded (2026-12-13):** the vault opens by the TPM on every target, a
virtual machine's through its vTPM; `hypervisor` goes, and the passphrase
stays only as the recovery path (Q-405, [decision 0063](../decisions/0063-one-machine-type.md)).

**Built:** the configuration's half — the `vault` block, its checks, the summary
row, the settings file's `vault.unlock` gone ([the schema](../schema/README.md#how-the-vault-opens)) —
and opening the vault at boot by the passphrase and by the hypervisor's
credential, which holds the passphrase ([decision 0031](../decisions/0031-the-vault-opened-at-boot.md)).
**Left:** opening it with the TPM, which waits for the installer (Q-115).

**Part 1 — way a.** A **`vault:` block in the configuration**:
`vault: { unlock: passphrase | tpm | hypervisor }`. **Required as soon as the
configuration references any `vault:` entry** — otherwise a build error naming
the three values; no silent default.

- `hypervisor` only with `target: vm`;
- `tpm` only with `target: installation` — only the installer seals, and nobody
  seals one for a network-booted image or a VM;
- each refused elsewhere, naming the target.

The summary says which way is chosen, and for `hypervisor` says so by name (as
Q-120 asks). The settings file's `vault.unlock` **goes**: the image says it,
and two places would be two answers.

**Part 2 — way a.** The hypervisor credential holds the vault's **passphrase**,
as the credential `atomos.vault` (QEMU through
`-smbios type=11,value=io.systemd.credential:atomos.vault=…`, libvirt and
Proxmox through their SMBIOS settings) — **not** the master key. So there is no
second secret that opens the vault for good, and no command that prints one.

The price — the key derivation at every boot, about 1.1 s and about 1 GiB of
memory (decision 0001) — is deliberate: a memory-hard derivation against trying
passphrases. The gibibyte is held for that one second and then free again. The
summary names the memory, so that a very small VM (under about 1.5 GiB) does not
fail on it unawares.

---

The entries below were answered 2026-10-17.

## Q-130 — The machine ID, beside the pool on the ESP

**Built:** `atomos-init`'s half — [the machine's
ID](../boot/atomos-init.md#the-machines-id): the partition the stub names, its
disk's drivers from the image's modules, the ID read there or made, and
`/etc/machine-id` written before systemd starts; two boots of one disk show
one ID. **Left:** the installer's half, writing it to every ESP it makes.

**Way b.** `atomos-init` reads the machine ID from the ESP the machine booted
from — the partition systemd-stub names in `LoaderDevicePartUUID` — and puts it
in the overlay's `/etc/machine-id` before systemd starts, which is the last
moment it can matter (`machine-id(5)`). It loads that disk's driver and vfat
from the image's modules for it; there is no scan and no pool in the way, so it
works the same on a machine whose pool is encrypted.

- **The installer writes the ID to every ESP** when it makes the pool: every
  pool disk has an ESP (decision 0003) and the firmware may boot any of them.
- **Where `atomos-init` finds none, it writes a random one there.** The ID is
  no secret, so a FAT file is no loss.
- **Q-128's "on the pool" becomes "beside the pool, on the ESP"** — said
  deliberately, by the owner. [The first boot](the-first-boot.md) step 1 and
  [Q-128's row](../QUESTIONS.md#settled) say so.

## Q-131 — An encrypted first pool opens with a derived key

**Built and amended** (reconciliation R-52, 2026-12-20): the pools are ZFS and made with ZFS's own encryption ([decision 0054](../decisions/0054-zfs-the-one-filesystem.md), roadmap M19.4); the early key of [Q-399](../QUESTIONS.md#settled) encrypts the runtime vault's and the journal's datasets, and [Q-370](../QUESTIONS.md#settled), as the owner amended it on 2026-12-18, has atomos Setup create the pools at installation.

**Way a.** An encrypted pool's key is derived from the vault's master key with
HKDF, under a label of its own per pool (`atomos pool <name>`), as the runtime
vault's key is (decision 0033). It is **stored nowhere**: the installer derives
it when it makes the pool, the keyring at boot, before the pool is mounted. Any
image built from the same vault file opens the pool; a vault made anew
(`vault init`) does not, as it does not open the runtime vault either — moving
to a new vault is the updater's.

**Amended 2026-12-24** (the owner, D-20261224-0120; built by devicekey,
[decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)
as amended): the pool's key -- and the device vault's -- is derived from
the vault's unlock key K under the same label, and the master key derives
no key a device's data is encrypted with. Where the TPM opens the vault, K
is the device's own, which atomos Setup makes at random as it installs the
machine, and the image's master key is wrapped under K beside the seal. An image built from the same vault file
opens the vault on every installation, and each installation's pools with
its own K alone. Where a passphrase or the hypervisor opens the vault, K is
the passphrase's, the image's, until those ways are removed (M20.4).
**Amended 2026-12-27** (devicekeypassphrase, decision 0258 as amended): on
those ways K is the device's own as well, kept beside the master wrap
under the image's unlock key, which the passphrase gives and which opens
that wrap alone; no pool's key is the image's on any way.

## Q-132 — How WireGuard and the exposure block are written

**Superseded in part, further** (reconciliation R-52, 2026-12-20): 2a, the `exposure` block, is gone with [Q-336](../QUESTIONS.md#settled) and the reverse proxy it named (M1.6); 3a's `atomos vault wireguard` is gone with M3.5 -- the build makes a WireGuard key, and `atomos vault rotate` makes it anew ([the command](../../manual/src/concepts/trust-and-keys.md#the-vault)); a peer atomos does not build is a runtime device of the device directory ([Q-487](../QUESTIONS.md#settled)). 1a stands.

**Superseded in part by Q-336 (2026-12-10):** "nothing but WireGuard is
reached from the internet" no longer holds. The network the internet reaches
into is named in a `reachable_from` like any other, a public service is an
ordinary setting, and the build warns with the reason only where what is
opened has no business on the internet. How WireGuard is written stands.

**Built:** the `wireguard` block and its check —
[the schema](../schema/README.md#wireguard-joins-a-network-it-never-makes-one) —
the server key's command, a network of the VPN's own and a network with a
wire joined beside it ([`wireguard`](../modules/wireguard.md)); the exposure
block, with the sites it exposes through Caddy
([the schema](../schema/README.md#what-the-internet-reaches)); and the rest
of [the plan](wireguard.md): the file each generated peer is handed (Q-158)
and the prober as a peer, which makes the handshake a test asks for.

**1a, 2a, 3a**, as recommended. What they are was settled before: WireGuard
joins a network and never creates one (Q-017); exposure is one global block,
`reachable_from` stays internal (Q-018).

**1a — a `wireguard` block, written like `ssh`:**

```yaml
wireguard:
  - network: office            # joins it: the peers are clients there,
    port: 51820                # its routes apply to them; default 51820
    peers:
      - name: branch-office    # a device or a site (Q-183)
        address: 192.168.10.201
        key: generate          # or the device's public key
```

A peer's address is written, as a firewall group's clients are, so that a
route or a group can name it and nothing renumbers it when another peer comes.
**Superseded in part 2026-12-16** (owner, voice): client groups are removed -- atomos manages networks alone, segmentation is network-to-network, and a device's network comes from its 802.1X certificate or its port; a peer's address is written so that nothing renumbers it, and a route names its network.
A network of the VPN's own is a `provider` network with no `dhcp` and — the one
internal network without one, since it is no wire — no `vlan`: the check step
knows it is a tunnel because a `wireguard` entry names it, and refuses it a
socket.

**2a — only what is not WireGuard is named:** `exposure: { services: [shop] }`.
Each WireGuard access is reachable from the public network because that is
what it is for: its port opened there, rate-limited, and nothing else. Without
the block nothing but WireGuard is reachable from outside — the recommended
variant needs no line. A service named here that the proxy cannot reach (no
`port`) is refused.

**3a — `atomos vault wireguard <configuration> <network>` makes the server's
key.** It asks the passphrase as `vault set` does, puts the private half in the
vault as `wireguard_<network>` and writes the public half into the
configuration's keys directory (decision 0013), where the build reads it to
hand each `key: generate` peer a configuration file with the endpoint in it. A
build whose vault lacks the entry stops and names the command. The machine is
given the private half as a credential through the keyring (decision 0033), never
on a disk.

## Q-133 — The reverse proxy

**Superseded 2026-12-16** (owner, voice; Q-314, decision 0047): Caddy is retired; Traefik is the ingress in k3s, public names take their certificates from cert-manager with Let's Encrypt and ZeroSSL (M5.3).

**Changed 2026-10-18:** Caddy is the one ACME client for every service, and
whether a certificate is Let's Encrypt's or the internal CA's is said per
service, no longer derived from exposure alone —
[round 14](#certificates-and-acme).

**Planned:** [Caddy, ACME and the internal CA](reverse-proxy.md), in seven
steps, round 14's W5; what a service's `reachable_from` means once the proxy is
there is Q-161's.

**1a, 2a, 3a.**

- **Debian's Caddy** (2.6.2 in Debian 13): the archive's signature and security
  updates, no exception to the package discipline. Rate limits are the
  firewall's, per client, before Caddy sees a request (§12).
- **A proxied thing is `<name>.<domain>`**, its own name under the instance's
  one domain, the same from every network. No field.
- **The certificate follows exposure**: a thing the exposure block names gets a
  publicly trusted certificate by ACME — TLS-ALPN-01 on 443, HTTP-01 on 80
  where 443 is not reachable from outside — and everything else one from the
  internal CA (Q-134).

## Q-134 — The internal CA, and client certificates

**And** (reconciliation R-52, 2026-12-20): the Built line's proxy is gone with [Q-314](../QUESTIONS.md#settled) (M1.6), and `atomos vault ca` with M3.5 (`atomos vault rotate ca_root`).

**Superseded in part 2026-12-16** (owner, voice; [Q-485, Q-489](../QUESTIONS.md#settled)): one CA per project -- an offline root in the vault's `signing/` compartment, several issuing CA servers each with a TPM-born key and an intermediate of its own, or the CLI as the offline issuer; certificates for devices and declared services issued by every build and update (roadmap M4.59, M18.34).

**Superseded in part, 2026-10-18:** the root's key lives in the vault on the
machine and the intermediates are issued at every boot
([round 14](#certificates-and-acme)); client certificates are an app's, with a
client intermediate per issuing app, and the person certificates below are
gone ([round 14](#client-certificates); amended there 2026-12-24: they return
as items of the person's store, decision 0316).

**Built:** `atomos vault ca`, step 1 of [the reverse proxy's
plan](reverse-proxy.md) ([decision 0036](../decisions/0036-rcgen.md)); its
lifetimes are Q-162; the image's half, Caddy serving each site with what
the keyring issues (step 3), and client certificates per site (step 6,
Q-180). **Left:** certificates atomos makes for devices from the vault.

**Way a: a root and two intermediates**, made once by `atomos vault ca
<configuration>`:

- the root's key **in the keys directory alone**, offline (decision 0013);
- the **server intermediate's** key **in the vault**, given to Caddy as a
  credential through the keyring (decision 0033);
- the **client intermediate's** key in the keys directory, where the build signs
  each person's client certificate and hands it over beside the keys of `keys:
  generate`.

The image carries the root certificate and both intermediates' certificates,
nothing private. A client certificate is required in a `reachable_from` entry,
the persons named the way `ssh.users` names them:

```yaml
apps:
  - name: grafana
    port: 3000
    reachable_from:
      - network: admin
        clients: certificate
        users: [nick]          # each handed a certificate, once
```

## Q-136 — The journal

**Built and changed** (reconciliation R-52, 2026-12-20): the journal lives in the ZFS dataset `<pool>/atomos-journal`, not a btrfs subvolume ([decision 0054](../decisions/0054-zfs-the-one-filesystem.md), [`journal`](../modules/journal.md)), and the pool is made by atomos Setup ([Q-370](../QUESTIONS.md#settled) as amended 2026-12-18). What is left here is the forwarder. **Amended 2026-12-20** (reconciliation R-03): how long the journal keeps what it knows of people follows the three-class `retention:` block ([Q-562](../QUESTIONS.md#settled), decision 0160), not one ninety-day figure.

**Built:** where the journal is kept, how long and how much, and the rule that
everything logs to it — [`journal`](../modules/journal.md),
[§12d](../../CONTRIBUTING.md#12d-everything-logs-to-the-journal). **Left:** the
installer, which makes an installation's pool and with it the journal's
subvolume; and the forwarder, with the first program that needs one.

**1a, 2a, 3b**, and the owner's new rule beside it: everything logs to the
journal.

- **Where:** a subvolume `atomos-journal` on the first pool, made where the
  pool is made, as the runtime vault's is, and mounted at `/var/log/journal`
  with `nodev,nosuid,noexec`. A machine without a pool keeps its journal in
  memory only; the summary says which.
- **How much, how long:** defaults atomos sets and the summary says, and two
  optional fields, `journal: { keep: 90d, size: 2GiB }`. The journal in memory —
  every boot's until the pool is mounted, and a machine's without one — is at
  most **64 MiB**, fixed, not a field.
- **The forwarder** for a program that writes only to a file comes with the
  first one that needs it; until then `services[].log_files` is refused as
  planned.

## Q-137 — Secure Boot

**Superseded in part 2026-12-13** (reconciliation R-52, 2026-12-20): "No dm-verity" below no longer holds. The system image left the UKI for A/B partitions of its own, held by dm-verity, its root hash on the signed UKI's command line ([Q-403](../QUESTIONS.md#settled), [decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)). **Built since:** making the keys -- `atomos init` makes the db key and certificate (roadmap M20.5).

**Built:** the signature — the build signs the UKI with a db key in the keys
directory, held to `sbverify` and to OVMF enforcing Secure Boot, which refuses
the UKI with one byte of its root filesystem changed — and CONTRIBUTING's
reason for no dm-verity ([the plan](secure-boot.md)). **Left:** making the keys
(Q-163), systemd-boot with the updates, and enrolling the operator's keys.

**Partly superseded by Q-323 (2026-12-09): the operator's own keys alone.** No
shim and no MOK on any machine or medium; the db certificate is on every
medium's ESP for the firmware to enrol, and one command writes a target onto
a medium ([QUESTIONS](../QUESTIONS.md), Q-323). The shim-and-MOK half below
stands as it was decided then.

**1c, 2a.**

- **The operator's own keys where the firmware lets them in**: made once by
  `atomos keys secure-boot` into the keys directory (decision 0013); the build
  signs systemd-boot and every UKI with the db key; the installer enrols PK, KEK
  and db on a machine in setup mode, **with Microsoft's KEK and db beside them
  by default**, so that option ROMs still load. **Changed 2026-12-22 ~22:54**
  (the owner, Q-323 as changed; decided, not built, block bootkeysets): foreign
  boot media are blocked wherever Microsoft's third-party UEFI CA is gone --
  option ROMs enrolled by their own hashes, the CA only where no hash can be
  had or a declared second system needs it. **Where the firmware does not,
  Debian's shim and a machine owner key (MOK).** The installer decides per
  machine and says which.
- **No dm-verity.** The signed UKI carries the root filesystem, so verifying
  the UKI verifies every byte of it, before a byte of it runs. CONTRIBUTING
  records why, with a test that one changed byte in the squashfs fails the
  signature.

## Q-138 — The ESP's size follows the UKI (replaces Q-097)

**Superseded 2026-12-13 by [Q-403](../QUESTIONS.md#settled)** (reconciliation R-52, 2026-12-20): the ESP is one gibibyte, the system on partitions of its own; the formula below is history. Only the disks of the boot set carry an ESP since the owner's decision of 2026-12-18 ([decision 0003](../decisions/0003-esp-on-every-pool-disk.md) as amended, Q-585, Q-508).

**Built:** the size, on every disk a build writes —
[`disk::esp_size`](../../crates/atomos-image/src/disk.rs); nothing but the UKI
is on the ESP at build time. **Left:** the update's room check and what counts
as a successful start, which come with updates and the installer.

**Dynamic.**

> ESP = max(5 GiB, 3 × (1.5 × the current UKI's size) + 2 × the size of the
> configuration files on the ESP)

Always at least 5 GiB — the largest UKI there can be, 4 GiB, and one of room —
and room for at least three versions with a margin for growth. From way a: **an
update writes only where there is room**, and otherwise refuses before writing
anything, naming the versions and their sizes. **A successful start** — after
which systemd-bless-boot marks the version good — is `multi-user.target`
reached with no unit the image enables failed, held to a test with a
deliberately broken update.

## Q-139 — The installer

**Changed 2026-12-16** (owner, voice; [Q-484, Q-493](../QUESTIONS.md#settled)): the installer binds only the internet lines, detected by their DHCP or PPPoE answer and confirmed, a static line's port chosen and its gateway checked; every other port is a LAN port with 802.1X. A device is enrolled at installation, admitted by a personal key on a stick or token (roadmap M8.22, M8.14).

**a, with c beside it.** One screen per decision, in order, each with the
obvious choice already selected and nothing applied without a confirmation: the
machine as found; **networks to sockets by plugging the cable in — or, as the
alternative, chosen by hand from a list, without autodetection**; pools to
disks, with what each will hold and what is erased; the TPM's seal; one page of
everything that will happen, confirmed by typing the machine's name; progress,
and a reboot. The same screens, entered on purpose, reconfigure. Beside them,
**`atomos install --settings <file>`** for a machine whose wiring is known in
advance — fleets.

## Q-140 — Web apps run on Bun

**Superseded 2026-12-08** (reconciliation R-52, 2026-12-20): the apps module is removed ([Q-314](../QUESTIONS.md#settled), F12, roadmap M1.6); workloads run as images in k3s or as native services. Kept as history.

**Superseded, 2026-10-18:** web apps run on Node or Bun, built in a build
environment that may use the internet; Deno is struck —
[round 14](#apps).

**Researched:** the seven under Bun — four build and run
as they come; Angular's SSR build, Vue's type-check and SvelteKit's Unix
socket do not work under Bun, and the Next.js starter fetches fonts at build
time: Q-166, Q-167, and Q-168 for Bun's signing key.

**Bun instead of Node.js.**

- **Which Bun:** its LTS where there is one, otherwise its newest stable
  release — checked at build time and pinned in the lock file (§13), fetched
  and checked against the project's signed checksums.
- **The packages** come from the app's lock file, **fetched by atomos**, each
  checked against its hash; the framework's build then runs in the sandbox with
  **no network** (2a).
- **First, the research:** whether all seven frameworks of
  the research build *and* run under Bun. One that
  does not becomes a new question.

## Q-141 — PostgreSQL

**Superseded 2026-12-16** (owner, voice; Q-362): the native PostgreSQL module is removed; PostgreSQL runs only through CloudNativePG in k3s, even on one machine (roadmap M5.9).

**Changed 2026-10-18:** without a pool PostgreSQL runs in memory with a loud
warning rather than being refused; databases, connector roles and the
connection string are [round 14's](#postgresql).

**Planned:** how it was to be built (a plan removed with the module,
2026-12-16), which waited on Q-171 (what the block says) and Q-172 (a
machine without a pool).

**Way a.** **Debian's PostgreSQL, no `version` field**: the major moves with the
Debian release. An image whose major differs from the cluster's does not start
PostgreSQL, names both, and leaves the data as it is; the upgrade is designed
when a Debian release brings a new major. **Cut to atomos**, as the owner's
new rule has every service: security and above all performance, measured.

## Q-142 — Container images are in the UKI

**Superseded** (reconciliation R-52, 2026-12-20): the container runtime it planned for is removed ([Q-314](../QUESTIONS.md#settled), [decision 0047](../decisions/0047-k3s-and-the-cluster-stack.md), M1.6), and large data lives on a pool, never in the UKI (roadmap M8.7; the roadmap's dropped table). Kept as history.

**And** (imagestorerecord, 2026-12-27; D-20261225-0911, [decision 0371](../decisions/0371-the-image-store.md)): of that large data, container images leave the pool. The Management Plane's -- atomos's own and the makers' it runs -- are files in the system slot, beside the UKI and never in it, updated and rolled back with the system; a person's come through the site's image store. The pool keeps virtual machines' disk images.

**Planned:** [how they are built](containers.md), the store measured against
Podman; waits on Q-175 (whose Podman), Q-176 (the network and the one
ruleset) and Q-177 (a layer that takes files away).

**Way b, always.** A container's image is fetched at build time and baked into
the image, into a read-only store (Podman's `additionalimagestores`), like any
other piece of software: finished when the build is, nothing fetched at the
first boot. **The summary names what it costs** in memory and in the UKI.

## Q-143 — The socket interface

**Withdrawn, 2026-10-18:** atomos describes infrastructure state only; there is
no socket, no group `atomos-admin`, no addition at run time —
[round 14](#the-principle).

**Its plan is deleted** with the decision; what it was is in the history of
`docs/planning/the-socket.md`.

**1a, 2a, 3**, as recommended.

- **Additions only, kept on the first pool, never over what the YAML
  declares**: a WireGuard peer, a firewall group's client (**superseded in
  part 2026-12-16**, owner, voice: client groups are removed -- atomos manages networks alone, segmentation is network-to-network, and a device's network comes from its 802.1X certificate or its port -- a peer alone). A name the YAML
  declares cannot be written; one written that a later image's YAML declares
  too stops the keyring at boot, as a name in both vault halves does. `atomos`
  exports what was added as YAML, to fold back into the file. A machine without
  a pool refuses writes and says why.
- **Varlink**, systemd's interface description over a Unix socket.
- **A group `atomos-admin`**, which `users` can name in an account's `groups`;
  root always.

## Q-144 — The prober

**And** (reconciliation R-52, 2026-12-20): `testssl.sh` below is gone -- [Q-249](../QUESTIONS.md#settled) replaced it with atomos's own TLS checker, built in the test daemon.

**And** (proberlean, roadmap M4.182, 2026-12-25): `ssh-audit` below is gone the same way -- the test daemon's own SSH auditor (`audit-ssh`) reads what a server offers before any key is agreed and holds it to the cut atomos's own server offers, and the mechanism stage holds it to `ssh-audit`. What `ssh-audit` asked beside that is not asked: the server's software against a list of vulnerabilities by its version, which says nothing of what an image patched, and its host key's size, which only a key exchange shows -- the cut names Ed25519 alone. With it Python went from the prober, and with Python, by its dependency on dpkg, the package tooling every other image leaves out ([decision 0064](../decisions/0064-the-package-free-image.md)).

**Built:** the prober machine and the daemon's prober role, in the acceptance
tests — [the prober](the-prober.md), [the daemon as the
prober](../boot/testd.md#as-the-prober), the world's resolvers on the public
network among it, `ssh-audit` from every network SSH answers on — and
[`atomos test <image>`](../../manual/src/concepts/how-a-machine-is-tested.md), under the ninth
exception of §15 — a trunk among the wires; `testssl.sh` against every site
(W5); a provider dialed by PPPoE, [`atomos-provider-simulator`](../../crates/atomos-provider-simulator/src/lib.rs),
and `atomos build --test` (Q-185).

**1a, 2 as described, 3a** — the first piece of "unit test your operating
system".

- **A prober machine atomos builds**: Debian with nmap, ssh-audit and
  testssl.sh from the archive and the test daemon in a prober's role, one card
  for each network the machine under test declares, each in a network namespace
  of its own, so that every probe leaves from exactly one network. It reads the
  target's claims, asks each with those tools, and reports under the target's
  claim ids: one boot for all networks.
- **The networks:** a wire per declared network, a VLAN's on a trunk carrying
  its tag; a network the machine joins by DHCP gets its addresses from the
  prober on that wire; the public network's other end is the prober, standing
  for everything outside.
- **Where:** first in the acceptance tests; then `atomos build --test` boots
  it, and `atomos test <image>` too, QEMU and the firmware taking an exception
  of their own under §15 for `--test` alone. A failed claim fails the build.
  `atomos test` on an image built without `--test` answers only what is asked
  from outside, and says so rather than counting the rest as passed.

## Q-527 — A router depends on nothing for its operation

Answered 2026-12-20, by voice (F11 of the high-availability research,
answered (a) and widened).

**Built:** a router pair's leases shared through Kea's own HA hook, in hot
standby over mutual TLS with a certificate of the pair's own authority --
[decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md),
[measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md),
[kea](../modules/kea.md#a-router-pair); and the audit, which found no built
code by which a router depends at run time on k3s, a database, the
management service or another machine. A pair is read, assembled and
tested, and refused where it would be built until the network subsystem's
VRRP engine holds its virtual addresses and DHCP's failover is gated on
it (roadmap M21.11 and M5.5, the coordinator's decisions of 2026-12-20).
**Left:** that engine and the gating; the
claims that hold the rule on a running pair with k3s, the database and the
management service stopped, and the rule that keeps k3s off a provider
(roadmap M5.120); what follows a pair's active member and the pair's
test in QEMU (roadmap M5.5). The conflict with Q-511 and Q-513, and the
KubeVirt guest, are settled by the coordinator's decisions below.

> "A router never depends on a database, k3s or anything else for its
> operation."

> "A router pair syncs DHCP leases through Kea's own HA hook (libdhcp_ha)
> over TLS, in hot-standby or load-balancing as the risk analysis decides;
> our CA issues the certificates."

- **No dependency.** Forwarding, DHCP, DNS, the clock and the firewall of a
  router run with no database, no k3s, no management service and no other
  machine of the project. Feeds and updates may come from elsewhere and fail
  open; nothing a router serves waits for them.
- **The mode by the risk analysis.** Hot standby for a pair: load balancing
  protects nothing more and, where the channel between two living members
  is lost, lets both serve one pool.
- **The certificates are atomos's**: issued by the keyring at every start
  from a root of the pair's own, made by the build and carried in both
  members' vaults, since Kea accepts any certificate of its trust anchor and
  checks no name -- not the project's CA, a departure from "our CA issues
  the certificates" that awaits the owner's confirmation (Q-527).
- **What it rules out**: a database lease backend for a router; a project
  core on k3s that a router's operation needs (Q-511, Q-513, rewritten to
  this rule below); a router run as a KubeVirt guest of the project's
  cluster, whose vault half or identity would come through Kubernetes
  (M11.2, M11.14).

### The coordinator's decisions on the review (2026-12-20)

The review of the router pair's block (decision 0128) asked six questions,
which the coordinator decided on 2026-12-20 under the owner's F11 and
roadmap M7.34. They are the coordinator's decisions, not the owner's
words; each applies F11 or an earlier decision of the owner's.

- **Q1, (a): Q-511 and Q-513 rewritten to F11.** Routers stand outside the
  cluster: no k3s, no database and no project core on a router; a router
  pair syncs through Kea's HA hook. Both keep their numbers, marked as
  rewritten ([questions](../QUESTIONS.md)).
- **Q2, (b): the pair's alarm.** A pair not in hot standby is an alarm, and
  so is every refused handshake on the failover's port 8001; the alarm's
  level follows the risk analysis (Q-338). Built now: the claims
  `dhcp:failover/<network>`, asking the last state Kea reached this boot,
  and `dhcp:failover/<network>/handshakes`, and every oracle asserting what
  they see ([kea](../modules/kea.md#tests)); the monitoring's wiring is
  roadmap M7.50.
- **Q3, (a): Kea's own failure detection accepted**: the standby takes
  over only when it sees clients go unanswered, with Q2's alarm.
- **Q4, (b): hot standby by default**; load balancing only above a
  measured capacity of one Kea, which roadmap M5.122 measures on router
  hardware, after which the risk analysis may choose it.
- **Q5, (a): a router is always its own machine.** F11 is the owner's
  newest rule, and a router run as a VM in KubeVirt depends on k3s by
  definition: the guest cases of roadmap M11.2, M11.14 and
  [decision 0079](../decisions/0079-a-guest-s-vault-key-in-two-halves.md)
  do not apply to routers.
- **Q6, (b): no halt on a machine that serves networks** (agreeing with
  M7.34, G6 and Q-499). A runtime vault failure there stops only what needs
  the vault, raises a loud alarm, and keeps routing, the firewall and Kea
  on their current certificates; decision 0031's `FailureAction=halt` is
  amended accordingly in M7.34. Its first part is built for a pair's
  members: each member's certificate kept in the runtime vault and given
  where another cannot be issued, its Kea wanting the keyring rather than
  requiring it, the primary serving alone and the standby nothing without
  a certificate ([decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md#decision)).
  chrony's NTS still requires the keyring on a router, a follow-up.

The refusal of a pair where it would be built is lifted once M5.5 gates
DHCP's failover on the VRRP engine, not M21.11 alone: two members started
apart hand one pool out twice, measured
([measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md)).

---

## Round 14 — answered 2026-10-18

The owner's answers to Q-145 … Q-177 and to the preflight questions P-01 …
P-54 (numbered Q-178 … Q-231 in [the index](../QUESTIONS.md#settled), P-*n*
being Q-(177 + *n*)), with the principle and the rules that came with them.
[Round 14](round-14.md) is the plan that builds them. Each entry leaves this
page as it is built, like every other.

### The principle

**Amended** (reconciliation R-52, 2026-12-20): "nothing that changes while a machine runs" and "`users:` declares every account" were narrowed by three later answers: runtime data -- people, groups, devices and their assignments -- change online and are not configuration ([Q-356](../QUESTIONS.md#settled)); with atomos Identity people log in through Identity and `users:` holds only accounts that are not persons ([Q-483](../QUESTIONS.md#settled)); and a device atomos does not build is a runtime device of the device directory ([Q-487](../QUESTIONS.md#settled)).

atomos describes **infrastructure state**, nothing that changes while a
machine runs.

- **The socket interface is withdrawn** (Q-143, Q-173, Q-174): no Varlink, no
  group `atomos-admin`, no additions at run time, no YAML export, no conflict
  check at boot, and no access of apps to the keyring.
- **The keyring keeps two jobs** — opening the vault and giving systemd
  credentials — and is called **`atomos-keyring`** (Q-182): its crate, unit,
  claims and pages.
- **`users:` declares every account** (Q-179). Each entry says whether it is a
  service account; a service account is a system account: an id in the system
  range, no home, `nologin`, no password. Every other entry is an ordinary
  account. **No account is made in the background** — the rule "nothing in the
  shadow", CONTRIBUTING §6a.
- **SSH** (Q-178): an account logs in over SSH only where the configuration
  enables it for SSH and says how it authenticates. Root may, by key only.
  Password authentication is forbidden, for every account. `sshd` is hardened
  hard. This replaces the master prompt's §20, "no root login". **Built**:
  `ssh.users: [{ user: root, keys: generate }]`, the key the build makes it,
  `PermitRootLogin prohibit-password`, and the warning
  [`root-over-ssh`](../warnings/root-over-ssh.md) ([`ssh`](../modules/ssh.md));
  root's own public key beside it or in its place since Q-250.
- **A WireGuard peer is a device or a site** (Q-183), never a person
  (persons connect through their own network profiles, decision 0245):
  the examples and fixtures become a sensor, a branch office, a camera.
  **Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of
  machine cannot be known and nothing is built on it): "never a person's
  laptop" is stated as "never a person".

### Client certificates

**Superseded 2026-12-16** (owner, voice; Q-314, decision 0047): Caddy is retired; Traefik is the ingress in k3s, public names take their certificates from cert-manager with Let's Encrypt and ZeroSSL (M5.3).

- **Optional, per site** (Q-180): a Caddy site that wants client certificates
  says so and names the client intermediate it accepts; nothing forces them
  elsewhere.
- **The app issues**: an app may issue certificates for a site and gets the key
  of a client intermediate **of its own** (Q-181) from the vault, as a systemd
  credential — a break-in into one app is worth that app's certificates. Caddy
  checks a certificate against the intermediate and hands the verified one on
  as headers, at least its subject and fingerprint, removing any a client sent
  itself; the headers are defined and documented.
- **Issuing, renewing and revoking are the app's**, and so is how the first
  device gets its certificate; atomos opens no public paths for it. The
  documentation recommends certificates of about thirty days, renewed
  automatically.
- **Nice to have, where cheap**: client certificates atomos makes, to be taken
  from the vault and installed on devices.
- **ACME is untouched**: HTTP-01 on port 80 never meets a request for a client
  certificate, and Caddy answers TLS-ALPN-01 before it would ask for one. A
  test proves both.
- The person certificates of [Q-134](#q-134--the-internal-ca-and-client-certificates)
  and `reachable_from[].users` are gone.
  **Amended 2026-12-24** ([decision 0316](../decisions/0316-a-person-s-credentials.md),
  proposed, points 1 and 3): a person's certificates issued by the project's CA
  return, one key per device, as items of the person's store that are used and
  never given (roadmap M22.332); `reachable_from[].users` is not touched.

### Exposure

**Superseded 2026-12-16** (owner, voice; Q-314, decision 0047): Caddy is retired; Traefik is the ingress in k3s, public names take their certificates from cert-manager with Let's Encrypt and ZeroSSL (M5.3).

- **To the outside, without a warning, only**: SSH (keys only, hardened),
  HTTPS on 443 with 80 as a mere redirect, and WireGuard (Q-183). Anything else
  reachable from outside warns loudly.
- **Web services go through Caddy** as `<name>.<domain>` on 443, 80
  redirecting, their own port closed (Q-161). `proxied: false` is for a
  service of the user's own that does not speak HTTP. **Built**
  (`caddy`): every service on a port is a site, with a
  certificate of the internal CA, TLS 1.3 alone, kept to its own networks, the
  machine's resolver answering its name on each; a port, 443 and 80 included,
  is one listener's. The exposure block opens what it names to the internet,
  each warned of, and says among the decisions what the internet reaches.
- **The user's own HTTP software reachable without the proxy warns, on every
  network**, pointing at the proxy (Q-200). Another own service reachable only
  on internal networks does not warn; reachable from the internet, it does.
  This relaxes the earlier "plaintext anywhere warns". atomos's own SSH,
  WireGuard, Caddy and PostgreSQL are known to be encrypted. There is no
  `tls: own`.
- **What atomos exposes through the YAML is encrypted by default**, with a
  certificate of the internal CA where nothing else is chosen, and plaintext
  is redirected to the encrypted port where it can be. Exempt by protocol:
  DHCP, DNS (DNSSEC), NTP (NTS).
  - *Read beside it -- the coordinator's reading of 2026-12-22 (reflect
    block, decision 0284), not Nick's words:* multicast DNS and SSDP have no
    encrypted form, and Q-492 asks for the peer access it reflects them for
    to be explicit, so the link's discovery -- multicast DNS from port 5353,
    SSDP from port 1900, and the reflector's searches from its search port --
    is exempt as well, and only toward the protocol's group or a peer on a
    link the machine provides.
- **Local service to service over a Unix socket** wherever the software can,
  PostgreSQL above all; 127.0.0.1 only where it must; no TCP listener nobody
  needs.
- **Forbidden** (Q-220) — atomos can always avoid it, and it is never right:
  SSH password login, for any account; plaintext logins (telnet, FTP and the
  like, as services atomos writes); plain NTP or unvalidated DNS without the
  explicit opt-out field; TLS below 1.3 where atomos writes the TLS; a kiosk
  running as root; a service running as root; an unsigned package, or a
  runtime whose signature or checksum does not match.
- **Warned** — the operator may choose it: NTS or DNSSEC opted out; own HTTP
  software exposed without the proxy, on any network; another own service
  reachable from the internet; a public site; no Secure Boot keys; PostgreSQL
  or other persistent data without a pool; Node without pnpm; a build step run
  on the host; a self-signed or internal certificate; a missing CAA record;
  missing public DNS for ACME.

### Certificates and ACME

*Superseded on 2026-12-08 (F12): Caddy and ACME went with the apps module;
what holds now is [CONTRIBUTING §12f](../../CONTRIBUTING.md#12f-certificates-come-from-the-internal-ca).*

- **Caddy is the one ACME client** (Q-202, CONTRIBUTING §12f), for every
  service, also those without a web page; it may run with no site at all, only
  to obtain certificates. It hands them to whatever needs one — other web
  services, PostgreSQL, NTS — renews them, and has the services reload.
- **Per service, Let's Encrypt or the internal CA**; self-signed always
  selectable. Every self-signed or internal certificate warns, for every
  service and not only web pages: devices must trust it. **Built for sites**:
  `certificate: public` or the internal CA's, which warns
  (`caddy`); self-signed asks Q-246.
- **Let's Encrypt needs** the name in public DNS pointing at the machine and
  port 80 or 443 reachable from outside; the build warns where either is
  missing. CAA is checked at build time; a missing record warns. **Built**:
  both asked of public DNS by the build, each warned of
  (`public-name-unknown`,
  `caa-missing`); the reachability is the
  exposure block's and the firewall's.
- **Tests never reach the real Let's Encrypt**, only a local Pebble. ZeroSSL is
  the second issuer, for when Let's Encrypt is down. **An expiry watch**: a
  certificate not renewed in time raises a loud journal line before it
  expires. **Built for the internal CA** ([the keyring](../boot/atomos-keyring.md#the-expiry-watch));
  who watches Let's Encrypt's certificates asks Q-248.
- **The internal CA** (Q-162, Q-201): the root lives ten years, the
  intermediates a year at most. The root's key **lives in the vault on the
  machine**, and `atomos-keyring` issues the intermediates afresh from it at
  every boot — no stored state, no pool needed, nothing renewed by hand. This
  replaces Q-134's offline root. `atomos vault ca --renew` makes a new root
  before the old one ends; a claim fails sixty days before it does. **Set it
  and forget it**: everything sustains itself where it can, and that is tested.
  **Built**: the root, its certificate and its key in the vault as `ca_root`;
  the keyring issues the servers' intermediate from it at every start, for the
  units a table gives it to; `--renew`; chrony's NTS keys and PostgreSQL are
  the units given it since F12 took Caddy, the first, away
  ([the plan](reverse-proxy.md)). The claim sixty days before the root ends,
  `trust:root_lasts` on every machine that trusts it (`sites:root_lasts`
  until F12); and the keyring's watch,
  which says the root's end every day from then, and issues the intermediate
  again before it ends on a machine up for a year, restarting the units given
  it ([the keyring](../boot/atomos-keyring.md#the-expiry-watch)).
  **Superseded 2026-12-25 by Q-485** (caroot, roadmap M4.59): the root's key
  is on no machine any more -- it is kept in the administrators' vault alone,
  in the compartment `signing/ca_root`, which no machine's vault is made of.
  A machine that serves NTS has an issuing intermediate of its own,
  `ca_issuing_<machine>`, which the root issues at the build and the image
  carries; the keyring issues the servers' certificates from it at every
  start, and its watch says the intermediate's end every day from thirty
  days before it, a month after the build issued another. The code that makes and issues moved to atomos-pki.
  The intermediate lasts ninety days and a build issues another with sixty
  left; a machine not updated for ninety days serves the time plain, and
  says so; its key held in the machine's vault is a named debt against
  Q-343 and Q-489, NTS and (on a machine that carries one for NTS, as
  amended 2027-01-01) DNS over TLS its two users, until roadmap M4.207
  ([decision 0392](../decisions/0392-a-machine-s-issuing-intermediate-held-in-its-vault-for-ninety-days.md)).
- **Key strength** (Q-202): Secure Boot RSA-2048 — UEFI obliges firmware to
  that size only, and a larger one can keep a machine from booting; the
  internal CA P-384 instead of P-256; TLS 1.3 only for Caddy and PostgreSQL;
  SSH, WireGuard, TSIG and the vault unchanged. **The PCR policy key**
  (2026-12-13, [decision 0065](../decisions/0065-the-signed-pcr-policy.md)):
  RSA-2048 with the exponent 65537, PKCS #1 v1.5 over SHA-256 -- an
  exception to "the strongest", forced twice: systemd 257 hands the TPM an
  RSASSA signature over SHA-256 and no other kind in `PolicyAuthorize`
  (`tpm2_policy_authorize` in `src/shared/tpm2-util.c`), so no elliptic
  curve; and the PC Client TPM profile has every TPM load RSA-2048 and leaves
  RSA-3072 optional (swtpm loads it; not every TPM in a machine does), and a
  machine whose TPM does not load the key opens nothing. Raised when systemd
  takes another signature and every supported TPM loads it -- a new key, and
  every machine's secrets sealed again by their recovery path once.
  **Extended 2026-12-13** ([decision 0066](../decisions/0066-post-quantum-key-exchange.md)):
  every key agreed post-quantum, X25519MLKEM768 first, wherever the
  software can; Ed25519 the one signature algorithm wherever atomos
  chooses, but for Secure Boot's RSA-2048, a browser's P-256 and a TPM's
  own key -- the internal CA's P-384 moves under it with roadmap M4.13.
  **Amended 2026-12-28** (block highestexchange; D-20261227-1555-8,
  D-20261227-2253-12; [decision 0066's amendment of 2026-12-28](../decisions/0066-post-quantum-key-exchange.md#amendment-2026-12-28-block-highestexchange-the-highest-level-everywhere)):
  the highest level everywhere -- `SecP384r1MLKEM1024` alone between
  atomos's machines, `SecP384r1MLKEM1024:X25519MLKEM768` on atomos's
  servers serving the outside, `SecP384r1MLKEM1024:*X25519MLKEM768`
  towards servers not atomos's; no classical group and no TLS 1.2, but by
  a declared exception named for one server or site, acknowledged.
  **Replaced 2026-12-13** (reconciliation R-52, 2026-12-20): "Ed25519 the one signature algorithm"
  gave way to RFC 10073's composite, ML-DSA-87 with ECDSA P-384, for every
  atomos signature ([Q-410](../QUESTIONS.md#settled)), SSH keys staying
  Ed25519; the internal CA stays P-384 with a planned move to ML-DSA
  ([Q-413](../QUESTIONS.md#settled); roadmap M4.14, M4.16, M4.31; decision
  0074).

### Keys

- **Secure Boot keys are made with OpenSSL** (Q-163) by `atomos keys
  secure-boot` alone (Q-164); the signing is OpenSSL's too since Q-204. An
  image built without them is unsigned and warns loudly at every build.
  **Superseded 2026-12-13** (Q-405): every project has its keys, and no
  build is unsigned. **Built 2026-12-13** (roadmap M20.5): `atomos init`
  makes the machine's db key and certificate, RSA-2048 (Q-202) -- the
  project's since M8.52, one for all its machines -- and a build
  without them is refused. **And the PCR policy key** (2026-12-13, decision
  0065): `atomos init` makes the first machine's `pcr-policy.key`; a build
  never makes one unasked, and refuses a machine without one -- another
  machine's first build, or a key lost, takes `--new-pcr-policy-key`.
- **Every key and artifact a build makes is tested on the user's side**, and a
  test prefers the user's own keys and artifacts to keys of its own (Q-159,
  Q-170): the generated WireGuard files, the CA's certificates, the SSH keys.
- **The keys directory** (Q-198): `atomos test <configuration>` reads it beside
  the configuration, as the build does; `atomos test <image>` is given it with
  `--keys`, and without it the report names what it could not check. **Built**:
  the prober is handed `ca-root.crt` and asks every site of the internal CA's
  by it (`sites:trusted`, `sites:audited`) as a device that was given it does;
  it joins as each device whose file is there (`wireguard:joined`); and it logs
  in with each key the build made an account (`ssh:logs_in`).
- **A shadow test vault** (Q-170): derived from the user's real vault plus the
  test's data — the provider's secret for the prober, among others — under a
  passphrase of the run's own. The real vault is neither changed nor used.
  **Built for the image** ([`atomos test`](../../manual/src/concepts/how-a-machine-is-tested.md#a-vault-opened-at-boot)): the same master
  key under the run's passphrase, laid over the vault the image carries,
  handed by credential or typed; **and for the prober**, which stands for the
  provider of the domain with the password or the key the copy holds
  ([the domain's provider](../../manual/src/concepts/how-a-machine-is-tested.md#the-domains-provider)).

### Time and names

**Changed since** (reconciliation R-52, 2026-12-20): the resolver in the bullets below is retired -- Unbound validates and caches since roadmap M5.4, and Kea serves addresses -- and NetworkManager gives way to the atomos Network Manager (M21, [decision 0121](../decisions/0121-the-network-manager-speaks-route-netlink-itself.md)). What the bullets ask of a resolver -- DNSSEC validation, the time check after the clock, no second resolver of atomos's own beside the one, a captive portal only where declared -- stands for Unbound. NTS serving no longer waits for a proxy's certificates: the keyring's intermediate gives chrony its NTS keys ([certificates and ACME](#certificates-and-acme)).
**Amended 2026-12-24** (recordsconform): of the resolver's asks, the
captive portal declared per network is no longer one; the bullet on it
below says what replaced it.

- **NTS by default** (Q-150): PTB and Netnod, at least three sources; a `time:`
  field for others; plain NTP forbidden but for an explicit opt-out, which
  warns at every build. **Built**: `ptbtime1` and `ptbtime4.ptb.de`,
  `sth1` and `gbg1.nts.netnod.se`, `bevtime1` and
  `bevtime2.metrologie.at`, TimeNL's `ntppool3` and `ntppool4.time.nl`
  (from 2026-12-20, on the owner's leave since 2026-12-29), and
  `time.cloudflare.com` — five operators since decision 0207's amendments
  of 2026-12-25 and 2026-12-31, so that one server that lies is outvoted
  and an operator that lies is outvoted by the others —
  `time.servers` in their place and `time.nts: false`
  (`time-without-nts`, both withdrawn by Q-243); chrony told to
  select no source that has not proven who it is (`authselectmode require`),
  whoever adds one; Debian's pool and its plain-NTP DHCP servers gone with
  Debian's `chrony.conf`. Claimed on the machine and proven by chrony as
  machine and world, the world's clock served by the prober with a
  certificate of the test world's authority (Q-243 and Q-244 ask what is
  left).
- **The network's own time server first** (Q-190): every machine first tries
  the server its network names by DHCP, over NTS; the YAML's servers are the
  fallback, and the YAML says so. DHCP names an address and not whether it
  speaks NTS: NTS is tried at that address and the YAML's servers taken where
  it fails. atomos serves its own clients NTS only. Plain NTP is never used. What
  tells chrony at every change of network is asked first (Q-243); serving NTS
  waits for the certificates Caddy hands out (W5), and until then a machine
  that runs a network serves it plain NTP.
- **dnsmasq validates DNSSEC** (Q-151): `dnssec-check-unsigned` off, the time
  check after the clock is set, its cost measured; an opt-out warns.
  **Built for a machine that serves networks**: against Debian's root
  anchors, the time check waiting for the clock (`dnssec-timestamp`),
  `dnssec-check-unsigned` on as Q-234 recommends; tested against a world the
  prober serves signed, whose one forged name the machine refuses. A pure
  client validating behind a network that cuts what a validator needs
  resolves nothing, so its fallback is asked first, Q-242. The opt-out is
  `dns.dnssec: false`, warned at every build
  ([`dns-without-dnssec`](../warnings/dns-without-dnssec.md)); the cost is
  six milliseconds for a name not yet cached and nothing after, three times
  the questions and two megabytes
  ([measurement 0053](../measurements/0053-what-checking-names-costs.md)). dnsmasq
  stays — no second resolver, no DNS server of our own — and caches on every
  level where it helps. DNSSEC is signature checking over plain DNS: the
  served networks get plain DNS with the signatures passed through, so
  nothing breaks for an old client.
- **A change of network**: NetworkManager gives dnsmasq the new servers;
  validation and caching go on in the foreign network. A router that strips
  the signatures is tested, with a defined behaviour and message.
- **A captive portal** only where a network allows it (`captive_portal:
  true`): DNSSEC loosened for it alone and only until the portal is passed,
  warned at build time; never detected automatically.
  **Amended 2026-12-24** (recordsconform; Q-573, the owner, voice,
  2026-12-15 ~23:35; A-5, the owner, 2026-12-18; D-20261223-0556-3, the
  owner, voice, 2026-12-23): there is no portal on a network atomos
  provides, as atomos runs no Wi-Fi access point in 1.0 (Q-348), so no
  network declares one, and the `captive_portal` key, its loosened DNSSEC
  and the rule that a portal is never detected went with it (the roadmap's
  dropped table). As a client on a foreign network a machine detects a
  portal: the network's RFC 8908 portal API asked first, then by default
  Debian's public endpoint, which a project may replace or switch off --
  on by default on desktops (roadmap M21.14).
- **A validating resolver on every machine** (Q-191): dnsmasq answers the
  machine itself. A machine that only resolves for itself may fall back to
  resolving without DNSSEC where nothing else works, every fallback a journal
  line; a machine that answers names for others never falls back.
  **Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of
  machine cannot be known and nothing is built on it): "a pure client" and
  "a machine in the router or server role" are stated by what the machine
  does -- whether it answers names for others.

### The test foundation

- **What is tested is what ships** (Q-146, Q-184): the shipped root file system
  is unchanged, and the test's parts — the daemon, the claims, the test CA,
  the shadow vault, a console on the serial line — are an extra UKI section
  `atomos-init` lays over the root before it switches to it. The test image is
  in the cache, named by the real image's digest, never in the output or the
  project folder.
  **Built** (reconciliation R-52, 2026-12-20): as an archive of their own after the image's in the
  initrd, which the kernel unpacks and `atomos-init` lays over the root
  ([Q-184](../QUESTIONS.md#settled), [the UKI](../output/uki.md#a-test-image-is-made-from-the-image-that-ships)).
- **`atomos test` and `build --test`** (Q-146, Q-185): `atomos test` builds or
  fetches the image, derives the test image and tests; `build --test` builds
  and tests right after. Without KVM a build is built and not tested, saying
  why. No command builds a test image alone. **Built**: `atomos test <image>`
  derives and tests, `atomos test <configuration>` builds into the run's
  directory in the cache and tests, `build --test` builds what ships and
  tests it, and the acceptance harness boots images derived by the same
  function.
- **The user's tests** (Q-147, Q-186): a `tests:` block of typed kinds and
  `command` (run on the machine, no shell). The catalogue, growing as needed:
  network (`port`, `route`, `ping`, `resolves` with `dnssec`, `http`, `tls`,
  `ntp`, `dhcp`, `mtu`, `latency`, `throughput`), services (`unit`, `process`,
  `socket`, `journal`), files (`file`, `directory`, `mount`), system
  (`sysctl`, `kernel`, `user`, `time`, `memory`, `disk`, `hardware`), security
  (`exposed`, `encrypted`, `audit`), data (`postgres`, `container`). Every kind
  negatable, with a time limit, never retried, documented with an example.
  Every facility there is, offered: any test case coverable with built-in
  means. **A page asked from a machine is the world's in a test** (M1.7,
  after F12 took the sites away): the prober serves it as the test asks it
  to be answered, with the world's certificate, as it stands for the clock
  and the domain's provider -- what is tested is the machine's way to the
  page; the claim's client trusts OpenSSL's defaults, the bundle on Debian,
  and a test image names the world's authority beside them for the daemon
  ([the world's pages](../boot/testd.md#the-worlds-pages)).
- **The disturbed world** (Q-148, Q-187): runs that disturb the environment —
  DHCP gone, DNS gone, a cable pulled and plugged, PPPoE dropped, a reboot, a
  disk full — and check the recovery; what cannot recover is recorded with
  why. Every test and every disturbance runs by default; options leave out
  single tests or whole categories, above all the slow ones. Pairwise
  configuration variants run in our own suite. **Built for six**:
  `atomos test` pulls every cable and plugs it back, hangs the provider up
  on a dead line, takes DHCP away past a lease and the world's resolvers a
  while, presses the reset button and reboots the machine cleanly, once
  every claim held, each by default where the machine depends on it and
  followed by every claim asked again on both machines; `--leave-out`
  leaves out all or one ([disturbing it](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine)), and
  claims too: an id, a kind or a family, which neither machine asks
  ([leaving out what it asks](../../manual/src/concepts/how-a-machine-is-tested.md#leaving-out-what-is-asked)). A full
  disk waits for Q-265.
  The cables found their first fault at once: a served network's resolver
  that did not answer again, as its address went with the carrier and dnsmasq
  did not bind to it when it came back; a written address now stays while the
  cable is out ([measurement 0058](../measurements/0058-a-cable-pulled-out.md)).
- **The long run** (Q-149, Q-188): a machine living weeks with its clock
  stepped and its load replayed; nothing fills up. Well under half an hour; the
  whole suite under an hour; each section runnable on its own; everything in
  parallel. Load and performance tests besides: the machine driven to its
  limits to see how everything behaves — not hardware benchmarks. **Built for
  the acceptance tests:** each a process of its own, four at a time, every
  one's time in each run's log with its trend, each runnable alone, and a
  merge held to its hour
  ([measurements 0050](../measurements/0050-acceptance-tests-in-parallel.md) and
  [0066](../measurements/0066-acceptance-tests-four-at-a-time.md)).
  The long run itself is not built.
- **A third tier, `long`, every night** (Q-189): the long run, variants of all
  fixtures, long AFL campaigns, mutation tests, measurements. Its failures are
  failures like any other, fixed before the next merge. **Built in part**:
  `ci/run-all.sh --tier long` runs every stage of the merge tier with the
  acceptance tests leaving nothing out a merge leaves out to save its time --
  every disturbance, every claim, each once: per gateway, each claim,
  disturbance and step world is asked by one test, the tests of steps
  keeping their selection (the coordinator's ruling D-R19-1 (a),
  2026-12-30) --
  each fuzz target for half an hour, and the `mutation` stage, every mutant
  of the core every night ([measurement 0062](../measurements/0062-mutants-of-the-core.md)).
  How it starts every night is Q-235's; the long run waits on Q-266. The
  configuration's pairwise variants are booted, every one, each night, and
  one a merge ([the variants](../build/modules.md#the-configurations-variants)).
  **Superseded 2026-12-09 and 2026-12-12** (reconciliation R-52, 2026-12-20): the nightly tier is no
  stage any more -- exactly three stages ([Q-326](../QUESTIONS.md#settled),
  [decision 0059](../decisions/0059-the-test-strategy.md)); long fuzzing and
  mutation run only on the router's VM, in no stage (roadmap M0.9, M0.28).
  Q-235 and Q-266's "nightly" below read accordingly.
- **The PPPoE simulator** is a host-side crate of its own (Q-157), used by the
  acceptance tests and `atomos test`, forwarding IP over a second wire to the
  prober, with the ugly cases. **Built**: `atomos-provider-simulator`, the account and the
  password the image's world and the test's copy of its vault give, IP to the
  prober and back ([`atomos test`](../../manual/src/concepts/how-a-machine-is-tested.md#a-provider)); PAP or CHAP, the
  other taken where a machine asks for it; and the ugly cases — it hangs up,
  its line goes dead and comes back, and every session after the first is a
  new one with the next address. A machine is held to dialing again after
  each. They found that a machine noticed no dead line at all: pppd asks
  nothing by default, so every PPPoE profile now asks every ten seconds and
  gives the line up after three unanswered, and NetworkManager dials again
  however long it is gone (`networks:pppoe_keepalive`).
- **The test CA** only in the test image's trust store; the report says so
  (Q-169).
- **`atomos-first-boot.service` and its claim go** (Q-149): the claim is now
  that the machine ID is the ESP's and the same at every boot. **Built.**

### The kiosk

**Built in part** (reconciliation R-52, 2026-12-20): the bullets marked **Built** are built; Chromium's connections to Google measured with each version (Q-153) and the one device vocabulary (Q-193) are not yet.

- **Chromium's connections to Google** stay, documented and measured again
  with each version (Q-153).
- **Allow and deny with wildcards** (Q-153, Q-194): a readable format of our
  own, translated to Chromium's: `*.example.com` for every subdomain, paths by
  prefix, the most specific entry wins, a tie goes to deny. Tested against
  real Chromium, redirects included, and documented thoroughly.
- **`PrivateDevices=yes`**, the console, `/dev/dri` and `/dev/input` bound in;
  a claim asks what the processes can actually open (Q-154).
- **One device vocabulary for the kiosk and for services** (Q-193): `gpu`,
  `audio`, `microphone`, `camera`, `serial`, `kvm`, `tun`, each
  documented with the device files it opens; the kiosk always has the console
  and input. **Built 2026-12-25** (nativeservices, M3.22) for services, with `gpio`
  added for the GPIO character devices: one table, each word's files, classes
  and group ([services](../modules/services.md#devices)), which the kiosk's
  render-node grant reads too; a `devices` key of the kiosk's waits.
  **Amended 2026-12-29** (the owner's answer to q193-1, D-20261229-2152-8:
  "only atomos talks to the TPM: no configuration word gives a service the
  TPM device, and services receive their keys through atomos"): `tpm` left
  the list -- the resource manager filters no command, so a service holding
  it could stop the device's identity or lock out the lockout's own
  authorization -- and is refused at its line, naming why and the device
  signer (roadmap M4.69) as the way a service's keys are to come; the TPM is
  atomos's own units' alone ([services](../modules/services.md#no-service-holds-the-tpm)).
  **Built 2026-12-30** (tpmword). The answer's second sentence -- "whatever
  atomos offers for secrets is usable by the services people build on
  atomos, through the project's YAML or in a fork" -- is not built: no YAML
  way gives a project's service a key (the signer's purpose for a service's
  own key) or a secret of the vault; its carrier is the coordinator's to
  name (roadmap M3.22's amendment of 2026-12-30).
- **A kiosk as root is forbidden**; `kiosk.needs_root` goes (Q-226). **Built.**
- **No restart on hotplug** (Q-231): what was there at boot counts; changed
  hardware means a reboot, documented. **Built** with the kiosk's own `/dev`:
  new nodes of what it holds appear, a new kind of device does not.
- **`PrivateDevices=yes`** for the kiosk: **Built** (Q-154). **Allow and deny
  with wildcards**: **Built**, held to Chromium itself; `*.example.com` is the
  domain and every name under it, Chromium's own meaning (Q-153, Q-194).
- **The atomos Desktop's kiosk mode** (the owner, voice 2026-12-22 ~07:05;
  roadmap M22.15): a very minimal image ships without the apps and without
  the shell -- the desktop's compositor and one program, full screen,
  undecorated, the compositor optimised for it; no way out by keys but an
  administrator's chord the configuration names; started again with a
  backoff when it ends; the screen never blanks unless configured. **The
  kiosk's autologin is its own unit** (login 2, the same day), strictly apart
  from the greeter's path, and a machine with people never starts it.
  **Built 2026-12-22, waits for stage 3** (block desktopkiosk): Weston left
  every image; the program runs in a unit of its own beside the
  compositor's, which starts no program (CONTRIBUTING §3) and serves it
  alone, one client at a time. **The administrator's chord, 2026-12-23** (the coordinator; decision
  0293): it asks logind's `SwitchTo`, the desktop's one way, and never the
  kernel's `VT_ACTIVATE`, which the compositor's filter ends it for; logind
  refuses it until atomos's authority answers its question (M4.125), and
  refused it leaves the screen as it is. The kiosk is not releasable before
  M4.125.

### The firewall

- **The flowtable fast path** (Q-155, Q-195) -- **superseded, 2026-10-25:
  not built, and removed** ([Q-233](#answers)). It was to be researched
  first, and built where
  the general consensus says it is recommended and pays. Its conditions: no
  security disadvantage, no limit ever bypassed, the firewall never failing
  for a missing device; a table of its own loaded after the networks are up,
  used only where no limit applies; hardware offload later; the security
  proven by tests. Measured on the owner's machine and in virtual machines
  (virtual 10 GbE links), in namespaces of their own: the owner's internet
  connection is never cut or disturbed.
- **Connection ceilings per client** (Q-156, Q-196): concurrent forwarded
  connections (about a sixteenth of the connection table) and the rate of new
  ones; on by default, measured, raisable per group. The image sets the
  connection table's size itself, to a measured value, and the ceilings are
  fixed shares of it in the ruleset: static and claimed. **Built**: the table
  131,072 whatever the memory (measurement 0051), 8,192 connections at once
  and 256 new a second a client, `connections:` per group.
  **Superseded in part 2026-12-16** (owner, voice): client groups are removed -- atomos manages networks alone, segmentation is network-to-network, and a device's network comes from its 802.1X certificate or its port. What that took with it was not the owner's word but its consequence, and each has a successor of the coordinator's (2026-12-16, after the removal block's review): `connections:` per group becomes a ceiling per network (roadmap M5.64), and a reservation made from a group's client one the device directory assigns at run time (roadmap M18.33), not built yet. A group's rate becomes a network's rate, one bucket each way over every route from it (the coordinator's decision of 2026-12-16, built with M5.64 beside its ceilings). A client's own rate has none: inside a network no client is told apart by anything the firewall can hold.

### WireGuard

**Changed 2026-12-16** (owner, voice; [Q-487](../QUESTIONS.md#settled)): a WireGuard peer atomos does not build -- a phone, a sensor -- is a runtime device of the device directory, its private key shown once as a QR code and never stored; atomos machines' tunnels derive from the configuration (roadmap M18.39).

- **A peer's file** (Q-158): the endpoint is the server-level `domain` (kept by
  DynDNS), else a fixed public address, else the build refuses. Split tunnel
  by default; `tunnel: full` per peer (Q-197), refused where the network has no
  way out. The Raspberry Pi with sensors, reachable and pingable from the
  office: tested and documented. **Built**
  ([`wireguard`](../modules/wireguard.md#a-device-whose-key-is-generate)): the
  pair in the keys directory and the file beside it, held to WireGuard's own
  tools; `tunnel: full` and its way out; the sensor joined from the internet
  with its own file on a booted machine.
- **The prober as a peer** (Q-159): with the real generated client files;
  `--peer` borrows keys; otherwise the test makes its own in the temporary
  test image. **Built for the generated files**: `atomos test` hands the
  prober every device file in the keys directory, and it joins as each
  (`wireguard:joined`, `wireguard:out`). **And the test's own keys**
  ([Q-251](../QUESTIONS.md#settled)):
  on a network where the build made no device's pair, a device of the test's
  own, which a test image alone lets in; and a device's own file, handed with
  `--peer`, which the prober stands as instead.
- **Whether clients reach each other is a property of the network** (Q-160,
  Q-199): `clients: together | isolated`, `together` by default everywhere;
  spelt `isolation: none | clients` since 2026-12-14, one word being of one
  kind -- `clients` is a list wherever else it is written.
  There is no "VPN network": the user declares networks, and WireGuard peers
  join one. The separation of a VPN network's peers built for Q-160 goes
  without replacement. On a wire, isolation is the switch's job —
  documented. **Built**, and peers name no account (Q-183).

### The system

**Built in part** (reconciliation R-52, 2026-12-20): every bullet below says what is built; what is left is the long run that drives each writer in memory to its bound (Q-229, [the long run](the-long-run.md)).

- **`wtmp`, `btmp`, `lastlog` leave the image** (Q-145); `wtmp.db` stays, a
  documented exception to the journal rule. **Built.**
- **Debian's `dbus` on every image** (Q-165). **Built.**
- **zRAM on every image**: zstd, about half the memory, measured and tuned.
  The root file system and everything without a pool lives in memory, and
  those are the pages zRAM compresses well. **Built**; measured and tuned
  under load with the long run. **Amended 2026-12-24** (recordsconform): the
  root file system no longer lives in memory; it is read from an A/B slot
  partition held by dm-verity ([decision
  0061](../decisions/0061-the-system-on-partitions-of-its-own.md), Q-403).
  What lives in memory is the tmpfs overlaid on it and everything without a
  pool.
- **A machine that runs for ever** (Q-229): without a pool, every service gets
  a RAM disk of its own, bounded in size, for what it writes, and the overlay's
  upper layer is bounded below what the machine needs to run. Every bound is a
  claim; the long run drives each writer to its bound and proves the machine
  runs on. Each login gets a cgroup of its own with its own bound; `/tmp` per
  user, with a quota. The bounds are for what lands in memory only — a pool or
  another persistent medium is not bounded by them — and a service that needs
  much raises its bound in the configuration; the default is sensible. Tested
  very thoroughly in both directions: nothing legitimate choked, nothing that
  endangers the rest let through. **Built for logins** (measurement 0052):
  each a session of its own holding a fifth of the memory, in `user.slice`,
  which holds a quarter, none of it in swap, with a `/tmp`, `/var/tmp` and
  `/dev/shm` of its own, a tenth each —
  no kernel quota on tmpfs in Debian's kernel, so a tmpfs per login instead.
  **And for every service**: its `/tmp` and `/var/tmp` one tmpfs of its own and
  its `/dev/shm` another, a tenth of the memory each, gone when it stops
  (`PrivateTmp=disconnected` in the baseline); and the kiosk's state, a tmpfs
  of a tenth; and the overlay's upper layer, half of the memory where it
  was 80 % — filled, the machine runs on. Raising one service's bound is not
  a line of its unit in systemd, and is asked as Q-240.
  **Amended 2026-12-22** (the coordinator's, on QA's proof that the quarter
  starved the desktop test machine's session; [measurement
  0193](../measurements/0193-the-memory-of-a-desktop-session.md)): on a
  machine with a desktop session, whose session runs in `user.slice` as
  logins do, every login together holds all but the
  services' floor -- three fifths in memory and three twentieths more in
  swap, a quarter left -- the services are guaranteed 8 % of the memory and
  the logins protected 30 % from the machine's own background work, and
  logind, the journal, the network, the clock and the consoles each their
  measured working set; each login keeps its fifth, its directories their
  tenth, each account -- its logins and its service manager -- a quarter,
  but the desktop session's person's, which holds what every login together
  may; a machine without a desktop session the quarter.
  **Amended 2026-12-23** (block layersintake2; [decision
  0152](../decisions/0152-layer-isolation.md) §5): these shares and the
  base's floor and the workload's bounds are one rule -- every slice's
  memory a share of the memory the machine has, worked out on it at each
  start, by systemd from a percentage or by `atomos-init` where the share
  has a least and a most, all written by the unit module's one drop-in
  writer; the network's and the clock's own guarantee holds inside the
  base's network layer, under its floor.
  **Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of
  machine cannot be known and nothing is built on it): wording only -- what
  the bound is follows from what the machine runs, never from what the
  machine is for ("whose person's session is its work" struck); the numbers
  stand.
  **Amended 2026-12-24** (the coordinator's, D-20261222-2057, on
  desktopkiosk's finding; block kioskmemory, [measurement
  0193](../measurements/0193-the-memory-of-a-desktop-session.md)'s amendment
  of 2026-12-24): what decides is one fact, a **seat session** -- a desktop
  session or a kiosk, logind's session with a seat, `atomos_config::seat` --
  never either block read by itself: a kiosk holds its logins as a desktop
  session does, its program runs in its account's slice under `user.slice`
  (D-20261223-0720-3) rather than among the services, and its account holds
  what every login together may, as the desktop session's person's does.

### Dependencies

- **Always linked dynamically against Debian** (CONTRIBUTING §3): the version
  of Debian's official `-dev` package, everywhere — `atomos-keyring` and
  `atomos-dyndns` too, which were static against musl. Debian's security
  updates reach every program one way, and there is no second place to keep.
- **OpenSSL from Debian everywhere** (Q-203, Q-204), the keyring and DynDNS
  included; rustls goes; one cryptography library.
- **OpenSSL first** (Q-205): PEM, base64, DER pieces and digests from OpenSSL;
  what is left is written here, each with tests — the changing terminal lines
  (for `indicatif` and `console`), the `--verbose` logger (for `tracing` and
  `tracing-subscriber`), the tar reader (for `tar`, behind the existing fuzz
  target). `clap_complete_nushell` is dropped without replacement;
  `lzma-rust2` is replaced by Debian's liblzma. Cryptography is never written
  here.
- **D-Bus through the `dbus` crate** (Q-152, Q-192): Debian's libdbus,
  dynamically linked, synchronous; §15.8's exception for async goes.
  AFL-2.1 joins §11's licence list, with its reason. *Amended 2026-12-20*
  (Q-552, [decision 0150](../decisions/0150-atomos-dbus.md)): GDBus in GLib
  processes, atomos's own `atomos-dbus` elsewhere, zbus nowhere; the
  keyring links libdbus no more. *Amended 2026-12-21* (the coordinator):
  libdbus left atomos with the compositor's logind client, and AFL-2.1 left
  §11's list and `deny.toml`.
- *Amended 2026-12-23* ([decision 0300](../decisions/0300-the-exit-from-debian.md); the owner, voice, 02:06, 02:29,
  ~02:30): the rule of dynamic linking stays, against **atomos's own builds
  of each library from its project's official release**, not Debian's;
  OpenSSL is atomos's build of 3.5 LTS, the one cryptography library,
  Chromium's own BoringSSL the one named exception (CONTRIBUTING §4); zlib
  and bzip2 are their Rust ports, zlib-rs and libbz2-rs, for Rust and C
  alike; liblzma is atomos's build of xz's release. Until stages B3 and B4
  of roadmap M24, the images link Debian's.
- **The crypto rule**: always the widespread standard, never home-made,
  everything as strong as possible.

### Apps

**Superseded 2026-12-08** (reconciliation R-52, 2026-12-20): the apps module is removed ([Q-314](../QUESTIONS.md#settled), F12, roadmap M1.6). What still holds is moved in substance: the caches bullet is decision 0091's ([Q-455](../QUESTIONS.md#settled)), and the official Rust toolchain checked against its key is the build machine's (CONTRIBUTING §2). Kept as history.

- **One block, `apps:`** (Q-217): a program already in the image as a package
  is an app without a build step; `services:` merges into it. One way to run
  something, one page.
- **No framework adapters** (Q-166). Presets: web apps (a runtime and a target
  path; always behind Caddy), Rust, and a general one for an own app with a
  service, the proxy settable. Tests and type checks are the developer's.
- **Runtimes** (Q-206, Q-207): Node and Bun; Deno is struck, and Q-207 with it.
  Node takes its newest LTS, Bun its newest release; an app may pin a version.
  Each runtime's signing key fingerprint is fixed in atomos and recorded in a
  decision, changed only by a commit that says why; a key change stops the
  build; every release is pinned in the lock file (Q-168).
- **An app** (Q-167): its source — a git repository by URL and branch or tag
  (GitHub, GitLab or self-hosted; an SSH key or token only through the vault)
  or a local path, a fresh clone recommended; its build and test commands; the
  path to its artifact — a file or a folder, its place in the image
  adjustable, ownership and modes set by atomos, no copy command. Fetched,
  built, tested only when testing, and the artifact put into the image; built
  again only when its source changed; a build may use the internet.
- **Git** (Q-209): Debian's `git` inside the sandboxed build environment; a key
  or token only for cloning; the commit recorded in the lock file and the
  build log.
- **The working folder counts** (Q-211): where the configuration sits in the
  app's own project, the folder's current state is built, not the committed
  one. No commit is forced for a test build.
- **Build environments**: the official way is atomos's clean, reproducible
  build environment, an image of its own built in parallel — web (Node, Bun)
  and Rust first, Go and C/C++ later, many builds at once. **Building on the
  host is no feature** (Q-210): no mechanism and no supported way; host
  commands in a build warn. Node without pnpm warns.
- **Rust** (Q-212): the Rust project's official toolchain, checked against its
  signing key, whose fingerprint atomos carries, and pinned in the lock file;
  the newest stable by default; the app's `rust-toolchain.toml` honoured.
  Debian's rustc is too old.
- **Where an app listens** (Q-208): a port on 127.0.0.1 by default (`PORT`,
  `HOST=127.0.0.1`); `listen: socket` hands an app that can use one a socket
  path, in the variable the app knows. Caddy speaks to both.
- **Caches** (Q-213): global — digest-checked downloads (base images, Debian's
  packages, runtimes, toolchains), the build environments and the build steps'
  results; per project — the apps' builds, in `.atomos/` beside the
  configuration. The global cache is kept by reachability, its caps optional
  -- the build machine's on all of it, a project's on what its roots alone
  reach (Q-455, decision 0091: the fifty gigabytes gone); per project 20 GB; the
  least recently used goes first. Nothing unchanged is built again; the execution tree is
  optimised. The cache's page says why the number may be settable now.

### PostgreSQL

**Superseded 2026-12-16** (owner, voice; Q-362): the native PostgreSQL module is removed; PostgreSQL runs only through CloudNativePG in k3s, even on one machine (roadmap M5.9).

- **Debian's PostgreSQL**, databases declared in the YAML, root administering
  through the socket by `peer`, without input.
- **A connector role per app** with the databases it lists, READ or
  READ+WRITE on whole databases — READ+WRITE including DDL, for an ORM's
  migrations — never security information or server settings. Local: the
  socket and `peer`, no password, nothing in the vault. From outside only
  where declared: generated credentials in the vault, visible from the
  configuration, TLS with an internal CA certificate.
- **The connection string** (Q-214): `DATABASE_URL` as a libpq URI over the
  socket, with `PGHOST`, `PGUSER` and `PGDATABASE`; with several databases a
  `DATABASE_URL_<NAME>` each and no plain `DATABASE_URL`; from outside the same
  with `sslmode=verify-full` and the internal CA's certificate. Npgsql's own
  form documented. Tested against `psql` and real drivers.
- **Two apps writing one database** (Q-216): an owner role per database that
  cannot log in; each writing app is a member and works as it, so what one
  creates the other can change; reading apps get read access to future tables
  through default privileges.
- **Without a pool** (Q-172) PostgreSQL runs in memory, with a loud warning.
  The general rule: a configuration that makes no sense without persistence
  warns.

### Containers

**Superseded** (reconciliation R-52, 2026-12-20): the container runtime below is removed ([Q-314](../QUESTIONS.md#settled), [decision 0047](../decisions/0047-k3s-and-the-cluster-stack.md), roadmap M1.6); containers run in k3s. Kept as history.

- **Root's Podman, `UserNS=auto` per container** (Q-175); rootless is not
  taken (pasta is slower, the firewall controls it worse, and it needs an
  account and a systemd instance per container).
- **The units** (Q-218): Quadlet units under a drop-in of their own — the
  baseline holds, and only what Podman demonstrably needs is loosened, each
  loosening named with its reason and measured by leaving it out. The
  containers are hardened with Podman's own means: a read-only root where
  possible, no new privileges, capabilities dropped, seccomp, `UserNS=auto`.
- **Pods** (Q-215): several containers bound into one Quadlet unit with a
  shared network.
- **The network** (Q-176, Q-219): `firewall_driver = "none"`; Podman still
  makes the bridge, the veth pairs and the addresses; atomos writes every
  container rule statically into its one ruleset — forwarding into the
  networks allowed, masquerading out, port forwards to the container's fixed
  address, the limits. A container network is declared in the YAML like every
  other network, and every container or pod joins one; none is made in the
  background. The address is derived from the name, stable and reproducible,
  or set by hand. Tests for start, restart and a Podman update. A firewall
  driver of our own is not taken.
- **PostgreSQL from a container** (Q-215): a fixed id range per container,
  mapped to the app's role by an ident map — no password, static, the id
  reported by the kernel and so unforgeable from inside; the ranges never
  overlap, which is tested.
- **The store** (Q-177): an image's layers folded into one, no whiteout
  devices, decision 0005 keeping no exception; atomos writes Podman's store
  directly, tests per Podman version that Podman still reads it, and the
  summary shows the memory it costs.

### The command line

- **The progress bar at the bottom goes**, and the last small bar in the
  download line too (Q-221): the line shows the bytes in words, "12.3 MiB of
  40.1 MiB", with the spinner.
- **Every test's result as it comes**, the summary kept. **Built**: a line per
  claim as its answer arrives ([`atomos test`](../../manual/src/concepts/how-a-machine-is-tested.md)).
- **`atomos test <configuration>`** builds the test image itself. **Built**:
  it builds the image into the run's directory in the cache and tests the
  image made from it ([the command](../../manual/src/concepts/how-a-machine-is-tested.md#a-configuration)).
- **The configuration in the working directory** (Q-222): exactly one
  `*.atomos.yaml` is taken; with none or several the command says what it
  found and asks for a name.
- **`atomos init`** (Q-223): the configuration named after the directory, with
  the app already recognised (`package.json` the web preset, `Cargo.toml` the
  Rust preset) and every other block commented out; the vault, its passphrase
  asked for; the keys directory; `.gitignore` lines for the keys directory and
  the project cache. **The vault is committed, not ignored** — it is sealed,
  and the team that builds needs it — so `init` demands a strong passphrase and
  checks it against sensible minimums. Two patterns: an empty folder, `init`,
  and git clones; or `init` in an existing codebase.
  **Changed** (reconciliation R-52, 2026-12-20): no app is recognised (the apps module is removed,
  [Q-314](../QUESTIONS.md#settled)), and the vault asks no passphrase: it is
  encrypted to every administrator's key ([Q-350](../QUESTIONS.md#settled),
  roadmap M18.25).
- **The vault's commands** (Q-224): `init`, `set` (from input, standard input
  or a file), `generate` (a random secret of a given length), `remove`,
  `rename`, `list`, `passphrase` (change it, everything resealed), `check`
  (open and check every entry), `ca` with `--renew`, `wireguard` with the
  peers' keys, and `show --reveal`, which prints one secret in the terminal;
  Secure Boot under `atomos keys`.
  **Changed** (reconciliation R-52, 2026-12-20): `passphrase` is gone with the passphrase
  ([Q-350](../QUESTIONS.md#settled), M18.25); `ca --renew` and `wireguard`
  are gone with M3.5, for `rotate`, which makes anew what the project
  derives ([the command](../../manual/src/concepts/trust-and-keys.md#the-vault)).

### Warnings

- **A catalogue of warnings and errors** (CONTRIBUTING §6a): categories —
  security and configuration sense at least — an identifier per entry,
  documented and lookup-able, kept and extended continuously. Every warning a
  build raises is collected at its end in one overview.
- **Acknowledging a warning** (Q-225): by its identifier, and only with a
  reason, a mandatory field beside it in the configuration; without the
  reason the acknowledgement is refused. A hard error can never be
  acknowledged.

### Modules and tests

- **The full module contract** (Q-230): every module ships its part of the
  schema, its golden cases, its oracle, its claims each with a negative
  counterpart and a breaker, its fault injections, its virtual-machine
  scenario and its page; the contract stage refuses a module missing any, and
  the module test kit makes each a few lines. Every existing module is brought
  up to it. **Built so far**: the golden cases; the breakers
  ([breakers](breakers.md)) — every claim carries one, the daemon breaks each
  that held on a boot that asks it to, a claim's kind breaks what a file says,
  and every module breaks what its commands answer, so that no claim is
  without a breaker or a reason but those about hardware no acceptance test
  boots; `atomos test --break` (Q-239) breaks what a machine claims on its
  wires and with its disks — the prober's claims too, the machine breaking
  each while the prober asks it — and the acceptance tests run it on every
  fixture they boot through `atomos test`; a unit test holds every module's
  claims to it ([breakers](breakers.md), with what breaking found); and
  every module's oracle, virtual-machine scenario and fault injections are
  rows of one table its test holds, what is not there yet written as such
  ([the rest of the contract](../build/modules.md#the-rest-of-the-contract)).
- **The environment as code** (W3): a machine's hypervisor asked over QEMU's
  monitor protocol, and its daemon asked again after something was done to
  it ([asked on its line](../boot/testd.md#asked-on-its-line)). **Built so far**: a cable
  pulled and put back, and the reset button, on the router of the acceptance
  tests — the network over the cables down while they are out, and every
  claim holding again once they are back and after the reset. Cards and disks
  added and taken away, and the clock, are next.
- **The analyses are taken**: A1's proposals — the module contract, breakers,
  golden files, a pairwise generator over the schema, the environment as
  code, acceptance tests in parallel, test times measured, mutation tests,
  composition claims, the module author's fast inner loop — and on the user's
  side the security scan by default -- **built** for every port asked from
  every network against the ruleset (`firewall:answers`,
  [measurement 0060](../measurements/0060-every-port-from-every-network.md)),
  the audits of every site and SSH server, and the run's traffic captured
  and looked through for plaintext (`traffic:encrypted`,
  [what crossed the wires](../../manual/src/concepts/how-a-machine-is-tested.md#what-crossed-the-wires)) -- and a report
  for a CI
  (`--report junit`, **built** as `--report junit=<file>`);
  A2 as P-15, P-27 and P-28 changed it; A4 with P-02's and P-03's corrections.
  They are kept in [round 14](round-14.md#the-analyses).
- **Older decisions** (Q-227): the newer stands, and each older entry says what
  replaced it and when.
- **`third_party`** (Q-228): there is none, and decision 0014 never mentioned
  one; nothing to delete.

## The atomos Network Manager — answered 2026-12-18

The owner's answers A-1 to A-10 to the research's questions (atomos-coordination
`research/atomos-network-manager.md` §11.5), and the roadmap's milestone M21.

**Built (2026-12-20, `feat/network-manager-core`, stages 1 and 2):** the
foundation, roadmap M21.1 to M21.3 --
[decision 0121](../decisions/0121-the-network-manager-speaks-route-netlink-itself.md),
[Q-522](../QUESTIONS.md#settled):

- **The plan** (`atomos-network-plan`): one definition of networks, links
  (cards, bonds, VLAN devices, bridges, dummies, macvlan, WireGuard),
  addresses, routes, rules, PPPoE sessions, WLANs, VRRP groups and
  enforcement elements, the family carried in every address, route and
  rule; one reader that refuses a plan that does not hold together and
  names what; the writer. `atomos_settings::plan` makes it from the
  bindings beside the keyfiles, held by golden files and property tests;
  `read_plan` fuzzed.
- **The netlink layer**: requests, dumps read again where the kernel
  changed a table under them, and announcements, an overrun heard as one;
  links of every kind above, addresses, routes and rules of both families,
  held to `ip -json` in user and network namespaces of the tests' own.
- **The reconciler and the service**: the intended state a pure function
  of the plan and the leases; writes in the research's order, a member
  brought up only in its master and a card taken down before a bond takes
  it; ownership by protocol 167; adoption, and pruning only after the first
  pass that found the plan whole; declared links never made again; a
  refusal blocking its link for the pass; `READY=1`, `STATUS=` and the
  watchdog; a retry after a second, doubling to a minute.
- **The review of 2026-12-20, fixed in the same block** (the coordinator's
  decisions, Q-522): an unreadable answer refuses the whole look, counted
  and said at `err`, `read_route_netlink` fuzzed; the plan's IPv6 addresses
  without duplicate address detection, a failed one a conflict; a changed
  route replaced in one write; a delete answered "not there" looked for
  again; `promote_secondaries` set per link by the reconciler, no sysctl
  file relied on; a card not there said at `crit` where a served network
  is on it (Q-517) -- **amended 2026-12-23** (netcardevents, the owner's
  rule against makeshift): said at the first look, the cards heard from
  udev's events from before it, with no wait on udev's queue and no
  grace --; the watchdog
  answered without a pass; a `veth` a card only in a container; bond
  members' `.link` files by `PermanentMACAddress=`; `options bonding
  max_bonds=0`, so that loading the module makes no `bond0`. Adoption that
  waits for kept facts is written into M21.6.
  *Changed* (M0.129 fix round 1, the review's pair 19, 2026-12-25): the
  plan's IPv6 addresses without duplicate address detection (the builder's
  foundation, 2026-12-20, which the owner may overturn) are superseded by
  [Q-570](../QUESTIONS.md#settled) (the owner, voice, 2026-12-15 ~20:35:
  IPv4 only, inside and outside; Q-330's IPv6 code removed), an owner's
  decision over a lane's. The Network Manager's IPv6 address path is dead
  code under §5c and goes with roadmap M21.2's next round.

**Left:** ~~the image -- the plan written into it behind the preview feature
`network-manager-preview`, which release builds refuse, and the units, with
`CAP_NET_ADMIN` and `AF_NETLINK` and `AF_UNIX` alone~~ -- **built
2026-12-24** (netimage, [decision
0338](../decisions/0338-the-network-manager-s-preview-is-a-parameter-of-the-test-world.md)):
the preview is a parameter of the test world, not a feature (the one-build
rule, D-20261223-0852-2), `atomos test --network-manager-preview` alone
asks for it, and the image then carries the plan and the units in place of
NetworkManager, never both; a card's absence judged by the hardware's
enumeration --;
WireGuard's keys and peers, ethtool, qdisc, nl80211 and the nf_tables read
over generic netlink; per-link sysctls, offloads, rfkill and the regulatory
domain; the file-descriptor store with its sealed memfd, the kept state
places and the journal's catalogue; extended acknowledgements, strict
dumps and groups above 32, which wait for `atomos-syscall` (M4.77); and
every row from M21.4 on.

**Built (2026-12-21, `feat/wifi`):** Wi-Fi Personal within A-4, roadmap
M21.12 -- [decision 0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md):
`wpa_supplicant` over atomos-dbus, its signals, property maps and relayed
elements read by one fuzzed reader each; WPA2 and WPA3 Personal, OWE, open
and hidden networks, WEP, WPA1 and TKIP refused, SAE alone wherever it is
in reach and H2E alone on the plan's networks; a wrong passphrase on 2.10
told from a bad radio and tried again ever later, never dropped; a roam or
a short disconnection that keeps the network; the address per network,
every Personal network foreign, set on the card before each join, and a
fresh random one between networks, so that no probe carries the card's own
address or a network's (a card that refuses an address left unused); the
radio switches read; `wpa_supplicant` as a user of its own. **Left:** the
card's engine that hosts it (M21.6), rfkill applied by the reconciler, and
the claims on `mac80211_hwsim` -- among them the wrong WPA3 password, whose
signals are read from 2.10's source, not yet seen on a radio. And the first
part of M21.31 -- [decision 0245](../decisions/0245-a-person-s-network-profiles.md):
a person's profiles typed, `read_profile` fuzzed, secrets by owner, T0's
admission, the directory; the desktop's Varlink interface, its
authorisation and the secret-prompt protocol are left.

---

## Round 15 — answered 2026-10-25

The owner's answers to Q-232 … Q-269, with a new central concept (the
project), a rulebook for the whole configuration language, new rules and
seven new areas. [Round 15](round-15.md) is the plan that builds them. Each
entry leaves this page as it is built, like every other.

### The project

Until now a configuration describes one machine. From now on **every atomos
undertaking is a project** — a directory with a **project file** describing
the whole layout, and one file per machine describing that machine alone —
**even a single device**, which is then a project of one machine: a second
joins without a rebuild of anything, and the build service (below) can tell
a machine which image is its own. `atomos init` makes both.

- **The project file holds only what several machines share**: the domain,
  the **networks**, the sites, the vault, the internal CA, and the list of
  machines with their file and their site.
- **Networks move to the project.** A network is declared once; a machine says
  which networks it is on and in which role. Two machines that both claim DHCP
  for one network are a build error, not a riddle in operation.
- **Nothing is written twice — the most important principle.** What can be
  derived from the whole is derived. A machine declares its services — a web
  app, a database, a print server, a build service, a backup target — and the
  project repeats none of it. atomos reads off the whole who offers what on
  which network and derives what the other machines need for it: the
  service's address, the internal CA's root, both sides' certificates, the
  peer entries, the time server, the firewall's rules.
- **Choosing a provider**: where the project has **exactly one** provider of a
  thing, everyone uses it without anybody writing it. Where it has
  **several**, the machine chooses — and a missing choice is a build error
  naming the candidates, never a guess. Only a single machine can be a
  provider, never a class, or "exactly one" could not be counted.
- **Every relationship is declared on exactly one side**, the side where it is
  a decision; atomos derives the other half. Only a truly symmetric
  relationship — a WireGuard link between two sites' routers, which neither
  owns — is declared as a relationship between both, and then once.
- This agrees with "nothing in the shadow" (§6a) **because every derived
  decision is printed at build time**: every derivation introduced appears in
  the build's summary.
- **The guard rail**: no loops, no conditions, no inheritance, no overrides.
  Three things only: declare once, refer by name, derive relationships —
  otherwise atomos becomes a second Ansible. References go one way and only
  read: a machine may read values of the project or of another machine, never
  write into them. The check resolves every reference before anything is
  built; one that does not resolve is an error with file, line and column.

**A single machine or a class — every entry says which**, explicitly and
with no default (as `isolated` has none): the gateway, the database server,
the build server exist once in a project; workstations and IoT devices are a
class of which any number run. The word (`one`/`many` or another pair) is set
by the rulebook. No bounded count: three application servers with fixed
addresses are three single machines. Five rules follow, and they are the
reason for the distinction:

1. **Only a single machine provides anything** — DHCP, DNS, a backup target,
   a print server, the build service, NTS, a WireGuard endpoint. A class that
   declares one is a build error. This is what makes "exactly one provider"
   decidable.
2. **Only a single machine is referred to by name**, from another machine or
   from a relationship. A class has no address to point at.
3. **A class gets its address by DHCP**, never a fixed one; a fixed address
   on a class is a contradiction and refused.
4. **What must be unique per machine is made at install time, not at build
   time**: machine id, SSH host keys, client certificates, WireGuard keys,
   the runtime vault's key, and a class's host name. atomos **refuses** to
   bake a secret made at build time into a class's image — otherwise fifty
   devices share one private key. A checkable rule, and a real safety net.
5. **Data belongs to the single device, not to the class**: a class's backup
   needs a path or a repository per device, never one all write into.

No inheritance and no overrides: what differs between the devices of a class
is their hardware bindings, which the installer makes anyway.

**One project vault, and a vault of its own per machine.** The shared secrets
— the internal CA's root, WireGuard keys, backup credentials — belong to the
relationship, so there is **one project vault**. It lies beside the
configuration on the build machine and **is never shipped**: it is the source,
not the product. **What goes onto a machine is a vault of its own, made at
build time**, holding exactly the entries that machine needs, **sealed anew**.
Expressly not a visibility rule on one file: whoever holds the machine can
open its vault, so what is not its business must not be in it.

- **Only its own half**: of every relationship a machine gets its private
  part and the other side's **public** part only. Every machine gets the
  internal CA's root certificate; the CA's **private key** only the machine
  that actually issues.
- **Every entry needs a reason**: for each entry of a machine's vault its
  configuration must show what it needs it for. An entry without one is a
  build error — as an acknowledgement that triggers nothing is a warning
  itself.
- **Claim and counter-check**: every machine claims which entries its vault
  holds, and the breaking run checks the other direction too: that a
  machine's vault does **not** hold an entry that belongs to another.
- **A class's** shipped vault holds **no machine-unique secret at all** —
  only shared material such as a Wi-Fi passphrase or the CA's root.
  Everything unique is made at install time.
- The runtime vault on the pool (Q-128) stays purely local to the machine.

**Building and testing a project.** `atomos build` in a project directory
builds every machine; single ones can be chosen. Machines of a project share
almost every step, which the global step cache pays for. **`atomos test`
boots several machines in one test world** and checks the claims that exist
only between them: the tunnel carries both networks, the workstation reaches
the service on the server, the backup lands there, the client prints through
the print server, the client gets its time from the router — **global
testability**, which the owner calls most important. The operator can declare
**project-wide tests**: a `tests:` block in the project file whose entries
can say from which machine a test asks and which machine it asks — the same
kinds as on a machine (Q-254, Q-256) with one machine more. A single machine
is booted once, a class as a **sample** — two instances by default, since
only the second shows whether two devices of one class get in each other's
way (the same address, name, key or backup target). Rule 3.3's automatic
parallelism is what lets several machines boot at once without overrunning
the host.

**What follows**: "exactly one `*.atomos.yaml` in the directory" (Q-222)
holds only outside projects; `atomos init` makes a project, for a single
machine too. It touches schema, check, plan, cache, test world and command
line — designed whole before it is built.

### The configuration's rulebook

**First** a fixed rulebook for everything in the configuration language,
valid everywhere, and then **every** block brought strictly to it. It sets,
among other things: how sizes, times, rates and counts are written; what a
reference to another thing looks like; when a field is a yes/no and when an
enumeration; how blocks and fields are named (singular and plural, choice of
words); how optionality is expressed; where reachability is written; how
secrets are referenced; how a deviation is acknowledged.

**Deep changes and breaking changes are expressly allowed; backward
compatibility is neither needed nor wanted** — nothing runs in production. No
migration aids, no leftovers, no second spelling "for before". The aim is to
simplify, unify and make understandable; the unrest is in round 14's new
blocks (`apps`, `postgres`, `containers`, `tests`), and that is where code is
still being written — hence the order. With it comes a **complete example
configuration as the reference**, passing the check, and a project example
with several machines.

### The language audit, carried out (2026-12-14)

Every rename of the language audit is built (M3.49): `pools`, `datasets`,
`socket`/`sockets`, the top-level `keyboard`, `locale` and `sleep`, a pool's
`size` (since spelt `capacity`), a test's `by`, `to` and `reachable`, `backups[].url`, the backup's
`login_key` and `repository_key`, a kiosk's `display: graphical | text`,
`hardware`, `dns.tls_name`, `postgres.logged_after` and a route's `groups`
(since `client_groups`, as the firewall's own; with `isolation` and a test's
`authenticated`, one word being of one kind -- the second review's N3);
the written machine file is a type of its own (`project::ImageFile`), and
nothing reads the assembled machine from text.
**Superseded in part 2026-12-16** (owner, voice): client groups are removed -- atomos manages networks alone, segmentation is network-to-network, and a device's network comes from its 802.1X certificate or its port; `client_groups`, the firewall's, a route's and an allowance's, is a removed key, refused at its line. What waits, each for its
reason:

- **A pool encrypted where nothing is written** (finding 5, Q-337 f) waits
  for the vault that opens itself at boot (M8.4, M20.4): until then an
  encrypted pool is one nothing opens at boot, and a default that leaves a
  machine's data shut is weaker than refusing.
- **`vault.unlock` without a default** until the same: the TPM's way, the one
  regular way (Q-405), opens nothing at boot yet, so no way is safe to fill
  in (D2 rung 5). The default is the TPM's once M8.4 seals a vault to it.
- **A person's keys declared once, in the project** (finding 24) revisits a
  recorded rationale ("written where it is let in"): the owner's to decide.
- **`render --effective` and a JSON Schema for editors** (step 12 of the
  audit's plan) are tooling, not language: a block of their own.

### Rules

- **Acknowledging with a reason, everywhere (3.1).** Every setting that
  weakens security without a matching acknowledgement is a **hard build
  error**, not a warning: `enforce_integrity` off on a pool, NTS or DNSSEC
  off, `writable: true` on a container, a desktop's home without a pool, and
  every other in every module. Only with the reason does it build. Technical
  impossibilities stay hard errors and are never acknowledgeable.
- **Test output: one test, one step (3.2).** Under `atomos test` every test is
  a step of its own, as in a build: at the start how many tests there are,
  then a counter "X of Y", and each test's result shown **at once**, live, as
  it finishes. Possible because the claims are derived at build time and the
  number is known before the boot.
- **Test parallelism, sized by itself (3.3).** Parallel at the level of
  boots: variants, disturbances and a project's machines each need a boot of
  their own (measured: four at a time, 40 instead of 51 minutes, each test
  only 2 % slower). Replicas within one scenario only where the claims are
  shown independent — a port scan, a capture and disturbances need the whole
  machine. **atomos sizes the degree itself from free memory and cores.**
- **Expensive interventions are reported first (3.4).** Changes that cost
  noticeable speed, processor threads or function are put to the owner
  before they are built, not built and reported (from Q-267, in general).
- **One atomos version supports exactly one Debian version (3.5).**
  `BASE_IMAGE` (`crates/atomos-engine/src/bootstrap.rs`) points at
  `debian:trixie-slim`; the supported version is in one place and argued in a
  decision. Reading `VERSION_CODENAME` back (`build.rs`) becomes a **hard
  error** naming both versions. Point releases (13.1, 13.2) are no new
  version. A new Debian is a prepared port: a branch of its own, the whole
  suite green, every measurement taken again, then a new atomos stable.
  **And a build warning** as the supported Debian nears the end of its
  security support — pinning without an end date would be a silent trap.
  **Changed** (reconciliation R-52, 2026-12-20): no root starts from a Debian OCI image any more, so
  there is no `BASE_IMAGE`; the root is resolved from the lock list
  ([Q-400](../QUESTIONS.md#settled),
  [decision 0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md)),
  and the one Debian is [decision 0044](../decisions/0044-one-debian-trixie.md)'s.
  **Superseded 2026-12-23** ([decision 0300](../decisions/0300-the-exit-from-debian.md); the owner, voice, 02:06), effective
  at stage B5 of roadmap M24: one atomos line, one set of component
  versions, each from its project's official release, and a warning per
  component whose upstream support for its pinned series nears its end.

### Answers

- **Q-232** — `DynamicUser` is simply the default for an app that names no
  *(Apps are removed, [Q-314](../QUESTIONS.md#settled); what this says of
  `DynamicUser` and `libnss-systemd` holds for native services. Reconciliation
  R-52, 2026-12-20.)*
  account, **not** printed as a derived decision: no "user" object comes
  into being, and its point is confinement alone. An account can still be
  given by hand. **And `libnss-systemd` is shipped**, so that dynamic accounts
  are found by name — an app with database access then needs no fixed
  account either. A fixed account only for logins and for files two services
  share.
  *Amended 2026-12-25* (nativeservices, M3.22; CONTRIBUTING §12b, decision
  0094): a project's native service keeps what it writes in a dataset named
  by it, which outlasts its starts, and "a service that must own what it
  leaves runs as a service account of its own, made through the `account`
  module" (§12b) -- so every native service runs as an account of its own,
  named as the service, and `DynamicUser` stays the rule for units that
  keep nothing beyond a run. Confirmed by the coordinator, 2026-12-25 (the
  ruling on nativeservices' review, point 5): lasting state needs an
  account that owns it.
- **Q-233** — The flowtable is **not built** and removed entirely: an
  offloaded connection's packets pass the firewall's chains, limits, counters
  and logging stop seeing them, and TCP tracking is loosened. Equal security
  is not reachable in principle.
- **Q-234** — a: `dnssec-check-unsigned` **on**, dnsmasq's own default.
- **Q-235** — The long tier is **started by the agent itself**, which may use
  the whole machine. No timer at lowest priority.
  *Superseded* (reconciliation R-52, 2026-12-20): there is no long tier ([Q-326](../QUESTIONS.md#settled), decision 0059).
- **Q-236** — a: **AES-256-GCM-SIV**; `atomos vault check` converts old vaults.
  *2026-12-20:* the conversion of old vaults and `chacha20poly1305` with it
  removed under no compatibility before 1.0; an old vault is refused.
- **Q-237** — a: a new crate **`atomos-https`** (only `openssl` and `ureq`),
  with Debian's certificate list and no second built-in trust store. **And**:
  a list for the owner of **every place in the code that downloads anything**
  — file, source and check — explained in plain words.
- **Q-238** — Against the recommendation: **`tracing` stays.** No logger of
  our own, no `atomos-log`; this revises Q-205 so far. **And**: since the
  journal rule puts everything in the journal, the layer underneath writes
  **journal priorities correctly** — an error arrives there as an error, not
  as information (Caddy's case, Q-248). For clarity: `indicatif` and
  `console` are gone, the tar reader of our own is built, and the crate `tar`
  **stays as a dev-dependency** — the independent oracle the tests write
  archives with, as `mksquashfs`, `nft --check`, `systemd-analyze verify`,
  `gpgv`, `sqv` and real Jinja2 are.
  *2026-12-28:* `tracing` no longer stays (the owner, 2026-12-27,
  D-20261227-1953-2; roadmap M0.553): the build side says atomos-journal's
  entries through atomos's own events, and `tracing` leaves every member.
- **Q-239** — c: the breaking run runs **by default**, `--leave-out
  breaking` leaves it out.
- **Q-240** — a: no field. A tenth of the memory for what is thrown away;
  more goes to a pool subvolume.
- **Q-241** — a: services have `audio` only, documented as "can record
  too". In the browser — the kiosk and now Chromium — the policy decides, and
  there `microphone` and `camera` are apart.
- **Q-242** — c: **a pure client does not validate DNSSEC itself**, with no
  build warning for it. Only a machine responsible for networks must. The
  program planned for the purpose goes.
- **Q-243** — **Time is always encrypted.** The time server comes from a DHCP
  option or is named in the configuration as an atomos time server; **no
  NetworkManager script**. The public servers (PTB, Netnod) are the fallback,
  since a machine may not reach the internet. atomos never uses unencrypted
  NTP for itself.
- **Q-244** — a, extended: the builder takes the time securely over NTS at
  build time and writes it into the image as its **image date**; systemd
  never starts the clock before it (`clock-epoch`). Anything before the build
  is implausible. For the fallback chrony stays encrypted on the **very
  first** query and checks the certificate fully except its **dates**; after
  that everything is checked fully again.
- **Q-245** — Argon2's default drops to **128 MiB**; if decision 0001's floor
  does not allow it, 256 MiB. Old vaults keep their cost.
- **Q-246** — c: no choice "self-signed". The internal CA is exactly that,
  once for all sites.
- **Q-247** — *Superseded 2026-12-16: Caddy is retired; cert-manager is the ACME client (M5.3).* a: a field `acme: { email }`. The same address goes to Let's
  Encrypt and ZeroSSL; Caddy makes the ZeroSSL account itself.
- **Q-248** — *Superseded 2026-12-16: Caddy is retired; cert-manager renews (M5.3).* **No watcher of our own.** Renewing is Caddy's job, and Caddy
  must log it properly (the journal priorities of Q-238). Evaluating all
  events and logs — the new hardware topics too — is later a central tool's,
  which atomos does not model yet.
- **Q-249** — **`testssl.sh` goes.** Instead **a TLS checker of our own in
  Rust over OpenSSL**: TLS 1.3 works, everything older is refused, only modern
  and safe ciphers, the certificate matches name, chain and lifetime, HSTS is
  set. What counts as safe is deliberately narrow in atomos — think through
  exactly what is checked. **No crate of its own**: the TLS basics belong in
  `atomos-https`, the check in the test daemon. The checker is used for
  **every** encrypted connection, not only web sites — which also ends the
  exception list for the shipped keys.
- **Q-250** — a **plus**: root gets either a generated key (`keys:
  generate`) **or** a public key of the operator's own. Both in the SSH
  block.
- **Q-251** — c: always a device of the test's own in the test image, and
  `--peer` to borrow a real device's file.
- **Q-252** — a: **the ninth §15 exception**: an app's build command runs
  through a shell **in the sandbox**, from the build image and never the
  host's, with the internet; only the artifact leaves; command, output and
  commit are in the build log.
  *Withdrawn* (reconciliation R-52, 2026-12-20): with the apps module ([Q-314](../QUESTIONS.md#settled)); §15's tenth place is withdrawn.
- **Q-253** — a: every field of an app flat at one level (`name`, `source`
  with git/ref/key or path, `preset`, `runtime`, `build`, `test`,
  `artifact`, `start`, `port` or `listen: socket`, `reachable_from` …),
  fitted to the rulebook.
  *Superseded* (reconciliation R-52, 2026-12-20): with the apps module ([Q-314](../QUESTIONS.md#settled)).
- **Q-254** — a **plus a test kind `http`**. The kind as the key, its target
  as the value, its own fields beside; `not` turns any kind round, `timeout`
  ten seconds by default, `from` names the network. **And**: give the operator
  very many ready kinds with very many options, so that as much as possible
  is said **without** `command` — which stays important as the way out.
- **Q-255** — b: a route without ports carries echo too, and the machine
  answers echo on the networks it **serves**, rate-limited per client and
  **never** on a public network. Whether a network is public is in the
  configuration and never guessed.
- **Q-256** — a: the bound beside the kind, its direction the kind's own
  (`memory: 256MiB` means at least, `latency: tcp/22` with `within: 5ms` at
  most), `not` turns it round.
- **Q-257** — *Superseded 2026-12-16: the native PostgreSQL module is removed; PostgreSQL runs only through CloudNativePG in k3s (Q-362, M5.9).* a and d: `postgres: { databases }`, the apps naming their
  databases; atomos's own systemd unit with Debian's programs, the
  configuration in the image, everything in the journal. **And**: the **major
  version upgrade** (17 to 18, say) is atomos's to solve cleanly —
  `pg_upgrade`, a btrfs snapshot before, a rollback on failure — with a test
  in `atomos test` (see [data that outlives versions](#data-that-outlives-versions)).
- **Q-258** — *Superseded 2026-12-16: the native PostgreSQL module is removed; PostgreSQL runs only through CloudNativePG in k3s (Q-362, M5.9).* a: Debian's packages as shipped; the ballast (LLVM, Perl, some
  93 MB of image) accepted and documented. **No external PostgreSQL
  archive.** The JIT is **always off** and expressly **not** a field — it
  would weaken W^X. **Exposed as fields**, since they really differ between
  machines: the memory share (by default computed by atomos), the maximum
  connections, the statement timeout, the threshold for logging slow
  statements.
- **Q-259** — b: a fixed id range per container, derived from its name, the
  files written to match at build time. Podman stays.
  *Superseded* (reconciliation R-52, 2026-12-20): Q-259 to Q-262 went with the container runtime they
  were about ([Q-314](../QUESTIONS.md#settled), decision 0047, M1.6).
- **Q-260** — a: the tag asked at every build, the result kept by digest, the
  digest in the build log. Who wants exactly one image writes it by digest.
- **Q-261** — a: read-only by default, tmpfs on `/tmp`, `/run` and
  `/var/tmp`. `writable: true` is acknowledgeable by rule 3.1, with a reason.
- **Q-262** — a: the id the image says it runs as; atomos makes an account of
  that name without a shell at build time, no ident map. **And**: containers
  **and** apps always prefer the socket; network access to PostgreSQL is
  turned on only where really needed.
- **Q-263** — a: a machine that serves networks needs the vault; without it,
  refused. **NTS is always offered first and propagated.** **And** beside it
  an ordinary NTP server as the **fallback** for devices that cannot speak
  NTS. atomos machines themselves use NTS alone.
- **Q-264** — *Superseded 2026-12-16 for PostgreSQL: the native module is removed; PostgreSQL runs only through CloudNativePG in k3s (Q-362, M5.9). The general rule stands.* a, but **certificate only, no password**: PostgreSQL's method
  `cert`, issued by the internal CA from the vault (`atomos vault postgres`).
  **The general rule**: what goes over the network goes encrypted and with a
  certificate only. Without a client entry PostgreSQL listens on no network.
  *Changed* (M0.129 fix round 1, the review's pair 4, 2026-12-25): for the
  database's outside access this answer of 2026-10-25 is superseded by
  [Q-581](../QUESTIONS.md#settled) (the owner, voice, 2026-12-18 night) and
  roadmap M5.106 as the owner amended it 2026-12-21 (about 02:20), his
  later word: an outside system uses a client certificate by default, and
  SCRAM inside TLS through the pooler only with an acknowledgement. That
  acknowledged SCRAM is the general rule's one exception; the general rule
  stands for every other service.
- **Q-265** — c: the writable layer, every pool **and each bounded service
  area on its own**, to prove a full service does not disturb the others —
  in the nightly run if need be.
- **Q-266** — b and c **combined, as one solution, an hour at most**:
  shortened periods in the test image on accelerated virtual time (QEMU
  `icount`). In an hour about a day and a half passes inside, and every
  mechanism runs dozens of times — over thirty certificate renewals, many
  log rotations and timer runs, all on real, consistent clocks. A
  **developer's test** in the nightly tier, not the end user's. Look for
  more speed.
  *Changed* (reconciliation R-52, 2026-12-20): there is no nightly tier ([Q-326](../QUESTIONS.md#settled));
  the long run is planned ([the long run](the-long-run.md)) for the stage
  that runs it.
- **Q-267** — **Only `ia32_emulation=0`.** Not `pti=on`, not `nosmt`, not
  `oops_limit`/`warn_limit`/`panic=10`: they cost speed, threads or stability
  for good, and atomos does not intervene that deeply. Rule 3.4 follows.
- **Q-268** — b: resolvers no network reaches are refused as a contradiction,
  with a build error and its reason. A machine with no way out serves its
  networks **without** a `dns` block: its own names — the machine, its
  services, the devices DHCP knows — answered, every external name refused
  **at once**, without waiting. **And** a fixed **offline variant** in
  `atomos test` that checks exactly that, and that can be simulated well.
- **Q-269** — **No fixed time limits**, no comment beside the test. Run times
  are collected **per measuring machine as statistics**, better the more
  often it tests; a mathematically sound, robust method that fits the data —
  some tests hang on hardware or the internet. **Real outliers fail the
  run.**

### Health and long operation

**Built in part, changed** (reconciliation R-52, 2026-12-20): SMART, the hardware watchdog and temperatures and fans are built ([`health`](../modules/health.md), roadmap M7.3, M7.16); memory errors are counted by `atomos-memory-errors`, not rasdaemon ([Q-294](../QUESTIONS.md#settled), [`health`](../modules/health.md)); the btrfs items went with decision 0054 (above). **Amended 2026-12-24** (hardwarewatch, roadmap M7.16; the owner, 2026-12-23 07:20, every makeshift goes): the temperatures, the fans and the memory's errors are watched by `atomos-node-health`, a program of atomos's in Rust, in place of the two shell units `atomos-sensors` and `atomos-memory-errors`; still not rasdaemon.

**Changed 2026-12-16** (owner, voice; [Q-507](../QUESTIONS.md#settled)): the pools are ZFS (decision 0054), and atomos maintains them itself -- scrub by class and size in windows, a trim policy, health watched (roadmap M19.22); the btrfs items below went with decision 0054.

So far nothing; the schema's page even calls a scrub the user's business.
**That turns round**: the system looks after itself, with a default that
could in principle run forever while integrity, function, authenticity,
security and stability of every part stay assured, and **hardware faults
are caught early**. Built in, each with claims and tests, everything into the
journal:

1. **btrfs scrub** monthly, and the device error counters watched — more
   important for atomos than SMART, since it finds silent corruption.
2. **SMART** through `smartd` with regular self-tests — real disks only, not
   in virtual machines.
3. **rasdaemon**: memory and processor hardware errors (EDAC, MCE) reported
   early.
4. **A hardware watchdog** resets a hung machine.
5. **Temperature and fans** through the kernel's sensors.
6. An occasional **light btrfs balance**, so btrfs does not report a full
   disk with space still free.

**Not** built: defragmentation — it breaks the sharing between snapshots, so
the backup snapshots would suddenly need twice the space, and on SSDs it buys
nothing. **No fstrim timer of our own**: a **fixed test** in `atomos test`
that the kernel really has trim active on SSDs, not a service on the running
system. And: propose what else long unattended operation lacks.

### Backup

> **Superseded 2026-12-14** by [Q-454](../QUESTIONS.md#settled): restic is
> dropped; backups are ZFS raw sends pulled by a hub that holds no key
> ([decision 0058](../decisions/0058-the-backup-role.md), roadmap M10.24).
> What follows is the answer of round 15, kept as history.

**`restic` from Debian 13.** No own build, no Borg, no btrfs send outward:
restic needs nothing on the other side but SFTP, encrypts, deduplicates,
resumes after an interruption and restores single files. An own build's
dangers are in pruning, locking and interrupted uploads, where restic and
Borg had their data-loss bugs despite many years; in 2025 two papers broke
the secret chunker parameters of several tools, which restic has fixed.

- **A read-only btrfs snapshot**, and restic backs up **from the snapshot**.
  **Nothing is stopped**; the system runs on.
- **PostgreSQL runs on undisturbed.** The snapshot is like the state after a
  power cut; PostgreSQL replays its write-ahead log at start. **No
  `pg_dump`.** The condition — data, `pg_wal` and every tablespace in one
  subvolume — **is checked at build time**, and the build fails otherwise.
  Before, a short `CHECKPOINT`, which blocks nothing.
- **Targets, generalised**: **any SFTP target** is the default, and **a
  second atomos machine** as target through `restic-rest-server
  --append-only` behind Caddy on 443, no port of its own.
- **Certificates only**: HTTPS with a client certificate, SFTP with an SSH
  key or SSH certificate. No password anywhere; every key from the vault.
- The interval per pool, or once for all pools.
- **Pruning and forgetting old backups run apart** from backing up, with
  credentials of their own — never from the host that backs up. Each run
  logs the repository's size and number of snapshots, and an unexpected
  shrink raises the alarm.
- **Restoring**: restic restores files, **not** the subvolume structure;
  atomos rebuilds the pool layout declaratively from the configuration. This
  is tested too.
- **The test**: `atomos test` plays a backup through **completely**, with a
  simulated SSH target in the test world, including a real restore. A test of
  the suite, **not** something that runs after every backup in operation —
  there, data is fetched with restic when needed.

### Updating and reconfiguring the running system

**Superseded** (reconciliation R-52, 2026-12-20): the premise -- a root in memory and a live medium -- is gone. The system runs from A/B partitions held by dm-verity ([Q-403](../QUESTIONS.md#settled)), there is no network boot ([Q-404](../QUESTIONS.md#settled)), and installing, refreshing and reconfiguring are atomos Setup's, a profile of every image's UKI (roadmap M8.24; Q-370 amended 2026-12-18).

The installer's plan knows three jobs: install, update (every binding kept)
and reconfigure (only when asked). **Both update and reconfigure must also
work on the running system against itself**, interactively and without
questions. The architecture carries it: the root is a squashfs in memory, so
the machine does not need its disk while it runs and can rewrite its own ESP.
**The hard line**: whatever takes effect only at the next boot — networks to
ports, say — may be reconfigured on the running system. For **disks and
pools** the installer stops with a clear message that the live medium must be
booted.

### The desktop

**Superseded 2026-12-18** (owner, voice, the night of 2026-12-18; reconciliation R-47 (a) and R-52, 2026-12-20): there is no minimal GNOME. The owner decided the atomos Desktop, everything in Rust: a port of GNOME's apps and shell, the same layout and feel improved, on Smithay taken into the project as atomos's own trimmed compositor, with GDM rebuilt in Rust as a small privileged login daemon and an unprivileged GTK4 greeter; and **no interim GNOME** -- 1.0 ships together with atomos's own desktop (roadmap M22, M12.1; decisions 0103 and 0104). So the package list below -- gnome-shell, gnome-session, gdm3, Mutter's X libraries and the rest -- and its measurement are void; Wayland alone, with no Xorg or X11 support in 1.0, stands, and Q-301's Xwayland lapses with it (owner, 2026-12-18 ~19:15, DQ-10). Kept as they were decided and still holding: PipeWire, which the owner kept on 2026-12-18 with the desktop's list; printing (below); the traps of a read-only root and a volatile home, which the atomos Desktop meets the same way; and leaving out avahi (Q-574).

**Changed in part 2026-12-16** (owner, voice; [Q-483](../QUESTIONS.md#settled)): with atomos Identity, people log in through Identity, and `users:` holds only accounts that are not persons; without it, local persons are created with e-mail, key and name.

A new module: **a minimal GNOME, Wayland only** — GNOME 48 from Debian 13.
**It starts with a measurement, not code**: the package list built, its
installed size, the squashfs size, the UKI's size against the 4 GiB limit,
memory idle and under load. The owner's research expects 1.5–2.2 GB installed
and 500–730 MB as squashfs; the unpacked cache comes on top in operation —
confirm or refute with real numbers, and say how much memory a desktop
machine needs.

- **The promise: no X server, no Xwayland, no X11 session.** Some X libraries
  stay, as GDM depends on them hard and GTK and Mutter are built with them in
  Debian — accepted, and worded exactly so.
- `gnome-core` is unusable (it pulls cups, evolution-data-server,
  gnome-keyring, gnome-software, orca, gnome-user-docs, gnome-maps and more):
  a hand-picked list with `--no-install-recommends`.
- **Applications**: gnome-shell, gnome-session, gdm3, gnome-control-center,
  gnome-console (not gnome-terminal), nautilus, gnome-text-editor (not
  gedit), **papers** (not Evince), **loupe** (not Eye of GNOME), **showtime**
  (not Totem), gnome-calculator, simple-scan, baobab, gnome-disk-utility,
  gnome-system-monitor, gnome-clocks, fonts.
- **Struck**: gnome-sound-recorder (Debian 13's is a 2022 beta, unmaintained).
- **Left out**: evolution-data-server (costs only the calendar's agenda in
  the top bar), avahi, **gnome-keyring** (the vault provides
  NetworkManager's secrets system-wide), gnome-remote-desktop,
  gnome-user-share, rygel, the indexer `tracker-miners` (the library
  `tinysparql` stays; Nautilus needs it), gnome-initial-setup, gnome-tour,
  locales-all, gnome-user-docs.
- **Kept**: PipeWire (a hard dependency of gnome-shell; no sound without it)
  and **printing** (below).
- **Login**: GDM; **autologin an option**. Local users come from `users:`;
  central user management is planned for later and is not atomos's.
- **A home without a pool** is empty after every restart: an error that must
  be acknowledged by rule 3.1. Whoever keeps files puts the home on a pool
  subvolume.
- **Traps of a read-only root and a volatile home**: dconf defaults as a
  system database and a gschema override **at build time**;
  `/var/lib/gdm3`, `/var/lib/AccountsService`, `/var/lib/systemd`,
  `/var/lib/dbus`, `/var/log`, `/var/tmp` and `/etc/machine-id` writable; the
  Mesa shader cache bounded; `fc-cache`, `gdk-pixbuf-query-loaders`,
  `gio-querymodules` and `glib-compile-schemas` at build time.
- **Mesa** is the biggest saving: drivers for hardware the machine does not
  have can go; `libllvm` alone is some 150 MB.
- Hardware, drivers and the interplay of every part tested and optimised in
  full. The owner built something similar before: look for "TSSH" in the
  home directory.
- To look at: `gnome-kiosk 48.0-1` in Debian 13, a mutter-based kiosk
  compositor — possibly a better base for the kiosk module; an opinion for
  the owner.

### Printing

**Changed 2026-12-16** (owner, voice; [Q-487](../QUESTIONS.md#settled)): the print service stays configuration; a printer is a runtime device of the device directory, named in the YAML only where the print service refers to it.

**Superseded 2026-12-16** (owner, voice): Caddy is retired, and the print service is atomos's own (Q-366, M12.2).

**Changed 2026-12-23** ([decision 0300](../decisions/0300-the-exit-from-debian.md); the owner, voice, 02:29: CUPS removed from
the base): no CUPS client library on the desktop either. The plan: a print
dialog reaches atomos's print service through the CPDB interface and GTK's
`cpdb` backend, without libcups (roadmap M24.26); the service itself is
Q-366's.

**Amended 2026-12-23** (owner, voice, 02:29: no CUPS on the GTK-4-only base; [decision 0249](../decisions/0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md) amended): the client below is no longer "the CUPS client library": a machine prints through its own print service, `atomos-printd`, whose one local socket speaks IPP; the machine's dialogs reach it through a CPDB backend (05-printdialogs, M24.26), and libcups exists only inside a person's dev environment, where the service's socket is bound at libcups's path. Onward the service speaks IPPS alone, to a printer of the device directory by the key confirmed for it (Q-487).

A new module in two parts. **The client**: no print service of its own —
the CUPS client library and one line naming the server, which by the
principle of the project it does not even need where the project has
exactly one print server. **The server**: an atomos module of its own,
locally behind Caddy, **reachable over HTTPS/IPPS only**, **no web
interface**, login by client certificate at Caddy. **Network printers only**,
drivers on the server alone, IPP Everywhere the default; no large driver
packages on the client. Fully configurable: printers (name, address,
driver); defaults (paper size, duplex, colour or greyscale, quality);
printer classes (several printers as one queue, load spread); access (which
networks or certificates reach which queue); quotas (page limits per
period); error behaviour (retry, abort, stop the printer); job history (how
long finished jobs are kept); the default printer. Which printer serves
which network is atomos's to decide — as simply as possible, ideally
derived rather than written.

### Chromium

**Changed 2026-12-23** ([decision 0300](../decisions/0300-the-exit-from-debian.md); the owner, voice, 02:06, 02:29): Chromium
is the one browser and the one foreign desktop program an image carries,
**built by atomos from Google's Stable release**, unpatched, against
atomos's base (roadmap M24.24): no CUPS, no Kerberos, no X11, GTK 4 rather
than GTK 3, NTLM turned off by policy as it has no build switch, its own
BoringSSL as the named exception of CONTRIBUTING §4. "Chromium from Debian"
and Debian's wrapper configuration below give way to atomos's build and its
launcher; whose key Safe Browsing uses is the module's question (M12.3).

*Amended 2026-12-24* (transitionrecords; D-20261224-0138-4, D-20261224-0147):
Chromium is built with the toolchain its project fetches, ready-made, and
keeps its bundled libraries, the named exception to one library once; one
build, H.264 and AAC in it, under the one consent (the section on it,
below). The paragraphs below on Chromium from Debian and its wrapper
configuration are history.

**Amended 2026-12-24** (the owner's orders D-20261224-0120-5 and
D-20261224-0138-2 of 01:20 and 01:38; their table is the design of
[decision 0316](../decisions/0316-a-person-s-credentials.md), accepted,
point 10 and its table "Chromium's table"): every policy of the shipped Chromium is settable
through the module, typed and checked against that version's schema, and
Chromium is set only through its managed policy file, never by changed code.
**"A policy file of the operator's own, which then overrides everything"
gives way** to the module's typed policies: a project cannot switch the
password protection off nor force an extension that reads passwords; the
keys of 0316's table are refused (its row of project roots without name
constraints only if the owner answers the study's question 3 "yes", not
yet answered), a forced extension is only a CRX file in the project whose
manifest the build reads, never a Web Store id, every other weakening is
acknowledged, the
start arguments are atomos's own, and each new Chromium version's policies
are classified before its build passes. **Trap (2) gives way** to the Safe
Storage key from the person's store, an owner item of Chromium's app unit
given to no other program (roadmap M22.275).

A new module: Chromium from Debian is the default browser, **with a warning
where no desktop is installed**. Configured by a few fields **or** by a
policy file of the operator's own, which then overrides everything; the
language and the like follow the system. The fields: home page and pages
opened at start; extensions, as a Web Store id or a file of the operator's;
fixed bookmarks; allowed and blocked addresses; the default search engine;
downloads allowed or blocked, with a target folder.

- **The address lists use the kiosk's own allow/deny format** (Q-193),
  translated for Chromium — no second format. Chromium lets **allowing** win
  a tie, atomos lets **denying** win: the translation writes it out.
  Chromium's `*` does **not** cover `chrome://`, and a list holds 1500
  entries at most.
- **Fixed security defaults** under `/etc/chromium/policies/managed/`,
  overridable only by the operator's own file: no sign-in and no sync, no
  password manager and no autofill, no telemetry and no variations seeds,
  Safe Browsing at the standard level (not "Enhanced", which sends visited
  addresses to Google), warnings that cannot be clicked away, HTTPS only, a
  minimum TLS version, developer tools and remote debugging off, site
  isolation pinned, extensions forbidden by default with an allow list, every
  sensitive permission blocked (location, notifications, sensors, serial,
  Bluetooth, USB, file system access, clipboard, window management, local
  fonts, pop-ups), third-party cookies blocked, incognito off, DNS over HTTPS
  off (the system has its resolver), no prefetch, WebRTC without leaking LAN
  addresses, the disk cache capped.
  *Amended 2026-12-28* (the block privacykeys, roadmap M22.237; the owner,
  2026-12-22 ~22:29 and ~22:31, D-20261222-2229 and D-20261222-2231): on a
  machine with persons no fixed default and no policy file of the
  operator's sets or presupposes a person's camera, microphone, location
  or screen -- Chromium's policies for them, `VideoCaptureAllowed`,
  `AudioCaptureAllowed`, `ScreenCaptureAllowed` and
  `DefaultGeolocationSetting` and the per-site lists beside them among
  them, are the person's: Chromium asks the permission service as every
  app does, and a site at Chromium's own prompt. "Every sensitive
  permission blocked" above holds for the rest of its list, the location
  taken out of it, and a policy file that sets one of them is to be
  refused at build, saying why, by the browser module that reads the
  operator's file (not built; raised for its brief, chromium1). A kiosk
  with no login, a machine without a person, keeps its blocks as the
  project's declaration.
- **Four traps**: (1) **the sandbox** — its first layer uses unprivileged user
  namespaces; where those are closed Chromium falls back to
  `/usr/lib/chromium/chrome-sandbox`, which must be **setuid root** in the
  image, or Chromium starts without a sandbox or not at all — checked,
  claimed and tested; (2) **no gnome-keyring** — `--password-store=basic`
  through Debian's wrapper configuration; (3) **the cache on tmpfs** —
  Chromium sizes it by free space, the tmpfs's size, up to 320 MiB in
  memory: capped; (4) **the default browser on a read-only root** —
  `xdg-settings` writes the home alone; the system-wide MIME association
  under `/etc/xdg` and `update-alternatives`, both at build time.
- `/dev/shm` at least 1 GiB. Safe Browsing needs Debian's API key in the
  image — check it is there. Wayland set **hard**, so that a missing Wayland
  shows instead of falling back to XWayland silently. Manifest V2 is gone in
  2026; DNS filtering is the sturdier filter anyway.
- **A question to the owner before it is built**: switching off
  JavaScript's JIT removes most renderer attack chains — the W^X argument
  that forbade PostgreSQL's JIT — but costs browsing speed. Measured, and
  put with numbers.

### The build service, updates and PXE

**Superseded 2026-12-16** (owner, voice; [Q-471, Q-472](../QUESTIONS.md#settled)): the Management Server is the one building machine where it exists -- it builds, tests and rolls out the administrator-signed version, signing with its own TPM-born key under a scoped delegation; without one the administrator's computer builds and pushes each image, or the installer stick updates keeping data, and there are no automatic security updates (roadmap M9.2, M9.23-M9.36).

**Two roles.** One machine **builds**, tests, signs and publishes; only it
carries the tool chain. Every other machine is a **client** and loads the
finished image. A machine rebuilding itself stays possible, as an explicit
option. **The build service works on a whole project**: everything or chosen
machines; whether the **build service's own machine** is among them, so that
a server running it updates its own image too; at what time it happens. Since
a single machine is a project, the own image is always found. Each run:
build, **always test**, only then roll out or publish, and restart at the
set time.

- **No second signature**: the UKI is signed with the own Secure Boot keys,
  and a tampered image does not boot. HTTPS and a checksum for the transport,
  so a broken download is caught before it is booted.
- **"Breaking" is detected by itself**: an update is unproblematic where
  every binding the machine's settings file holds still meets the new
  image's requirements and **no new binding** is needed — no new network
  needing a port, no new pool or subvolume, no new vault secret, no changed
  partitioning. Then it is installed by itself and there at the next
  restart, without the user noticing. Otherwise it is reported only. **The
  result of this check is part of the update artifact**, so the client
  decides without building.
- **PXE without a server of its own**: dnsmasq does discovery and the DHCP
  options; the image comes by **UEFI HTTP boot through Caddy** — faster than
  TFTP, no new protocol. Secure Boot again is the security: a foreign image
  on the network would not start. **Dropped 2026-12-13** (Q-404): no network
  boot at all, [decision 0063](../decisions/0063-one-machine-type.md).

### Data that outlives versions

**And** (reconciliation R-52, 2026-12-20): of the cases to search, the proxy's certificate store and the container runtime's store are gone with their components ([Q-314](../QUESTIONS.md#settled), M1.6).

**Changed 2026-12-16** (owner, voice; [Q-506](../QUESTIONS.md#settled)): the mechanism is designed -- barriers in the signed manifest and followed by the device, stepping stones the earlier builds re-signed, user data converted after the boot is blessed, platform state checkpointed at the trial start -- and is built before 1.0 for third-party state; atomos's own formats wait for 1.0 (Q-452; roadmap M9.47, M16.1-M16.4).

Everything of the user's data on pools must **survive atomos versions and
Debian versions**, always adapted cleanly to the software of the day. A
general problem, not a detail: designed with care and tested in every
conceivable behaviour. The first case was PostgreSQL's major upgrade
(Q-257), which CloudNativePG's own upgrade takes over since the native
module's removal (2026-12-16, Q-362, M5.9). The others are searched for — data formats on pools, Caddy's
certificate store, Podman's store, the vault, the journal — and solved by
one pattern: a snapshot before, the conversion, a rollback on failure, and a
test that plays exactly that through.

### One consent for everything proprietary (2026-12-18)

**Built** (reconciliation R-52, 2026-12-20): the consent itself, refused missing, landed 2026-12-20 (roadmap M3.76, waiting for stage 3); the codecs where nothing chooses them yet are M3.77.

The owner, Q-521 ([decision 0118](../decisions/0118-one-consent-for-everything-proprietary.md)):
**every project file states one consent for everything proprietary**,
`proprietary: true` or `false`. Missing, `validate` refuses it; `atomos
init` asks and explains. It covers codecs under patent pools (H.264, HEVC,
AAC and the like), non-free firmware (Wi-Fi, Bluetooth, GPU, audio) and
processor microcode. **`false` is an acknowledged weakening** with a
concrete warning -- no H.264 or HEVC, most Wi-Fi and GPU acceleration
missing, no microcode security fixes. NVIDIA's own driver stays out either
way (Q-072). This amends Q-068, which installed microcode and firmware
unasked. On 2026-12-20 the owner gave the test laptop's project `true`,
and had `false` enforce the codecs as well: a named list of source packages
whose packages carry them, refused by the same guard as Debian's non-free
components -- with what `false` cannot take out, Mesa's Vulkan Video
decoders, said in the warning's own words.

*Amended 2026-12-24* (transitionrecords; the owner, typed, 2026-12-24 01:47,
D-20261224-0147: Chromium is built once, with H.264 and AAC, and counts as
proprietary under the one existing switch; without that consent there is
no Chromium and atomos reports an error): Chromium is one build; under
`false` there is no Chromium, and `validate` refuses a configuration that asks for it, naming
the switch (this replaces D-20261223-0550's build with and one without).
Every other component is one build too (D-20261223-0852-2); whether Mesa's
and the Intel media driver's video codecs follow Chromium's way is the
owner's open question.

*Superseded 2026-12-29* (closedparts, roadmap M3.356; the owner,
D-20261229-1147-10): there is no consent any more. Every image carries the
proprietary parts its hardware needs -- microcode, firmware, codecs under
patent pools -- and building it agrees to their terms, which [what is not
free in an image](../../manual/src/concepts/what-is-not-free.md) names and
`atomos build` says in one line. The field `proprietary` is a removed key,
`proprietary-left-out` is raised no more, `init` asks nothing, and the
guard is gone. Only what its maker allows to be passed on is carried;
NVIDIA's own driver stays out.

### Image contents, decided 2026-12-20

The owner asked for every removal from an image to be listed and decided
item by item, never at random; the inventory is the coordination's
`research/image-removals.md`, with each place in the code
([Q-519](../QUESTIONS.md#settled)).

**Built** (M15.57): every package's translations on every image (Q-055
amended); OpenZFS's package shipping everything OpenZFS has but the Python
diagnostics, as the owner said -- the unsigned copies of the modules and
the initramfs hooks left out besides, as facts already decided imply
(signed modules; `INITRD=No`), and the PAM module's profile, as the
coordinator's detail, since the build's `pam-auth-update` would put it
into every login's stack
([zfs](../modules/zfs.md#what-it-ships-and-what-it-leaves-out)); the
blocked kernel modules not shipped, proven at the build to break no module
that stays ([kernel](../modules/kernel.md#no-module-that-is-blocked-and-none-that-needs-one));
`chromium-l10n` on every kiosk; the fontconfig log's link held by an oracle.

**Accepted as they are**: the build's leftovers (`/etc/passwd-` and its
siblings), the caches of `ldconfig`, `man` and debconf, machine-unique keys
and identities; Debian's initramfs never generated; the build machine's
SELinux and IMA attributes dropped; OpenZFS's debugging information
stripped; `Recommends` never installed, every module naming what it needs.

**Left, each to be decided with the owner**, from the inventory's "Open for
the owner": the `/vmlinuz*` and `/initrd.img*` links taken with the kernel,
`random-seed` and `credential.secret`, and -- as each bears on a desktop --
the units of plain packages left disabled (Q-398) and no package tooling
(Q-402).

### The PPPoE experience, a direction (2026-12-20)

The owner, voice, 2026-12-20 ~19:20, who called it very, very important ([Q-588](../QUESTIONS.md#settled)): **manage the provider's forced disconnect** -- compute the best moment, move it by reconnecting early, make it so short that nothing is noticed, and handle everything around it cleanly -- and **improve and stabilise the whole PPPoE experience**. A direction, not yet a design: the research `pppoe-experience.md` began the same evening, and its rows go into roadmap M21.9 and M21.26 when it lands -- no row before then. One consequence is fixed now: the PPPoE client's core (the pppclient block, M21.9) must allow a fast reconnect.

### Struck

- **Raspberry Pi and generic arm64**: atomos stays x86_64. The Pi does not
  boot through UEFI, the community firmware is discontinued for the Pi 5 and
  has no Ethernet there, Secure Boot and the UKI path exclude each other on
  it, and QEMU emulates the Pi 4 without a network.
- **The flowtable** (Q-233), **testssl.sh** (Q-249), **a logger of our own**
  (Q-238), **a watcher of Let's Encrypt's certificates** (Q-248),
  **`atomos-resolver` for DNSSEC on clients** (Q-242).
- The base image keeps coming from the registry as it is. That the Debian
  keyring every package is checked against comes from that image, and so the
  root of trust is the registry, **is a deliberate decision**, recorded as a
  decision record so that nobody later thinks it overlooked.
  **Superseded 2026-12-13** (reconciliation R-52, 2026-12-20): no root starts from a Debian OCI image;
  Debian's signed archive is the one supply chain
  ([Q-400](../QUESTIONS.md#settled), decision 0055).

### Research to check

**Struck in part** (reconciliation R-52, 2026-12-20): the backup research's restic checks are moot -- restic is dropped ([Q-454](../QUESTIONS.md#settled)); the desktop's GNOME package checks are moot with no interim GNOME (below, the desktop).

The research on GNOME, the backup and Chromium is **the starting point, not
the result**: checked **empirically with real commands** on a real Debian —
`apt-cache policy` for every named package (in trixie, which version);
`apt-get install -s --no-install-recommends <list>` for the full closure and
the real installed size; whether anything of the desktop list pulls
`xwayland`; `apt-cache policy restic restic-rest-server` and a real restic
run against a local SFTP server in the test world, with measured dedup ratio,
run time and restore time; `chrome://policy` in the built image, every set
policy showing "OK". And the owner is told where the research was wrong.

### Standing orders

- **Testing at every level** — unit, integration, system and simulation
  tests of the project itself, the derived claims, the shipped tests and the
  operator's own. **Every new module at the level of the existing ones**:
  module contract, oracle, golden files, claims with counter-check and
  breaker, fault injection, VM scenario, documentation page. Look for bugs
  and for speed. The goal stays a fully unit-testable operating system
  image.
- **Modules use and call each other more.**
- **Caching**: every step cached globally. New: a two-stage check — cheap as
  today, a hit at once while Debian's index is unchanged; where it changed,
  the resolved package list compared, and the same packages are a hit all
  the same. And a step that ran anew and gave a byte-identical result does
  **not** make the steps after it run again. Whether to cache per target as
  well is atomos's decision.
- **Speed** of our software and of the built system: safe, fast and stable
  defaults, only with what Debian brings — nothing from obscure sources —
  each change named to the owner.
  *Amended 2026-12-23* ([decision 0300](../decisions/0300-the-exit-from-debian.md); the owner, voice, 02:06, 04:01): only from
  each project's official release, unpatched, or a finished binary where it
  is really well kept; nothing from obscure sources. What atomos builds in
  is optimised for atomos's use: one common build profile, each departure
  measured (roadmap M24.55).
- **Cleanup** every iteration: old code, leftovers, what architecture solves
  better; look for everything that can go or become simpler.
- **Documentation** kept current throughout. `openpgp/mod.rs`'s head comment
  still calls its cryptography `ring`'s, which is declared nowhere any more —
  checked and corrected, and the like looked for.
- **The status page** kept current: progress, forecast, open topics.
- **`target/`** never above 200 GB again.
- **Quality**: excellent, clean architecture, code without faults; old code
  held to the same standard as new.

## High availability in the application -- answered 2026-12-18 and 2026-12-20

The owner, in writing on 2026-12-18 about 18:00 and 18:05, and by voice in
the night of 2026-12-20 (F1 to F11 of the high-availability research, the
last answer winning): Ceph is dropped and high availability lies in the
application; every piece of durable data belongs to one class, copied one
way; atomos's own virtual machines are stateless instances, treated like
pods; and a workload keeps durable state only in a platform service or an
acknowledged volume. Classical fencing is removed. On 2026-12-26 the owner
took back the automatic failover of what does not replicate itself, inside
a site and between sites: a planned power-off moves it, a restart does not,
after a failure it stands still until a person decides (D-20261226-1644,
-1658, -1658-2). Two servers at one site are two
single-server clusters (the coordinator, 2026-12-22, D-20261222-2056-5).

**Recorded:** [decision 0376](../decisions/0376-high-availability-in-the-application-one-replication-path-per-data-class.md)
(the model and its data classes),
[decision 0377](../decisions/0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md)
(the VM sets, superseding decision 0079),
[decision 0378](../decisions/0378-a-workload-keeps-durable-state-only-in-a-platform-service-or-an-acknowledged-volume.md)
(the runtime-data rule), [decision 0127](../decisions/0127-volumes-replicated-by-atomos.md)
(the replication of class C and its planned move) and
[decision 0081](../decisions/0081-the-site-switch-by-majority.md) as amended
2026-12-25 (Ceph struck; every site a k3s of its own, D-20261225-0425; Q-610's small third site; the
stores' standing by the majority, applications at another site by command,
D-20261226-1658-2). **Built:**
the replication's decisions (`atomos-replication`) and the manual's pages.
**Left:** everything that waits for k3s -- the roadmap rows these records
name (M5.12, M5.30, M5.115 to M5.120, M11.2, M11.4, M11.6, M11.18 to
M11.20, M19.29).

**Amended 2026-12-30** (moveremoval; the owner's D-20261227-1930, which
replaces D-20261226-1658-2 where a majority remains, and D-20261227-2253,
which answers the site concept's section 4 with (B)): between sites,
wherever a majority of the sites remains, the stores' writer and every
workload of the project whose data are in atomos's PostgreSQL or S3 move
to the majority by themselves; a workload on ordinary storage, and every
site's own workload, starts elsewhere only after one administrator
declares its site out of service; where no majority remains, one
administrator's declaration, after which what replicates itself heals by
itself (Q-361, Q-440, Q-441, Q-610, amended 2026-12-30). Inside a site
nothing on ordinary storage starts elsewhere by itself after an unplanned
failure; a planned power-off moves, a restart does not (D-20261226-1658).

## Volumes that do not replicate themselves -- answered 2026-12-20

The owner, by voice (F10, 03:35 to 03:50), after the high-availability
research: data that does not replicate itself -- a single-instance
application's acknowledged local volume, a virtual machine's zvol -- is
snapshotted locally every 15 minutes and copied by incremental raw ZFS
sends to another machine of the site and to other sites; failover is
automatic where three nodes or sites form a majority, by quorum and a
Lease, so that the old holder stops itself, and manual with two; a planned
move stops the workload, sends a final snapshot and starts it elsewhere,
losing nothing. Each volume has exactly one replication path, chosen by
its storage class: CloudNativePG and the S3 store replicate themselves and
get local snapshots only. Across sites there is no synchronous variant
(roadmap M5.39 dropped). The interval is a central default with a
per-service override, and atomos shows each service's worst loss; the
copy in the site and the copy at another site each have a default of
their own, which a service overrides apart (the coordinator's detail), and
the defaults' numbers are open ([Q-526](../QUESTIONS.md#settled)).

**Built:** the decisions and their proof --
[decision 0127](../decisions/0127-volumes-replicated-by-atomos.md),
`atomos-replication`. **Left:** the node agent `atomos-holder`, the copy
programs in the backup's endpoint and hub, the CSI driver, the
configuration and its continuity table, the site's standing, the claims
and the virtual-machine fault tests, which wait for k3s (M5.1), the
workload schema (M5.87) and the CSI driver (M19.29); and the manual
failover with two nodes, whose etcd has no quorum once one fails, so
that no Lease is written and no generation raised -- its design is roadmap
M5.30's question.

**Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of
machine cannot be known and nothing is built on it): wording only --
"another server of the site" and "two servers" read "another machine of the
site" and "two nodes".

**Amended 2026-12-30** (moveremoval, roadmap M5.286; the owner's
D-20261226-1644 and D-20261227-2253): the automatic failover above is
taken back -- inside a site, and between sites for every volume on
ordinary storage: after an unplanned failure nothing on ordinary storage
is started elsewhere from a copy by itself; one administrator declares its
machine or site out of service. The in-site Lease's takeover, its
confirmation and its model check are removed from `atomos-replication`
with the node agent `atomos-holder`, which will not be built (M5.114
dropped); the manual failover with two nodes is no open question of this
entry any more (primarysite3 designs two servers at one site). Built in
their place: the planned move -- one volume set moved from its home to a
target in eight recorded steps, released before taken, so that nothing is
lost and at most one machine is the volume's home at every moment -- and
its model check ([decision
0127](../decisions/0127-volumes-replicated-by-atomos.md), amended
2026-12-30; `atomos_replication::moves`). The belief on the boot clock and
the self-fence stay for the stores' Lease (D-20261229-2152-7).

## Logging — answered 2026-12-20

The owner's answers on logs (F8 and the logging questions of 2026-12-20),
with Q-366's path through `atomos-node`.

**Built:** every machine of a project with `telemetry.to` whose vault opens
at boot keeps its journal and ships it, over mutual TLS with a certificate
of the project's CA, the journal itself the buffer on disk; a person's
entries leave the machine only from a warning up —
[decision 0122](../decisions/0122-the-journal-shipped-by-atomos-node.md),
[the module](../modules/telemetry.md), roadmap M7.5.

**Left:**

- **The receivers**: VictoriaLogs and VictoriaMetrics in k3s (M7.6, M5.1),
  VictoriaLogs as a pinned image from scratch, as Debian has none (decision
  0039); the Management Server's ingest (M9.23, M9.30). VictoriaLogs' and
  vmauth's open-source editions verify no client certificate, so a front
  terminating mutual TLS stands before them (M7.6).
- **Retention set in the YAML**, kept by the stores (M7.6), from the one
  `retention:` block.
- **A machine of a VM set** keeps a volatile journal and is shipped only
  (M11.18).
- **Certificates for every device**: a class's machines and machines whose
  vault an installer opens ship once per-device certificates exist (M18.7,
  M18.10); until then the warning `unbuilt-telemetry`.
- **Pod logs and metrics** over the same agent (M7.1, M7.2).

## The exit from Debian -- answered 2026-12-23

The owner's decisions of the night of 2026-12-22/23 (voice, 02:06 to
06:52) are recorded in [decision 0300](../decisions/0300-the-exit-from-debian.md), with the plan's choices marked as such and the
owner's open questions listed there. None of it is built yet; roadmap M24
carries it (M24.1 to M24.29, M24.55, M24.56), and atomos's own commands, the
owner's of 02:51 to 03:55, in corecommands' record 0299 (M24.30 to M24.54). In short:

- **Debian left completely** (02:06): the base built from each project's
  official release, unpatched; finished binaries only where really well kept
  and trustworthy; old and insecure features left out; Rust ports preferred.
- **Signing without a person** (02:29): every version signed autonomously
  once every test and analysis of its one build is green (a release built
  once, the owner, 2026-12-24 00:10, D-20261224-0010); the
  release key is a file the owner looks after, no hardware token, no
  security module, no purchase (06:52).
- **Dev environments** (02:29, 04:09): environments of the current Debian
  stable, from atomos's own bootstrapper since 2026-12-24 (D-20261224-0205;
  Debian's OCI image before), persistent on a data pool; foreign
  programs run there; no compilers or languages in an image; no software
  catalogue, Chromium alone; no 32-bit.
- **The base's removals** (02:29): no GTK 2 or 3, CUPS, libsoup and its
  kin where possible, GnuTLS, nettle, Kerberos, LDAP, NTLM, FireWire, JACK;
  OpenSSL alone, curl on it, OpenSSH minimal; zlib and bzip2 in Rust.
- **Nothing compiled at the person's** (02:37, 02:41, 02:43): the release
  builds everything, OpenZFS's module shipped finished beside atomos's
  kernel.
- **File systems of people's media** (03:53, 03:55, 04:17, 05:32): ext4,
  exFAT and Btrfs (foreign disks) by their upstream tools behind atomos's
  dispatcher, FAT by atomos's own tool, NTFS by the kernel's driver alone,
  read only, with no NTFS tool; Apple's file systems out.
- **The kernel** (04:13): always the newest longterm series compatible with
  ZFS, now 7.3; no 32-bit (02:29); AppArmor in it (his ask for the plan);
  each release's module key ephemeral (the plan's, 0300 point 7).
  **Amended 2026-12-30** ([decision
  0451](../decisions/0451-selinux-is-atomos-s-mandatory-access-control.md);
  the owner, 2026-12-29 22:47, D-20261229-2247): SELinux in AppArmor's
  place, enforcing on every image, from the release in which it enforces;
  AppArmor until then.
- **Built for atomos** (04:01): one common build profile, departures
  measured; the processor baseline x86-64-v3, globally, for everything
  atomos builds, older hardware not supported (04:39, decision 0301; it
  replaces 04:01's "only if measured noticeably better").
- **The name** (04:09): the system names itself atomos, with atomos's
  version.
- **Code the exit makes unneeded goes with it** (04:09), in the block that
  makes it unneeded.
- *Amended 2026-12-24* (transitionrecords; the owner, voice and typed,
  00:10 to 02:10; decision 0300 as amended carries them): one build, never a
  second one to compare (D-20261224-0010), its repeatability held by a
  second build on the same machine; foreign code built as its project
  intends (-0010), and so, by the coordinator's ruling on the study
  basebuildplan's question 4 (0300 point 10 as amended), each project's own
  release configuration in place of the one common build profile above,
  atomos's common part on top; the official
  Clang/LLVM and Rust fetched finished, newest stable, GCC built from source
  for glibc, Clang by default (-0014, -0016); glibc from its maintained
  branch at a pinned commit (-0130); one build environment for atomos
  itself, its hermetic sandbox on every supported host and on atomos, only
  the host's kernel (-0027); Debian packages are not the seed of the first
  build (-0138-3); Debian stable laid by atomos's own bootstrapper in Rust
  is the build environment, giving tools only, and the start of the
  development environments (-0205, -0207), and Debian's archive reader,
  `atomos-debian` and dpkg inside an environment's root stay for it; StageX
  not used, musl refused for good (-0200); everything fetched and built
  kept in one central store (-0138-5); Chromium one build with H.264 and
  AAC under the one switch (-0147), built with its project's own toolchain,
  its bundled libraries kept (-0138-4); no work on what is on its way out
  (-0210).

## The owner's decisions by their ids

A decision the owner takes without a question that asks for it is entered
here as a row of its own, its id the row's first cell, quoted as he took
it; a mention elsewhere enters nothing.

| ID | Taken | Decision |
| --- | --- | --- |
| D-20261224-1354 | 2026-12-24 13:54, the owner, by voice, passed on into the chat | The rule against scripts (no makeshift) is an internal quality rule for how we write atomos, not a feature: atomos neither checks nor reports nor tests whether scripts are in an image or run; no refusal, no warning, no hint |
| D-20261226-1707 | 2026-12-26 17:07, the owner, by voice | Questions about single files of Debian's in our images are no longer his: we leave Debian anyway. What atomos already does itself may leave the image (als-1, both parts: the second set-up of the sound card, NetworkManager's script-runner file), each proven by a check; Q-598 yields to that |
| D-20261227-1953-5 | 2026-12-27 19:53, the owner, dictated in the chat | Every binding to a C library atomos uses is written by atomos, by one standard for form, place and checks: a core task. *Recorded 2026-12-29 as [decision 0422](../decisions/0422-one-standard-for-binding-a-c-library.md); built in part by bindingstandard (roadmap M0.620): the record, CONTRIBUTING §3's section and table of binding crates, the generator's fixed form with `handles.list` and the header probe, `atomos-foreign`, glibc's `vsnprintf`, the workspace lints. Left: the eight rules of 0422 section 9 and their debt list (02-bindingchecks); the bindings of libxkbcommon, libinput, Mesa, GMP with MPFR and MPC, Giac and libpq and the queued ones in the standard's form (the study cbindings' blocks); every bound library from the sysroot, built a second time instrumented (04-bindingsysroot).* |

<!-- @generated by decided-page.py from the coordination's register (decided.tsv) and develop's records, to the end marker: register a decision with decided.sh, never edit these lines -->
## From the register: decided, not yet in a record

Each row is a decision of the owner's that the coordination's register holds and that no record on develop names yet: its id, when he took it, its text as registered, and what carries it, a lane or why none does. The register writes this part each day. A row leaves it in the change whose record names the decision's id.

| Id | Decided | The decision | Carrier |
| --- | --- | --- | --- |
| D-20260920-2106 | 2026-09-20 21:06 | Everything a Unifi gateway or a common Cisco configuration in a small business can do must be expressible in the atomos project file, the complex cases included, and proven 100 % by tests. | 03-gatewayparity |
| D-20261025-2015 | 2026-10-25 20:15 | Raspberry Pi and generic arm64 are struck: atomos stays x86_64 | none: answered before the register; decided.md records it, and 03-archreason notes it on the two roadmap rows |
| D-20261212-1426 | 2026-12-12 14:26 | Q-360: Backup is a role (decision 0058). An external, immutable copy of the backups, S3 with Object Lock say, is recommended and optional: atomos advises it and says why. Changed on 2026-12-16 by Q-467: the immutable or offline copy became a warning the risk analysis raises from a certain size or risk, no longer optional. | none: answered before the register; planned in decision 0058 and roadmap M10 |
| D-20261212-1535 | 2026-12-12 15:35 | Q-386: No restore or failover drills in operation. atomos test restores the newest real backup into its simulation, runs the new images against the production runtime data and, for a cluster, tests the cluster's migration; this restore test is mandatory before every atomos publish where backups exist. Cheap integrity checks of every backup stay in operation; the test machine is the company's, encrypted, the restored copy deleted afterwards and every run logged. | none: answered before the register; planned in decision 0058 and roadmap M10.23 |
| D-20261216-0000 | 2026-12-16 00:00 | Q-336: A service the internet reaches is an ordinary feature: reachable_from may name the internet like any network, without acknowledge. The risk analysis judges whether to warn (Q-479): what has no business there (DHCP, DNS, NTP, databases, administration) is warned of; ordinary public services with every protection build silently. Services, never ports; the build report and atomos doc list every such service; per-sender limits by default. | none: answered before the register; QUESTIONS.md's row names what built it (M3.28, 100 %); M3.47 (0 %) and M4.115 (60 %) planned |
| D-20261216-0105 | 2026-12-16 01:05 | Yes, fine, but we do send the invitation by email. At the moment we have no SMTP for it. | 08-identityinvite |
| D-20261216-0110 | 2026-12-16 01:10 | Exactly. As you say, SMTP only securely over TLS, that is exactly how we do it. It can then be entered, and mails can then be sent through it. Through it we can also have the possibility to pass alarms from Grafana on to administrators, if one wants that. So that we have it bundled there, bundled and sensible and situated and detailed too, really everything automated: we have all these alarms, all this need for action, which we bundle centrally, so that we can also send everything that comes up there to administrators. That is the one thing. And the other thing is that we can do everything through it for the sign-in and so on and so on. That is exactly how it should happen. And so we can do it: that locally we always create a user with their email address, key and name information. And that then, when the time comes that we switch from local to Identity, all users would get the invitation link automatically, and one would then sign in there accordingly, and the administrators then have their full administrator rights there too. And the rights of administrators: we said there are rights, that was to be researched, you have surely done that too. They are then locally one to one the same as those available in Identity, because they are fixed, given by atomos, and only atomos can change them. | 08-identityinvite |
| D-20261217-1917 | 2026-12-17 19:17 | When the management plane's machine dies, the plane is restored from its backup onto new hardware by a practised and tested path; a later move of the plane, from a router to a server or a cluster, is a clean signed move: its keys handed over, the plane restored, and the change made without an outage. The owner assented to the coordinator's points of 2026-12-17 that said so, all of them to be done as said; the coordinator took the point into the planning as roadmap row M9.58. | 47-planerestore |
| D-20261217-2324 | 2026-12-17 23:24 | The repository is mirrored to a public repository as an off-site copy for disaster recovery: main, develop, the working branches and the tags, overwritten by force so that the copy always equals the repository here, whatever stood there before. Only git's own features are used there, none of the hosting service's (no issues, pull requests, discussions or automation), and until the first release develop is its default branch. | 40-recordwording |
| D-20261220-0443 | 2026-12-20 04:43 | S3 lies on ZFS: its datasets sit on each server's normal redundant pool, never on disks set aside for S3, and ZFS stays the layer to fall back on. S3's copies or erasure coding across servers cover a server's loss, so it needs less redundancy of its own; a mirror or parity in the pool covers a disk's loss. S3 lies only on pools with such redundancy; a server holding S3 on a pool without it needs an acknowledgement whenever S3 is involved, a single server with a bucket included. | 47-s3storage, 47-s3placement1 |
| D-20261222-0355 | 2026-12-22 03:55 | Login default 2, as offered and recommended: the kiosk autologin is its own unit, only for machines with no person in front of them, and is kept strictly apart from the normal login. With it: the atomos Desktop supports a proper kiosk mode, so that atomos can ship very minimally, without the programs, and run one kiosk application full screen; the atomos Desktop supports that and is optimised for it. | 47-componentmap, 47-chapter26held |
| D-20261222-0355-2 | 2026-12-22 03:55 | Login default 1, as offered and recommended: a lockout per account with a growing wait; each further wrong password waits longer, and the account is never locked for good, so that nobody can lock a person out on purpose. | 00-greeter2 |
| D-20261222-1959 | 2026-12-22 19:59 | chrony out everywhere, tests included, as decided on 2026-12-20; the coordinator's answer to keep chrony on the prober withdrawn; a dependency audit ordered | 00-timeserver |
| D-20261222-2002 | 2026-12-22 20:02 | Clock problem, best clean solution: the last true time is kept, plus one retention rule on true time; corrected at 21:37: atomos's time service keeps and applies it (in-memory /var); cirust5a/b/c released | 00-timeserver |
| D-20261222-2009 | 2026-12-22 20:09 | One kind of module for everyone: modules, YAML and people's plugins are one unit, plugins equal in everything; revives the goal of decision 0049, rejects item 4 of the first architecture review | 00-decisionrecords, 47-schemaregistry, 06-moduleclosure |
| D-20261222-2023 | 2026-12-22 20:23 | Layout: global settings once in the project, build-specific ones in the image file; several languages, keyboards and regions offered by the installer; the layout is free to change (delegated); Wi-Fi everywhere (M3.178) | 03-projectlayout, 03-yamlchoices, 03-yamlwordsnet |
| D-20261222-2038 | 2026-12-22 20:38 | Device admission (10.1): no interim solution, no person comparing numbers; the console fingerprint of sshcerts goes; 00-deviceidentity replaces it | 02-fingerprintout |
| D-20261222-2040 | 2026-12-22 20:40 | CPU baseline x86-64-v2; faster v3 paths only where measured, chosen at start; the installer's v3 check goes | 02-isabaseline, 47-hostrefusals |
| D-20261222-2042 | 2026-12-22 20:42 | Q-322 consent (8.1 (c), 8.2 (a)): only checks that cannot exist yet may be outstanding, each named with its row and handed in later; broken tests are repaired first. Amended 2026-12-30 by the coordinator, until 1.0 (D-20261229-0221, D-20261230-1920-6): this consent governs what holds main and a release; on develop a test found broken after a landing holds no later landing but gets its row in the list of open reds with an owner's lane at once, and the release of 1.0 is refused while such a row is open, so a broken test is still repaired before a release. | 11-benchgate, 01-cirust7, 01-cirust7loop |
| D-20261222-2136 | 2026-12-22 21:36 | External devices: the strategy exists and is decided (Q-C5, Q-594, rows M4.98-M4.100, M8.40, M21.40, M22.163-164); 03-deviceadmission queued, held at 21:38 for externaldevices | 03-deviceadmission |
| D-20261222-2139 | 2026-12-22 21:39 | PostgreSQL: always the newest stable major version, released and tested by atomos; a version written into the configuration is refused (section 5.1 of the earlier platform-services specification superseded); pg_upgrade driven by CloudNativePG | 47-cnpg1 |
| D-20261222-2140 | 2026-12-22 21:40 | Versions of foreign software: major versions are ours to release; minor versions and security fixes come automatically, never waiting for an atomos release; an atomos update is for atomos's own services. | 47-cnpg1, 06-portwatch |
| D-20261222-2154 | 2026-12-22 21:54 | Sealing until then: journald's sealing is switched off now, said openly, with no interim solution; the new sealer is a hard condition of 1.0 | 00-sealoff |
| D-20261222-2200 | 2026-12-22 22:00 | Everything atomos builds ships prebuilt; ZFS as a pair of one version (the kernel module's source built at the person's image build); ZFS through libzfs and libzfs_core, no zpool or zfs commands, no shell (6.1) | 00-zfsjoin, 02-kernelsign, 01-onewatch, 04-pieceformat |
| D-20261222-2201 | 2026-12-22 22:01 | What is built where: Suricata, mstpd, XDP, own images and the ZFS libraries and tools are prebuilt; the person builds the ZFS module and their own and foreign software; Debian's version where usable; CI checks upstream daily | 03-servertranche, 00-zfsjoin, 01-onewatch, 00-exitrecord, 04-pieceformat |
| D-20261222-2220 | 2026-12-22 22:20 | Foreign kernel modules (foreignsoftware F1): not decided now; deferred until atomos's base (staying on Debian or leaving it) is decided, since that decision puts the question in a different light; Q-072 stands meanwhile | none: a deferral; answered by D-20261223-0653-2 |
| D-20261222-2233 | 2026-12-22 22:33 | atomos gets a polkit of its own, entirely in Rust; standing review duty 7; 28-polkit128 withdrawn | 01-authority, 05-elevationwords |
| D-20261222-2237 | 2026-12-22 22:37 | Security fixes of what atomos builds and ships are atomos's own: an ordinary atomos update, no delegated signing role, no second key; the release path must be quick | 00-releasedeploy, 02-compareandsign |
| D-20261222-2254 | 2026-12-22 22:54 | Eight written questions: unneeded device drivers left out by B7's list; revisited if atomos builds its own kernel | 01-kernelline |
| D-20261222-2254-4 | 2026-12-22 22:54 | Eight written questions: atomos run in a VM that keeps its data: no; runsupervisor1, runsupervisor and runsnapshots withdrawn; section 15.9 not widened | none: briefs withdrawn, nothing to build |
| D-20261222-2254-5 | 2026-12-22 22:54 | Eight written questions: device rules (stick, TB3 dock, sleep, presence) only after the whole analysis; on sleep the owner leans to doing nothing | 03-deviceadmission |
| D-20261222-2337 | 2026-12-22 23:37 | AV1 as proposed: dav1d through the GStreamer project's own module, built by us, unpatched | 01-av1element |
| D-20261222-2338 | 2026-12-22 23:38 | VP8/VP9: FFmpeg plays them; libvpx is not a general way (corrected 23:39); the GStreamer question closed with the owner | 01-playbackgraph |
| D-20261222-2339 | 2026-12-22 23:39 | libvpx not at all for playback, even where patent-pool formats are off: VP8/VP9 are refused by name there | 01-playbackgraph |
| D-20261222-2347 | 2026-12-22 23:47 | Apps can offer actions on files in Files, as in the shell, secured and dynamic | 02-fileactions |
| D-20261222-2348 | 2026-12-22 23:48 | Apps' actions on files: good as proposed, worked out in full; the coordinator decides the rest (not the wasm plugin boundary) | 02-fileactions |
| D-20261222-2354 | 2026-12-22 23:54 | PDF app: annotation layer, bookmarks, visible and digital signatures, no editing of content; the coordinator adds: no JavaScript, no default timestamp service, the EU Trusted List, offline checks | 05-pdfannotate, 05-pdfannotate2, 05-pdfoutline, 03-pdfhandsign, 03-pdfhandsign2, 04-pdfsign, 04-pdfsign2, 05-pdfsignview, 03-pdfverify, 03-pdfverify3, 05-pdfforms, 05-pdfforms2, trustedlist |
| D-20261222-2356 | 2026-12-22 23:56 | PDF Q1: PDF signatures use ECDSA P-384 (or the algorithm of the person's own certificate), a standing exception, for PDFs alone, to the rule that every signature is composite; a post-quantum co-signature once standardised | 04-pdfsign |
| D-20261223-0140 | 2026-12-23 01:40 | Database client of atomos-db (R-62, 17.2): Diesel on Debian's libpq, no client of our own; measured (dbclientchoice); amends DAS-303, DAS-402, DAS-1010 and the spelling of 0158 Q4 | atomosdb |
| D-20261223-0301 | 2026-12-23 03:01 | fish, adopted into the repository, is the standard interactive shell; no zsh or bash; the list of further commands; ncdu out | 41-commandsbase, 44-commandsfiles1, 46-commandsshell1 |
| D-20261223-0311 | 2026-12-23 03:11 | The documentation is on the web only, on desktops too; every command documents itself completely by --help | docsonweb |
| D-20261223-0336 | 2026-12-23 03:36 | The disks' health, that is SMART, is read from now on by atomos's shared hardware library, for ordinary disks and for NVMe; a separate tool like smartctl is not needed. Until atomos's own is finished, the existing monitoring service (smartd) stays. (The answer he was given at 03:35, which he agreed to at once.) | 41-smartdout |
| D-20261223-0346 | 2026-12-23 03:46 | tools for FAT, exFAT, NTFS and ext4 belong on the image, Btrfs is not supported; a disk is replaced by atomos's own command, usable at the target machine | 05-diskacts, 06-setupacts |
| D-20261223-0409 | 2026-12-23 04:09 | dev environments persist on a data pool, the tool warns otherwise; they start from the Debian stable root atomos's own bootstrapper lays (D-20261224-0205, which overtook the start from Debian's OCI image decided here first); the system identifies itself as atomos with atomos's version; code the exit makes unneeded is removed with it | 23-envstore, 39-personkeys, 20-envrecord |
| D-20261223-0423 | 2026-12-23 04:23 | there is no lsstorage: pools and boot side in atomos status, disks in lshardware | 05-statusstorage, 40-hardwarelibrary |
| D-20261223-0438 | 2026-12-23 04:38 | timers get a module of their own in the project (systemd timers) | 57-timersgrammar, 58-servicetimers, 58-servicetimers2 |
| D-20261223-0438-2 | 2026-12-23 04:38 | the atomos Shell and all programs share existing crates wherever they fit or can be extended; a crate the Shell needs is offered as Apache-2.0 OR MIT | 48-texed, 41-commandsbase, 50-aosh |
| D-20261223-0438-3 | 2026-12-23 04:38 | one module lays a project's own systemd units: services, timers and what belongs to them | 57-timersgrammar, 58-servicetimers2, 58-servicetimers3 |
| D-20261223-0439 | 2026-12-23 04:39 | the processor baseline is x86-64-v3 globally, for everything atomos builds; older hardware is not supported | isabaseline |
| D-20261223-0521 | 2026-12-23 05:21 | disks can be configured as hot spares in the project and are taken into use automatically, reported | 47-hotspares |
| D-20261223-0532-2 | 2026-12-23 05:32 | FAT, Btrfs and ext2/3/4 fully supported on foreign media (read, write, format, check, repair, label); exFAT stays full as before; NTFS read-only is enough (kernel driver, no tools) | 02-systemcore, 06-mediatools, 56-fsdispatch, 56-mediajobs, 56-btrfsxfsjobs, 56-fatjobs |
| D-20261223-0556 | 2026-12-23 05:56 | NVK shipped, built by us; graphics before about 2014/2015 left out | 05-mesarecipe |
| D-20261223-0556-2 | 2026-12-23 05:56 | MSCHAPv2 Wi-Fi (eduroam) stays, for wpa_supplicant alone (left to the coordinator) | 01-corelibs |
| D-20261223-0556-3 | 2026-12-23 05:56 | Captive portal detection on by default on desktops; the address is the coordinator's choice | 04-modulesrecipes3 |
| D-20261223-0556-4 | 2026-12-23 05:56 | An exploited hole without a fix: the owner is asked each time; only functions needed or reasonable are built in, no overblocking | 01-onewatch |
| D-20261223-0634 | 2026-12-23 06:34 | The Document Viewer deletes pages and merges PDFs; merging is an important feature. Redaction really removes the content beneath, never only paints over it, and is built only so far as it is no great effort and works soundly. | 05-pdfpages, 02-pdfwrite, 06-pdfredact, 06-pdfredactimages |
| D-20261223-0640 | 2026-12-23 06:40 | PDFs with a password open, old ciphers included, for decryption alone; the Document Viewer also encrypts PDFs, with modern ciphers only; saving a document opened with an old cipher moves it to the modern one. PDF's own key derivations are granted as a named, bounded exception (pdfengine Q16). | 01-pdfcrypt |
| D-20261223-0640-2 | 2026-12-23 06:40 | After a successful conversion the converter offers to move the originals to the trash; nothing happens by itself. | 03-conversionmodel, 06-conversionwindow |
| D-20261223-0640-3 | 2026-12-23 06:40 | The local network is a permission of each app that the person grants and takes back (amends Q-595's profile-only rule); the earlier network security decisions (mDNS and the rest) stay in force. | 47-appnetgrant |
| D-20261223-0640-4 | 2026-12-23 06:40 | A person may allow a single program to be reached from other devices; it is then visible on the network interface, in every network, not tied to trusted networks, since trust can't be told from the configuration. Development environments have this open by default, so that people develop without configuring anything, with security in mind. | 47-appnetgrant |
| D-20261223-0640-5 | 2026-12-23 06:40 | Foreign sticks and disks are opened by the kernel at full speed; no confined program reads devices, in no case (replaces Q-594's never-a-kernel-mount and M22.164's reader). | 01-kernelline, 01-mediamounts, 03-deviceadmission |
| D-20261223-0641 | 2026-12-23 06:41 | Plugins are part of the project and compiled with it by atomos build; if atomos's interface changes, the project's owner mends them; no package manager for plugins; mostly people write their own, and whoever takes somebody else's answers for it. WebAssembly is doubted: a simpler way is evaluated (open). | 00-noplugins |
| D-20261223-0644 | 2026-12-23 06:44 | atomos has no plugins, and WebAssembly goes completely. Inside, everything is built to be as extensible as possible, the folder structure included, so that people can very easily add something in atomos's own code and keep and maintain it separately. Replaces the plugins compiled with the project (D-20261223-0641). | 00-noplugins |
| D-20261223-0646 | 2026-12-23 06:46 | Inside atomos everything discussed about modules stays exactly as decided: modules use each other, order and dependencies are worked out by analysis, conflicts are detected, everything is a declared resource; only WebAssembly and plugins for the outside go. The inside must be built so well that extending it later is very easy. | 00-noplugins, 02-modulekit, 04-actiongraph, 06-moduleclosure |
| D-20261223-0652 | 2026-12-23 06:52 | Inside a development environment one is root automatically, through the id mapping, without admin rights on the machine. Environments aren't tied to the desktop: a command-line tool of its own that a project can put into any image, embedded ones too; a running service only if tools alone don't do. | 20-envrecord, 21-envmapper, 22-envrunner |
| D-20261223-0652-4 | 2026-12-23 06:52 | A project may ship its own trusted certificates in the signed image. | 21-projectroots |
| D-20261223-0653 | 2026-12-23 06:53 | People extend atomos by cloning it and adding a module in its own code; atomos supports no separate place for foreign additions, but its structure is clear enough that anyone understands it. Order, dependency analysis, modules using one another and no function twice all stay as discussed (refines D-20261223-0644). | 00-noplugins, 03-projectlayout |
| D-20261223-0653-3 | 2026-12-23 06:53 | atomos doesn't officially support foreign programs in the system itself. Recommended: development environments, on servers containers and virtual machines; whoever installs something else brings and tends its dependencies. The documentation says so. | 00-noplugins, 20-envrecord |
| D-20261223-0659-2 | 2026-12-23 06:59 | Names: aosh for the Shell, texed for the terminal editor, atomos Core Commands for the collection, which may hold a lot, the editor included; its structure is the coordinator's. | 50-aosh, 48-texed, 41-commandsbase |
| D-20261223-0659-3 | 2026-12-23 06:59 | Until the atomos Shell is ready people get the unmodified fish; the Shell has to come in good time. | 47-fishinterim |
| D-20261223-0659-5 | 2026-12-23 06:59 | Changes by hand to the network need admin rights and are therefore allowed; a restart restores the plan. No constant monitoring in order to restore; whether watching is worth it is evaluated. | 02-departuresaid, 47-querier, 47-netreconciler, 47-netreconciler1, 03-claimsrunner5 |
| D-20261223-0659-6 | 2026-12-23 06:59 | No cron. How scheduled tasks run (systemd timers, an own init or a service) is decided with the init research. | 57-timersgrammar, 58-servicetimers2, 52-familiartable |
| D-20261223-0700 | 2026-12-23 07:00 | File system repair: a virtual machine's disk repairs small damage by itself at start and logs it; whoever types fsck -a has agreed to it (the coordinator's recommendation, taken). Named exceptions to detect and warn, never self-repair. | 47-guestvolume |
| D-20261223-0700-2 | 2026-12-23 07:00 | Formatting, checking and partitioning people's own sticks and disks works in the terminal too, fdisk being enough as the tool unless there is a better proposal; the machine's own disks are refused (narrows D-20261223-0317). | 50-fdisk, 50-fdiskwrite, 56-mediajobs, 07-diskcommand2 |
| D-20261223-0713 | 2026-12-23 07:13 | For all software atomos builds, the newest stable version; where upstream offers a long-term version, the long-term one, as with the kernel. systemd likewise the newest stable version, compiled for atomos, with every part left out that atomos doesn't need or replaces itself. | 02-systembase, 02-systembase2, 02-systembase3, 01-onewatch |
| D-20261223-0720-2 | 2026-12-23 07:20 | Every makeshift in what atomos ships goes, completely; everything is done properly at once, and a makeshift is never built in without telling him. | makeshiftgone |
| D-20261223-0720-4 | 2026-12-23 07:20 | Journal sealing: test first whether the newest systemd solves it; the own sealer only if it does not, then in the most elegant form (re-opens D of 2026-12-22 21:53). | 03-sealer |
| D-20261223-0733-2 | 2026-12-23 07:33 | Second factor and passkeys belong to atomos Identity: passkeys (WebAuthn), and alternatively one-time codes from a phone app. Nowhere else in atomos, no second factor at a machine's own login. | 47-identitypasskey, 47-identitytotp |
| D-20261223-0742-2 | 2026-12-23 07:42 | Overview and Alt+Tab: no blue outline, the window only grows; closing is animated and the rest moves up at once; Alt+Tab shows app icons with a list of windows, always of all workspaces; the mouse never chooses by hovering; a click on an app with several windows opens its list and raises nothing; Q stays, Alt+F6 goes; releasing Alt raises the window used last (delegated). | 01-overviewpolish |
| D-20261223-0742-3 | 2026-12-23 07:42 | All special keys of a laptop work (volume, mute, microphone, brightness, airplane mode); the apps' animations are measured and mended, uniform everywhere. | 02-mediakeys, 02-appmotion |
| D-20261223-0742-4 | 2026-12-23 07:42 | WSD scanners before 1.0 if it can be done soundly in Rust without great trouble; otherwise back to him. | 47-wsdscan |
| D-20261223-0742-7 | 2026-12-23 07:42 | The desktop supports passkeys in the browser. | 13-passkeystore, 14-passkeydevice |
| D-20261223-0742-8 | 2026-12-23 07:42 | A password manager's foundation, API first and completely in Rust, within Identity and the person's secrets, made to integrate perfectly with Chromium; an interface of its own and the integration are looked at later. | 20-credentialrecord, 21-credentialmodel, 22-credentialstore, 24-identitycredentials, 26-browserbridge |
| D-20261223-0745 | 2026-12-23 07:45 | Hard rule from now on: shell scripts, sh -c and plus prefixes in services are no longer shipped; the rule is built in so that it cannot happen again, and everything is done properly. No new one is landed, no atomos release goes out while one is left. | makeshiftgone |
| D-20261223-0751-2 | 2026-12-23 07:51 | No emergency environment with further tools on servers and routers: the built-in rescue start, the A/B versions and, if need be, booting the install stick are enough. How the rescue start works is to be planned more exactly. | 02-rescuestart |
| D-20261223-0802 | 2026-12-23 08:02 | The service manager per person (user@.service) goes completely if systemd 263 can do without it (proven 08:0x); nothing unnecessary stays, always tidied up, always state of the art. | 12-appunits, 01-sessionunits |
| D-20261223-0803-3 | 2026-12-23 08:03 | The coordinator may install weston and strace on the router VM as root; that VM is the coordinator's. | none: done |
| D-20261223-0809-3 | 2026-12-23 08:09 | The boot's security barrier (the TPM closed to later programs) fails: the machine halts; a vault that merely does not open keeps running without secrets (Q-499) | none: the halt is today's behaviour; 03-vaultdegraded keeps the other case |
| D-20261223-0809-7 | 2026-12-23 08:09 | Old processors: a message that they are not supported if that is easy, else the crash, written in the manual | 02-isabaseline |
| D-20261223-0809-8 | 2026-12-23 08:09 | Makeshift only with a hard time limit and only if it brings speed; the ban on shipping any (D-20261223-0745) stays | makeshiftgone |
| D-20261223-0818-2 | 2026-12-23 08:18 | The vault does not open: the owner left the choice to the coordinator, to take whichever he finds better; chosen: Q-499 stays, whatever needs no secret keeps running | 03-vaultdegraded |
| D-20261223-0818-3 | 2026-12-23 08:18 | A router pair's life signs must not be forgeable; the coordinator finds the best present solution himself, one that works without problems | 09-vrrpintake, 09-pairlifesigns |
| D-20261223-0818-4 | 2026-12-23 08:18 | Short error messages of the core commands read exactly like GNU's; help and manual are our own words | 41-commandsbase, 41-commandsdiagnostics |
| D-20261223-0822-2 | 2026-12-23 08:22 | Dev environments ship as bare as possible: the plain Debian stable root is taken and run, nothing customised (the root is the bootstrapper's since D-20261224-0205, no longer Debian's OCI image as first decided here); the code that alters a Debian OCI image goes | 20-envrecord, 22-envrunner, 28-envacceptance |
| D-20261223-0824 | 2026-12-23 08:24 | Existing makeshifts are tolerated for a short time only, not months and really not several weeks; each gets the best solution there is; the coordinator decides what is evident himself and comes to the owner only with a best solution; the owner does not want the list of them; every quality stage runs, reviews without mercy, all present VMs and parallel workers used | makeshiftgone |
| D-20261223-0841 | 2026-12-23 08:41 | Work with maximal parallelism, target 90 work-days a day; all VMs and capacity; planning and dashboard brought to today's state (plugins gone, many new items) and kept current; quality and every gate never traded; all old, badly made things put in order | 00-plancurrent |
| D-20261223-0852-2 | 2026-12-23 08:52 | One build: every application and library is compiled once and delivered identically in every image; no different builds per image, device or role | 00-onebuild |
| D-20261223-2355 | 2026-12-23 23:55 | The kernel stays on the newest longterm series compatible with ZFS, now 7.3; not the newest series ZFS supports. Confirms D-20261223-0413. No study of OpenZFS's lag. The owner agreed to stay with the longterm series as fitting. | 01-kernelline |
| D-20261223-2358 | 2026-12-23 23:58 | The host command line has its own install package for the newest release of Debian, Ubuntu LTS, Fedora and Arch, all four in 1.0. Dynamic linking and glibc everywhere stay; no static linking of C libraries and no musl for compatibility's sake. The floor is the oldest glibc among those newest releases, raised when a newer release replaces it. To validate: no library is linked statically in one part of atomos that other parts carry too | 05-hostfloor, 04-linkagerules, 03-linkedshipped, 05-hostpackages, 00-hostrecords |
| D-20261223-2359 | 2026-12-23 23:59 | A research order: read the whole OpenZFS documentation (openzfs.github.io), tuning and operation included, and check whether atomos does everything right and sensibly; on the side, as a check | 05-zfsresidue, 04-poolproperties, 04-arcbudget |
| D-20261224-0016-2 | 2026-12-24 00:16 | The host command line's .deb and .rpm packages are made by cargo's native packaging tools (cargo-deb, cargo-generate-rpm); whether cargo offers such a tool for Arch is to be found out | 05-hostpackages |
| D-20261224-0110 | 2026-12-24 01:10 | openSUSE is the fifth distribution of the host package, Leap and Tumbleweed, both served by the one .rpm: the owner's condition that it be no great effort is met, about two days once and one a year (exitquestions, measured) | 05-hostfloor, 05-hostpackages, 00-hostrecords |
| D-20261224-0120-2 | 2026-12-24 01:20 | B3: no exception for RFC 2136 without TLS: the providers looked at offer HTTPS, only single own name servers are affected (his condition for leaving it out) | 00-dyndnsrest |
| D-20261224-0120-5 | 2026-12-24 01:20 | C4: Chromium's policies are fully settable through its module in a project's atomos YAML, with strong defaults for privacy, security and performance | 47-chromium1 |
| D-20261224-0120-6 | 2026-12-24 01:20 | B2: RSA keys are not accepted for SSH sign-in; whoever has one makes a new key | 02-rsaout |
| D-20261224-0125 | 2026-12-24 01:25 | passwordlist: the changes made after the refusal stay after an independent review and the work goes on; the password manager uses the same list | 02-passwordlist |
| D-20261224-0130-3 | 2026-12-24 01:30 | atomos on a person's computer updates itself over HTTPS from atomos's web server, automatically by default, through the update server where there is one, else at a build when online; no package repository | 05-hoststore, 05-hostselfupdate, 06-releasepublish, 04-releaseindex, 00-hostrecords |
| D-20261224-0138-2 | 2026-12-24 01:38 | C4's rest: a project cannot switch off the password protection nor force an extension that reads passwords; Chromium is set only through its managed policy file, its code unchanged; a weakening needs an acknowledgement, some settings are refused, the start arguments are atomos's own | 47-chromium1 |
| D-20261224-0138-3 | 2026-12-24 01:38 | Debian packages are not the seed of the first build: the base is built from the bottom up without Debian | 00-transitionrecords |
| D-20261224-0145-2 | 2026-12-24 01:45 | Long work of every app, exports included, runs detached from the app in one central service and survives its crash | 00-opservice1 |
| D-20261224-0145-3 | 2026-12-24 01:45 | The Camera offers every sensible recording setting, each explained by its effect on quality, size and processor load, as the converter does; no codec switches | 03-cameraencode |
| D-20261224-0145-5 | 2026-12-24 01:45 | A search to the bottom for all forgotten work: wishes, decisions, studies, plan rows and blocks that were filed and not done, never filed, or done halfway | 00-forgottenjoin |
| D-20261224-0146 | 2026-12-24 01:46 | ZFS names in UTF-8: a plain yes (his condition is met), with automatic conversion in the archive program; the check for problems stands | 04-poolhardening, 05-archivesinfiles3, 05-archivesinfiles2 |
| D-20261224-0203 | 2026-12-24 02:03 | G1: metadata is kept, only what became untrue is corrected; an export offers 'without personal data', off each time | 04-metadataeditor, 05-filesmetadata |
| D-20261224-0204 | 2026-12-24 02:04 | G2: the window that chooses files shows personal data and offers to hand over without it, off each time; more ideas for that window are wanted | 07-pickerprivacy |
| D-20261224-0210 | 2026-12-24 02:10 | No time on what is on its way out: no repair, test or new work that only serves the old path; a written rule for tests of obsolete things, quality unlowered | 00-obsoleterule, 00-oldpathout |
| D-20261224-0211 | 2026-12-24 02:11 | Pace target 100 work-days a day, the dashboard always current; an own built system still this year, the desktop as important | 00-transitionsweep |
| D-20261224-0545-2 | 2026-12-24 05:45 | The makeshift members VimMacros, WpaHooks, AlsaRestore and ReportbugHooks stay on the closed list until 2027-01-15 | 388fccb2a4, b12a7db561 |
| D-20261224-0545-4 | 2026-12-24 05:45 | The compositor is built with other compositors' source and their historical pain points read (Mutter, KWin, wlroots, Smithay-based) | 00-compositorsources |
| D-20261224-0545-5 | 2026-12-24 05:45 | Everywhere and always: look for old technology in use and for speed to gain; performance and newest technology rank beside security | 02-oldtechcheck, 05-imagecaches, 04-stage2order, 06-updatewire, 47-compositorplanes, 47-compositorthreads |
| D-20261224-0557-3 | 2026-12-24 05:57 | Memory leaks are searched for everywhere | 00-leakhunt, 04-retainedservices |
| D-20261224-0608 | 2026-12-24 06:08 | The coordinator orders the work by its own judgement and proposes a better order freely; time and parallel capacity are used to the full, and nothing decided or planned is ever forgotten | 01-planwatch3, 01-planwatchpace, 00-forgottenjoin |
| D-20261224-0613 | 2026-12-24 06:13 | Foundations first: the CI in order, then atomos builds its system itself without Debian, with the planned optimisations and restructurings of the core; the programs to be ported run in parallel; the coordinator has full power over the order and makes merging and QA parallel; quality is not lowered | 01-cirust7, 01-cirust8, 00-oldpathout, 01-cirust7loop |
| D-20261224-1329 | 2026-12-24 13:29 | Performance, stability and security stand on one level; none is beneath another. Where they truly conflict, the case is put to him and decided singly (question 21 (b)) | 01-standardsbudgets |
| D-20261224-1329-3 | 2026-12-24 13:29 | Every site works autonomously, also through a long cut, and sites synchronise certificates and admissions among themselves; dependencies exist only where something truly needs another site; to be worked out completely | 00-siteautonomy |
| D-20261224-1329-4 | 2026-12-24 13:29 | Programs learn the clock's state through a proper interface of the time service, not through files | 01-timeinterface |
| D-20261224-1333 | 2026-12-24 13:33 | The Console's terminal: GNOME's VTE is ported to Rust and adapted: faster, more stable, safer; what runs in a terminal goes on when the application crashes, and one can return to it; it leans less on GLib where that makes sense, and only there | 00-rustterminal |
| D-20261224-1338 | 2026-12-24 13:38 | quinn is adopted into atomos's repository, brought to its standards and improved | 00-quicprovider |
| D-20261224-1340 | 2026-12-24 13:40 | The terminal's window stays an ordinary native GNOME app on GTK and GLib like all of atomos's; only the terminal part, the core and the daemon holding the sessions, is free of them as far as that makes sense; sessions first, then the core, the window last; commands as blocks, result and duration with a notice, paste protection, marking of remote and administrator shells, splits and fast search; no built-in AI, no cloud accounts, no hundreds of settings | 00-rustterminal |
| D-20261224-1340-2 | 2026-12-24 13:40 | Printers are not searched for: they are fixed infrastructure. The configuration says where each is; atomos advises networks of their own, closed off. One print service in Rust with authentication, secure printing and every feature of a modern print server; it is configured and the clients are bound to it | 00-printserver, printmodule |
| D-20261224-1343 | 2026-12-24 13:43 | Software drawing is not supported and not shipped: the desktop and the kiosk need a graphics unit, real or virtual, and say so where there is none; no emergency path, no remote desktop. Only atomos's own tests keep a software drawer | 01-gpurequired, 05-mesarecipe |
| D-20261224-1347 | 2026-12-24 13:47 | USB printers and USB scanners always work plug and play at the device itself, over IPP-USB with a part of our own in Rust, and are shown in the Settings; network scanners are built into the print service, which shares them, and the scan app speaks to it centrally | 00-printserver, 01-usbprint, 01-usbprint2 |
| D-20261224-1348 | 2026-12-24 13:48 | Old USB printers that need a maker's driver (no IPP over USB) are not supported; the Settings say so plainly | 01-usbprint, 01-usbprint2 |
| D-20261224-1349 | 2026-12-24 13:49 | The graphical tests stay, and are done properly: tested is what is shipped, compiled once. First way: the virtual graphics card in QEMU; only if it fails, the fast software renderer in the tests alone, never shipped | 00-testgpu, 01-gpurequired, 00-graphictests |
| D-20261224-1349-2 | 2026-12-24 13:49 | A failed disk: atomos reports which disk in which place; a new one is only read; an administrator releases it with his key, in advance if he wishes (that bay, a blank disk only); only then is it written; data on it is erased only after its own explicit confirmation; without a network by a signed order on a stick; a hot spare planned in the project still steps in by itself | 05-diskacts, 06-setupacts, 47-hotspares |
| D-20261224-1352-2 | 2026-12-24 13:52 | Which graphical tests are merged, moved to the model or deleted is the coordinator's own to decide, within the rules he set (they stay as a kind, what ships is tested, compiled once); he needs no list | 00-graphictests |
| D-20261224-1353-2 | 2026-12-24 13:53 | RAR: the rare BLAKE2sp checksum is not supported; such archives open, and atomos says their content could not be checked | 46-archiverar |
| D-20261224-1354 | 2026-12-24 13:54 | The rule against scripts (no makeshift) is an internal quality rule for how we write atomos, not a feature: atomos neither checks nor reports nor tests whether scripts are in an image or run; no refusal, no warning, no hint | 00-makeshiftgone |
| D-20261224-1355 | 2026-12-24 13:55 | Four eyes and the brake are fine in principle; with administrators of full rights the brake must be used very, very carefully: many sensitive steps in a row may be real and urgent | 00-brakeurgency |
| D-20261224-1356 | 2026-12-24 13:56 | The image ships its caches (fonts first, every other cache an install builds as well) valid and ready, so that the desktop and every app start as fast as possible | 00-shellinimage |
| D-20261224-1400 | 2026-12-24 14:00 | Devices that only print, devices that only scan and combined devices are each supported properly, at USB and in the print service; no code assumes a combined device | 00-printserver, 01-usbprint, 01-usbprint2 |
| D-20261224-1402 | 2026-12-24 14:02 | Web pages are compressed by default, everything with the most modern methods; it can be switched off for a single page or service; Traefik stays | 01-webmeasure, 02-ingressweb, 05-quicguard, 05-httpsrecords |
| D-20261224-1413 | 2026-12-24 14:13 | Coverage exceptions granted: the 18 lines at the security chip and the 4 lines only a real graphics card runs; further cases of this kind the coordinator decides after an independent confirmation | none: foldo, foldk |
| D-20261224-1413-2 | 2026-12-24 14:13 | Number and date formats are asked of the system directly, in a small crate of our own with one unsafe place | clocklocale |
| D-20261224-1413-3 | 2026-12-24 14:13 | Foreign signatures (PDFs and the like) are verified with every algorithm in common use world-wide, RSA-PSS and P-521 included; atomos itself signs with its highest standard alone | 05-trustedlistport |
| D-20261224-1413-5 | 2026-12-24 14:13 | Source of GNOME and other projects is read; nothing is written there | none: rule |
| D-20261224-1413-6 | 2026-12-24 14:13 | The rare GTK crash waits for GTK's official mend; our evidence may be added to its public report, the one exception to writing nothing there | none: coordinator drafts the text |
| D-20261224-1413-8 | 2026-12-24 14:13 | A disk that shows errors is reported early; by the kind of fault it may be taken out of its pool at once and isolated, and the spare steps in fast; it may be copied ahead to the planned spare | 47-hotspares |
| D-20261224-1413-10 | 2026-12-24 14:13 | No daily search for new versions of containers or virtual machines a project brings: they are built with the image and updated with it by the build service | none: nothing to build |
| D-20261224-1413-11 | 2026-12-24 14:13 | A project's own certificate authority is valid for the project's own domains alone; a public domain the project owns may have internal certificates of it | projectroots |
| D-20261224-1413-12 | 2026-12-24 14:13 | Goal by the end of 2026: the desktop runs on the wholly self-built system | 02-systembase, 02-systembase2, 02-systembase3 |
| D-20261224-1413-14 | 2026-12-24 14:13 | File chooser: pictures made smaller on choosing (with our converter), take a photo or scan directly, last folder kept per program, warning before secrets are uploaded, a preview (its form is the coordinator's); no display of who may read a file; otherwise the usual behaviour of a file chooser, nothing overloaded | 05-portalchooser, 05-portalchooser2, 07-portalchooser3, 08-uiportfilespreview, 07-uiportfiles4, 06-uiportcamera1, 09-uiportscanner2, 07-chooserfit |
| D-20261224-1413-15 | 2026-12-24 14:13 | When the screen is shared from the browser the person can choose to share the sound or not | none: brief to be written |
| D-20261224-1413-16 | 2026-12-24 14:13 | Foreign encrypted sticks (Windows and others) are not supported in 1.0 | none: nothing to build |
| D-20261224-1414 | 2026-12-24 14:14 | PRINCIPLE: all sites are equal; there is no master site. Everything a site needs to run by itself (certificate authority, logins, password verifiers) is at every site; physical protection and the risk analysis cover a stolen server | 00-equalsites |
| D-20261224-1414-2 | 2026-12-24 14:14 | Conversion and other functions several programs need are to be offered centrally; the coordinator researches the best way | 00-sharedservices |
| D-20261224-1415 | 2026-12-24 14:15 | The desktop on the self-built system by the end of 2026 is a goal, not a deadline: the proper way comes before the shortest, time may be taken | 00-desktoponown |
| D-20261224-1421-3 | 2026-12-24 14:21 | Passwords are synchronised between a person's devices automatically by the password manager, without atomos Identity too, and before 1.0 | 01-syncwithoutserver, 23-credentialsync, 23-credentialmerge |
| D-20261224-1424 | 2026-12-24 14:24 | OpenZFS block cloning (instant copies) is switched off until the upstream defect #19739 is mended; amends Q-510 | 01-bcloneoff |
| D-20261224-1424-2 | 2026-12-24 14:24 | A configuration takes no file from the build machine: files lie in the project, secret files and tokens in the vault | 04-fileresources |
| D-20261224-1426 | 2026-12-24 14:26 | Timestamps after Debian: every recipe carries the date of its own source release, atomos's own programs their commit's time, an image its base's date; when an image was built is recorded apart. Amends Q-277 | 03-baseindex, onebuildrecord |
| D-20261224-1431 | 2026-12-24 14:31 | Printing: a machine bound to a print service prints over it, elsewhere only by USB; nothing but USB devices and our own print service; phones print through a later web app, whose interface (our REST standards) is prepared completely now | 00-printserverapi |
| D-20261224-1431-2 | 2026-12-24 14:31 | Print service: infrastructure that needs a new build and test is in the YAML, daily administration (rights, quotas, groups) is run-time data; PostgreSQL is its database; fully simulated by atomos test | 00-printserverapi |
| D-20261224-1433 | 2026-12-24 14:33 | Printers need no network of their own each: every printer's port is isolated, its one path is to the print service, everything else is closed; no Internet access by default, only by an acknowledged weakening. Supersedes D-20261224-1432 | 00-printserverapi |
| D-20261224-1434 | 2026-12-24 14:34 | Print jobs: release is configurable, including whether one is needed; it works centrally and later in the web app | 00-printserverapi |
| D-20261224-1434-2 | 2026-12-24 14:34 | Printers without encryption are allowed, closed off (port isolation, one path to the print service: D-20261224-1433) | 00-printserverapi |
| D-20261224-1434-3 | 2026-12-24 14:34 | USB scanners that need a maker's driver are not supported, and shown so plainly | 01-usbprint |
| D-20261224-1434-5 | 2026-12-24 14:34 | Making deleted data unreadable in backups too is not needed | none: declined |
| D-20261224-1434-7 | 2026-12-24 14:34 | V1 every app keeps unsaved work and earlier versions | 04-fileversions |
| D-20261224-1434-8 | 2026-12-24 14:34 | V2 every function of an app is found by search | 06-commandsearch |
| D-20261224-1434-9 | 2026-12-24 14:34 | V3 windows keep their places when the desktop restarts | 06-windowplaces |
| D-20261224-1434-10 | 2026-12-24 14:34 | V4 hangs of apps are recorded | 06-hangmeasure |
| D-20261224-1434-11 | 2026-12-24 14:34 | V5 fewer frames per second for a still picture | 47-presentpacing |
| D-20261224-1434-12 | 2026-12-24 14:34 | V6 energy per program: later | none: later |
| D-20261224-1434-13 | 2026-12-24 14:34 | V8 single files back from the backup | 05-filefrombackup |
| D-20261224-1434-16 | 2026-12-24 14:34 | V11 the recovery key is proven to fit before it is needed | 04-escrowproof |
| D-20261224-1434-17 | 2026-12-24 14:34 | V13 an old copy of the disk no longer opens the vault | 03-ledgergeneration |
| D-20261224-1434-18 | 2026-12-24 14:34 | V14 what changes is shown before the build, per image | 04-imagediff |
| D-20261224-1434-19 | 2026-12-24 14:34 | V15 who reaches what is checked before the build | 04-reachbeforebuild |
| D-20261224-1434-20 | 2026-12-24 14:34 | V16 hanging services and slower starts are reported, more log after a crash | 05-servicehangs |
| D-20261224-1434-21 | 2026-12-24 14:34 | V17 router update without interruption: study first | 05-routersoftreboot |
| D-20261224-1434-22 | 2026-12-24 14:34 | V19 kernel profiled for our use, router bundles VPN traffic | 05-kernelprofile, 05-udpbundling |
| D-20261224-1434-23 | 2026-12-24 14:34 | V20 secrets in protected memory, better Wi-Fi protection, blocked names explained | 04-secretmemory, 04-wifiprotection, 05-blockedexplained |
| D-20261224-1439-2 | 2026-12-24 14:39 | Every app's window comes back where and as it was (place, size, fullscreen), at every start and after a crash | 06-windowplaces |
| D-20261224-1439-3 | 2026-12-24 14:39 | Important data is NOT held twice on one disk (V9 withdrawn, supersedes its yes of 14:34) | none: withdrawn |
| D-20261224-1439-4 | 2026-12-24 14:39 | Taking back risky storage changes is not built (V10 withdrawn, supersedes its yes of 14:34) | none: withdrawn |
| D-20261224-1440 | 2026-12-24 14:40 | One tool shows before the build what changes and who reaches what in the network (what-if / diff); its form is ours to design | 04-imagediff, 04-reachbeforebuild |
| D-20261224-1440-2 | 2026-12-24 14:40 | Hanging services and slower starts are part of the debug and observation design | 00-debugmode, 05-servicehangs |
| D-20261224-1440-3 | 2026-12-24 14:40 | Optimise everything that sensibly can be, not only the network | 05-kernelprofile, 05-udpbundling |
| D-20261224-1441 | 2026-12-24 14:41 | V11 confirmed after context: the kept recovery key is checked by itself on a schedule, with an alert, and by a command | 04-escrowproof |
| D-20261224-1441-2 | 2026-12-24 14:41 | V13 confirmed after context: an old copy of the whole disk does not open the vault; ordinary backups keep working | 03-ledgergeneration |
| D-20261224-1443 | 2026-12-24 14:43 | Terminal: sessions surviving a crash come together with our own text view, no interim path through VTE; look and feel stay the same | 06-terminald, 06-terminald2, 06-terminald3, 09-uiportconsole1 |
| D-20261224-1443-2 | 2026-12-24 14:43 | Terminal: SSH sessions between atomos machines survive a broken connection, with a security review of its own | termssh |
| D-20261224-1443-3 | 2026-12-24 14:43 | Terminal: pictures (Sixel and kitty graphics), sent directly only, never files, with a fixed memory bound | termimages |
| D-20261224-1450-3 | 2026-12-24 14:50 | Files' grid shares the window's room between the icons on resizing, as GNOME Files does | 00-filesgrid |
| D-20261224-1450-4 | 2026-12-24 14:50 | Adopted code that atomos does not need and never will is removed always | 01-adoptedtrim |
| D-20261224-1452-2 | 2026-12-24 14:52 | Any full administrator may suspend another administrator's key at once and alone | 01-onepermregister |
| D-20261224-1452-4 | 2026-12-24 14:52 | Several sites: one whole concept with its trade-offs is presented to him on 2026-12-25, all its points are decided then together | 00-siteconcept |
| D-20261225-0342 | 2026-12-25 03:42 | The next pace target is 140 work-days a day; the present pace of about 127 to 131 is held at least (raises D-20261224-0609) | none: coordinator's dispatching |
| D-20261225-0413 | 2026-12-25 04:13 | Debug images: every part logs as fully as it can, our own and adopted or foreign programs, Chromium included, with no switch of its own; the build says so with a privacy notice. Secrets never | 00-debugmode, 02-foreigndetail |
| D-20261225-0413-3 | 2026-12-25 04:13 | Global rule: atomos always starts as far as it can, but nothing for which not everything is right and present; what is missing is an error shown in the dashboard. A missing dataset (a database's) is reported and its service not started, never created empty | 00-datasetrecord, 04-poolsinsetup |
| D-20261225-0413-4 | 2026-12-25 04:13 | A device whose clock can't be synchronised is an error visible in the dashboards; the clock is always set, and that atomos sees to it is settled: no further question on it | 40-clockadmission |
| D-20261225-0413-5 | 2026-12-25 04:13 | Bit-for-bit reproducibility: the same image built twice on the same machine and compared, in our tests and before a release, perhaps without the cache; nothing beyond that | 02-hermeticsandbox |
| D-20261225-0413-7 | 2026-12-25 04:13 | Keys in the security chip: the strongest that works everywhere, or several standards with the strongest compatible one taken, tested | 06-pqattestation |
| D-20261225-0414-2 | 2026-12-25 04:14 | No machines with graphics cards, not for tests either | none: nothing to do |
| D-20261225-0414-5 | 2026-12-25 04:14 | Three additional fixed machines, only for landings, always running, price open; no existing one replaced | none: the coordinator |
| D-20261225-0414-7 | 2026-12-25 04:14 | The file chooser converts in full: size, picture format and every sensible option, for one file or several at once | none: 07-chooserfit, held, rewritten and released by the coordinator |
| D-20261225-0423 | 2026-12-25 04:23 | The three additional fixed landing machines are released at the price told him: about 7,800 EUR a month together, cancellable monthly | none: the coordinator |
| D-20261225-0425-2 | 2026-12-25 04:25 | Converting HDR videos to normal ones stays, on the condition that it is integrated cleanly into the framework we use (GStreamer): an ordinary element in its pipeline, nothing beside it. HDR on screens, in programs and in the desktop stays out (D-20261225-0414-6) | 05-tonemap |
| D-20261225-0427-2 | 2026-12-25 04:27 | Never island solutions: everything works together as one whole; they are searched for on purpose, continuously, and removed when found; problems of performance, security and availability are looked for all the time and solved the best possible way | none: the standing architecture review, item 1 |
| D-20261225-0427-3 | 2026-12-25 04:27 | atomos test plays through every failure of the person's own project, derived from its YAML: servers, links, sites, and disaster recovery and backup with their restore; all of it is part of atomos test for that project | 00-projectfailures |
| D-20261225-0432 | 2026-12-25 04:32 | One global rule: a system works locally (agrees with nobody) or globally over the sites (Identity, PostgreSQL, S3 and the like); a global one has one writer, and a site that cannot reach enough others only reads. Nothing is written at two sites and merged later. How an application's data behaves is its operator's choice | 00-siteconcept2 |
| D-20261225-0432-2 | 2026-12-25 04:32 | S3 no: persons are created and passwords changed by the one writer; a cut site waits until the link is back | 00-siteconcept2 |
| D-20261225-0437 | 2026-12-25 04:37 | No exception for blocking at a cut-off site: blocks and wipes, like every global change, need the majority. The rule local or global holds everywhere | 00-siteconcept2 |
| D-20261225-0439-4 | 2026-12-25 04:39 | New work is started even while many finished blocks wait to land (no to the coordinator's pause at 100 waiting blocks) | none: the coordinator |
| D-20261225-0833 | 2026-12-25 08:33 | Passwords are never synchronised from device to device. The password store on one device, offline, is always supported; the synchronising one belongs to the control plane and needs Identity (sign-in). What depends on what, and what can run alone, is the coordinator's; no special ways at all | 23-credentialsync |
| D-20261225-0837 | 2026-12-25 08:37 | One writer, never merged, holds for servers, not for a person's own devices: a device may change credentials without a network and the changes are merged through the server later. The synchronising must be battle-tested for every case that can happen | 23-credentialmerge, 25-credentialdevices |
| D-20261225-0844 | 2026-12-25 08:44 | The control plane is provided only as a whole; a router presupposes it | none: the coordinator's brief for the service division |
| D-20261225-0844-2 | 2026-12-25 08:44 | Synchronising passwords is a service of its own that is chosen in addition (server-only projects have no desktop users); narrows D-20261225-0833 on belonging to the control plane, not on needing it | none: the coordinator's brief for the service division |
| D-20261225-0844-3 | 2026-12-25 08:44 | The router is a block of its own beside the control plane: networks, DHCP, DNS, threat lists, intrusion detection, port security and the admission of devices (certificates from the control plane's CA); its parts can be switched off or customised with fitting warnings (static networks without DHCP, an existing DNS server instead of an own); VPN and DynDNS are optional | 04-routerparts, servicedivision |
| D-20261225-0844-4 | 2026-12-25 08:44 | USB printers and scanners, the keyring and the password store of the device belong to the desktop; programs can be deselected, administrative presets (wallpaper, policies) and a Chromium profile set; kiosk and development environments are activated on a machine; backup is an area of its own; firewall and vault are on every device | none: the coordinator's brief for the service division |
| D-20261225-0846 | 2026-12-25 08:46 | Nobody but the person opens a person's data, files as well as passwords: no way for an administrator to recover them, not even with a second signature. Who forgets the password uses their own recovery key; without both the data is lost. Withdraws the escrow of a person's key to the project's backup key and 'atomos person-data recover' | 39-personkeys, 39-personwraps, 39-personwrap2 |
| D-20261225-0851 | 2026-12-25 08:51 | A project of client images alone, at several places (say a German and a French desktop image), with no router, no server and no control plane, is a valid configuration | none: the coordinator's brief for the service division |
| D-20261225-0851-2 | 2026-12-25 08:51 | The control plane, once chosen, runs at every site, its state kept alike through PostgreSQL; a router uses the control plane of its own site. Read since the coordinator's D-20261229-2348-3: where the project has one; a router alone is a project without a plane. | none: the coordinator's brief for the service division |
| D-20261225-0851-3 | 2026-12-25 08:51 | A database can also be provided by itself, for an application atomos doesn't manage; an application of atomos's gets its own | none: the coordinator's brief for the service division |
| D-20261225-0851-4 | 2026-12-25 08:51 | Backup is set up centrally in one way for every part: whatever atomos knows and supports natively backs itself up without the user doing anything, atomos test tests backup and disaster recovery, what is backed up where and how is customisable, and single parts can be restored | none: the coordinator's brief for the service division |
| D-20261225-0851-5 | 2026-12-25 08:51 | Administrators read the project's secrets (say the internet provider's password) without a second signature | none: nothing to build, as planned |
| D-20261225-0852 | 2026-12-25 08:52 | Several administrators, and single administrator rights, exist only with the control plane and Identity: an administrator is an Identity user who is given named administration rights; a few hold all rights, and atomos warns when that group grows large. Without the control plane a project has exactly one administrator, who may do everything. This is the valid state, whatever was decided before (amends Q-482's rule that administration is alike with and without Identity, and Q-392 and Q-515) | 04-adminidentity |
| D-20261225-0855 | 2026-12-25 08:55 | In a project with a management plane, atomos's S3 is optional: it is chosen on top of the plane, as one's own containers are, and is never laid without being chosen. Where a project has no backup storage, atomos recommends setting one up, most often S3, and says what to do; nothing is switched on that the configuration does not describe, and a project that does not want it acknowledges that. | none: words registered by acts-r22 for decisions-r63 N3 (3); 47-s3storage and 47-s3placement1 read it |
| D-20261225-0856 | 2026-12-25 08:56 | The control plane is always the same, at small sites too; 16 GB of memory there is acceptable (the coordinator's proposal of a smaller part at small sites is refused) | 03-servicedivision |
| D-20261225-0856-2 | 2026-12-25 08:56 | Backups: nothing is activated that isn't written; atomos points out what should be set up, recommends S3 (or the backup role on a pool, quotas adjustable), and whoever doesn't want backups acknowledges it; several sites back up to each other. The YAML is self-explaining, without boilerplate and without magic | 03-servicedivision |
| D-20261225-0856-3 | 2026-12-25 08:56 | Static web sites can be put in and published, prepared directly in atomos, beside hosting containers | 03-staticsites |
| D-20261225-0856-4 | 2026-12-25 08:56 | On a person's only device, without a server, a new recovery code needs the sign-in password typed again, no waiting time; the old code is then void. Exporting passkeys still needs the old code. On the condition that a security review finds nothing against it | 23-credentialrenewal |
| D-20261225-0856-5 | 2026-12-25 08:56 | For a private cloud atomos builds no message-queue service of its own, no single functions without a server in the manner of AWS Lambda and no mail server of its own for receiving mail: much work, of little use to most (the coordinator's proposal, approved) | none: refused |
| D-20261225-0859 | 2026-12-25 08:59 | A store for container images of the project's own, at every site, is wanted in any case | 03-imagestore |
| D-20261225-0902 | 2026-12-25 09:02 | One HTTP library of atomos's own, the standard for every program and API: the best Rust base adopted, adapted and optimised, with TLS by OpenSSL, our HTTP/3 and compression, at least as fast and efficient as nginx; a reverse proxy built from it replaces Traefik, with encryption at our full level (no 128-bit exception). Replaces 'Traefik stays' of D-20261224-1402 | 00-httpcore |
| D-20261225-0907 | 2026-12-25 09:07 | The central print service runs in k3s, one at each site, and the desktop keeps its copy of a job until it is printed (approved) | 05-printstore |
| D-20261225-0907-2 | 2026-12-25 09:07 | Printing: whether a job has to be released is configurable, through the API and later its web interface; without it a job prints at once. Every printer belongs to a printer group, and groups are what is published and chosen; a group sends a job to a fixed printer or to the one that is free; one may also choose a single printer or several groups at one's own computer. Presets belong to it, and everything usual for such a service | 05-printstore |
| D-20261225-0911 | 2026-12-25 09:11 | Container images of what belongs to atomos are delivered with atomos as files and updated with it, no registry needed for them; atomos's own services rest on a minimal base image of atomos's own build (glibc, OpenSSL and the other libraries it builds anyway); a registry, configured right by default, is for packages from elsewhere | 03-imagestore |
| D-20261225-0911-2 | 2026-12-25 09:11 | No study of a way from source code to a running application | none: refused |
| D-20261225-0911-3 | 2026-12-25 09:11 | The code of foreign container packages such as CloudNativePG is analysed for what we can learn, and what atomos has forgotten or still lacks is listed for him | 01-platformgaps |
| D-20261225-0913 | 2026-12-25 09:13 | Secret deletion of backups isn't detected by checks of atomos's own (too much effort): the answer is S3 with Object Lock, which atomos recommends; where a backup target doesn't support it, atomos warns expressly. Amends Q-467's condition of a backup's size or risk. | 47-externalcopy |
| D-20261225-0915 | 2026-12-25 09:15 | Identity needs no way of its own to choose who writes: PostgreSQL's one primary is the writer, every instance of Identity writes through it. The advisory lock of Q-347 and an election among Identity's instances both fall | 47-identitypg |
| D-20261225-0915-2 | 2026-12-25 09:15 | atomos generally recommends an S3 store outside the house; backing up wholly inside is possible too, but atomos cannot enforce a protection against deletion there: that is always an outside authority | 47-externalcopy |
| D-20261225-0919 | 2026-12-25 09:19 | atomos on other systems confirmed: one archive, no packages, it brings all it needs itself, looks for a new version before a build, and has a command 'atomos update'; what it brings is fetched and kept so that it wastes no space and builds fast; the installation says itself, by system, whether an administrator is needed | 05-hoststore, 05-hostselfupdate |
| D-20261225-0925 | 2026-12-25 09:25 | RSA with 2048 bit allowed for Secure Boot alone (R1): a named exception for the keys firmware verifies at boot; every other signature keeps the strong level | 05-bootkeysets |
| D-20261225-0926 | 2026-12-25 09:26 | The diagnostic log is kept on the device (B3), persistent, for the report after a crash | 01-diagnosticdetail |
| D-20261225-0926-2 | 2026-12-25 09:26 | The operators of the preset time servers aren't asked for permission (E6, r57-2) | none: refused |
| D-20261225-0926-5 | 2026-12-25 09:26 | The update service may always ask the time service of its machine (E2) | none: 01-timeservice, started |
| D-20261225-0926-6 | 2026-12-25 09:26 | No deb or rpm packages of atomos any more: what builds them is removed; whether a cargo plugin should produce the release archive is checked; atomos is searched regularly for what became obsolete or can be shortened | 06-onerelease |
| D-20261225-0931 | 2026-12-25 09:31 | dconf is replaced by an own store of settings in Rust: safer (a program changes its own settings only), faster, smaller, compatible with programs that use dconf. Replaces D-20261225-0926-3 (dconf kept and built) | 00-settingsstore |
| D-20261225-0931-2 | 2026-12-25 09:31 | Whoever changes atomos or a base part may publish images: with a key of their own that signs their own atomos version; a management plane accepts only images built with the same atomos version as itself (E5, replaces the proposal of refusing to publish) | 03-ownbuild |
| D-20261225-0932 | 2026-12-25 09:32 | The own settings store that replaces dconf is built unless its study finds a big problem with it; such a problem is put to him before anything else is done | 00-settingsstore |
| D-20261226-1633 | 2026-12-26 16:33 | A test that is too slow and otherwise green no longer stops a landing: the coordinator decides alone whether a line lands with tests red by time only, now and later, without asking each time. Condition: every such test is kept on a list that is really worked through, and is made fast soon after. Speed itself stays a hard goal, everything at its best at 1.0. Answers tj-2: land3 (fbcd013c92) lands with its four time reds. A red by function blocks as before. | none: the coordinator, each landing |
| D-20261226-1638 | 2026-12-26 16:38 | The own UI library's design and plan are approved for now, without accessibility: nothing for blind, deaf or otherwise disabled people is built, planned or tested: no screen reader, no AT-SPI bridge, no access bus, no accessibility tests. Colours: Adwaita's scheme stays as it is and serves as atomos's design. Developer experience and testability get everything that is possible; performance, stability and security count alike. The library runs on our desktop only and with Wayland only, so that much code is saved. Answers ui-F7 and replaces D-20261224-1434-4 (screen reader after 1.0). F1, F2, F6 and the other single questions stay the owner's. | none: uirecord once F1, F2 and F6 are answered; the coordinator sweeps the briefs now |
| D-20261226-1648 | 2026-12-26 16:48 | ureq-proto is adopted for HTTP/1.1 and made ours, as h2 is for HTTP/2. Everything adopted, HTTP above all, is of one piece: one style, one spelling, one way of building, modern, working together cleanly. Old legacy is supported no longer, in general. Security, performance and stability are optimised to the extreme. | 02-httpmessages |
| D-20261226-1648-2 | 2026-12-26 16:48 | Zfs::create: the second check whether a device already holds something is made real again; nothing may be overwritten without a check. | folds2 |
| D-20261226-1651 | 2026-12-26 16:51 | ui-F1 (a): the graphics exception atomos-graphics serves the applications too: one crate, one place for the calls into Mesa (about 17 more), each site by our unsafe rule. Requirement: graphics performance excellent and support complete on every modern card the kernel supports, Intel, AMD and NVIDIA, each with its open-source driver; as safe and sound as possible. | none: uirecord and uirenderer1, once F2 and F6 are answered |
| D-20261226-1654 | 2026-12-26 16:54 | Every application of a person runs as a user of its own (ui-F6 a). The mechanism (temporary users of systemd, fixed numbers, or another) is the coordinator's choice alone, by performance, security and stability; it answers su-2's mechanism with it. Condition: the person notices nothing on the desktop and everything works smoothly. | 00-appaccounts, 01-appnumbers |
| D-20261226-1655 | 2026-12-26 16:55 | The users of applications are fixed numbers per person and application, given by our own rule, as Android does: no accounts, shown in no login and no list of users; they exist as numbers by which the kernel separates the applications. | 00-appaccounts, 01-appnumbers |
| D-20261226-1658-3 | 2026-12-26 16:58 | The order in which applications move to our own interface library is the coordinator's to choose (ui-F5). Chosen: Files after the Calculator, because it holds nearly every hard part. | none: uifiles briefs of the library plan |
| D-20261226-1659 | 2026-12-26 16:59 | Personal folders on an encrypted disk: no service that puts their owner right at every start (in the owner's view a mere patch); it is done properly. Read as: the owner is set once, when the folder is made, and stays in the file system; the person's data is opened at the person's login (M6.27), which is brought forward. Until then the combination stays refused. | encryptedhomes |
| D-20261226-1701 | 2026-12-26 17:01 | No stopgaps, ever: everything is solved soundly, by the system's own fitting facilities; no interim form is built or proposed. | 03-stopgaps |
| D-20261226-1702 | 2026-12-26 17:02 | Every face our languages and the web need, and colour emoji, are part of the desktop's image (ui-F3 e (a): about 26 MB). | 02-fontfaces |
| D-20261226-1705 | 2026-12-26 17:05 | The System Monitor may end services of the machine too, with an administrator's rights (su-3 a): Unix's rights model is never passed by. Processes at ours behave and are visible as on every other Linux; nothing is hidden from the person. | 04-monitorcontrol |
| D-20261226-1707 | 2026-12-26 17:07 | Questions about single files of Debian's in our images are no longer his: we leave Debian anyway. What atomos already does itself may leave the image (als-1, both parts: the second set-up of the sound card, NetworkManager's script-runner file), each proven by a check; Q-598 yields to that. | alsarestore |
| D-20261226-1708 | 2026-12-26 17:08 | The update acceptance test proves that a machine starts the newest published version with real later builds; no test capability that re-stamps and re-signs a built image is added | foldtrainb |
| D-20261226-1710 | 2026-12-26 17:10 | syn-1: the kernel's fault under a connection flood is prepared for its developers: first whether it is known already, then the report with the best possible mend beside it. The owner reads it and sends it himself; nothing goes out before. | 02-kernelsynreport |
| D-20261226-1712 | 2026-12-26 17:12 | pr-1: a company's own certificate authority with an RSA key of 2048 bits is refused by default, since it is below the standard; a person may acknowledge it and let it in, without any date. | 04-rootsacknowledged |
| D-20261226-1714 | 2026-12-26 17:14 | ui-F2: our applications draw on the graphics card alone, the views of security among them; there is no processor renderer. The aim is a fluid, professional desktop among the very best. Which build of Mesa carries it is the coordinator's to choose. | none: uirecord, queued now |
| D-20261226-1715 | 2026-12-26 17:15 | cl-1: no text login on any console, the serial line of virtual machines and servers among them; messages and the vault's passphrase prompt stay there. Administration is by SSH. | 03-nologinserial |
| D-20261226-1715-2 | 2026-12-26 17:15 | No processor rendering in anything atomos ships, not as a fallback either (again, in writing). So atomos test of an image with a screen needs a render node on the host, and says which to load where none is there (vgem-1 a, the coordinator's reading). | 01-gpurequired |
| D-20261226-2058 | 2026-12-26 20:58 | Code that only a booted machine reaches may be put on ci/coverage-machines.tsv by the coordinator, for the present entries and all later ones of this kind: only where no other test can reach it, measured as run on the machine, confirmed by a second, independent check, the sum reported to the owner. And they must really be solved: the list is no resting place, each line is really run and held by a test on the machine, the other unreached lines get ordinary tests. The owner agreed on 2026-12-26 at about 21:03, on the condition that the entries really are solved. | covertestd |
| D-20261226-2059 | 2026-12-26 20:59 | Addition to D-20261226-2058: the tests that hold the listed lines need not come at once but at the point that suits the order of work best; each has a carrier and a date so that it foreseeably happens, never 'some day' (the owner, 2026-12-26 about 21:05). The coordinator's date: 2027-01-15; after it the check refuses the row. | covertestd |
| D-20261226-2101 | 2026-12-26 21:01 | clip-1 = (b): our own apps always mark what they copy as secret and it never enters the clipboard's history; the desktop does not guess from the last field; condition: checked that Chromium, the one foreign app, does the same (the owner agreed in principle on 2026-12-26 at about 21:09, on that condition) | copiedsecrets |
| D-20261226-2106 | 2026-12-26 21:06 | Software of a person's own reaches atomos only as a finished container image: named from a registry, or built on their own computer and handed to atomos for the build. atomos never builds it from source. atomos's inner image store serves its own machines and as a cache, is never exposed to people and takes no push. Whoever needs something in the system itself changes it by the commands and modules atomos gives them, and may bring Python or the like in that way | 03-imagestorerecord, 02-localimage |
| D-20261226-2153 | 2026-12-26 21:53 | Priority 0: atomos's building blocks use each other everywhere. Each core technology (HTTP for the reverse proxy, all APIs, S3 and everything HTTP; the UI library for the apps and the desktop; and so on) is found, named and exists once; nothing is coded twice, imported twice, or taken in as a dependency where we have it ourselves. It holds for new code and for all code already written, and is always checked; where it is not so the coordinator solves it properly on their own. | 00-coretech-r1 |
| D-20261226-2224 | 2026-12-26 22:24 | Research how atomos becomes free of GLib, GIO, GStreamer and the desktop's other C bindings, fully and cleanly in Rust: GStreamer's job in our own engine with the codecs from FFmpeg as a rough plan, a better one welcome; D-Bus the protocol stays, as Chromium uses it | 00-glibexit, 00-ownmedia |
| D-20261226-2239 | 2026-12-26 22:39 | Examine a browser with atomos's own surface on Chromium's engine, as fast as plain Chromium, the parts touching desktop and system provided by atomos; and Chromium built without GLib and GIO, so that their libraries need not be compiled for it | 00-ownbrowser |
| D-20261227-0040 | 2026-12-27 00:40 | Apps start really fast in spite of all the separation, for a fluid experience; the whole start is optimised to the utmost | 01-appstart |
| D-20261227-0125 | 2026-12-27 01:25 | A server's management controller is read over IPMI (reads only: power supplies, fans, temperatures, chassis, its own network address), as the owner asked on 2026-12-05 when he listed the hardware readings, the IPMI/BMC sensors, temperatures, fans and power supplies among them. That answers K1 of 2026-12-24; M8.47 waits no more. | 04-bmcread |
| D-20261227-0926 | 2026-12-27 09:26 | atomos gets its own browser: Chromium's engine with a full surface of our own on our interface library, even where updates come later. The interface to Chromium is kept as small and stable as possible, tested, and adapted with automated help. Optimised to the utmost. Classic browser functions, best defaults, few settings, no Google account or services, media controls, printing and everything else fully integrated | browserdesign |
| D-20261227-0926-2 | 2026-12-27 09:26 | The browser has no extensions; a native ad blocker with current lists, protection against dangerous pages, HTTPS everywhere and every security feature of a modern browser are built in, in Rust wherever sensible | browserdesign |
| D-20261227-0926-3 | 2026-12-27 09:26 | The password manager gets a desktop app of its own on our interface library in GNOME's look over the planned API, a web app perhaps later; the browser fills, saves and updates logins from it by itself, without an extension | credentialsapp |
| D-20261227-0931 | 2026-12-27 09:31 | The surface of atomos's own browser takes GNOME Web (Epiphany) as its model and base, its assets included: study which functions it has and which make sense for us, take those, and add sensible ones of our own | browserdesign |
| D-20261227-0946-2 | 2026-12-27 09:46 | In the long run Unbound is replaced by a DNS service of atomos's own in Rust | routerown |
| D-20261227-0946-3 | 2026-12-27 09:46 | None of atomos's own commands may be slower or worse than GNU's: a hard requirement | 42-commandsoracle, 42-commandsdiffer, 42-commandssuites |
| D-20261227-0946-4 | 2026-12-27 09:46 | The browser's ad blocker is to be the fastest there is and to block everything quickly and well without breaking pages; Brave's engine optimised to the utmost, uBlock Origin as a very good source. The embedding of the engine's window is to be made clearly safer and by construction, without losing speed | browserdesign |
| D-20261227-0946-5 | 2026-12-27 09:46 | The tools for fonts and icons are atomos's own, in Rust | uifontindex |
| D-20261227-0958 | 2026-12-27 09:58 | Suricata is replaced by a detection engine of atomos's own, wholly in Rust: it takes Suricata's rules so that it is always up to date, learns from Suricata's code, leaves out what atomos does not need, is faster and more secure, and works perfectly with atomos's other parts | ownids |
| D-20261227-0958-2 | 2026-12-27 09:58 | The DNS service of atomos's own in Rust starts now, beside Unbound, and is compared with it until it is better, faster and more secure; then Unbound goes | routerown |
| D-20261227-1000 | 2026-12-27 10:00 | The ad blocker may build on Brave's code: read it, build on it, improve it and take the full performance out of it, compatible with uBlock Origin's lists and filter syntax; the very best (refines D-20261227-0946-4) | browserdesign |
| D-20261227-1034 | 2026-12-27 10:34 | k3s is compiled by atomos from its official release source instead of being taken as its makers' finished program, and so are QEMU, swtpm and the UEFI firmware (edk2) that atomos's own virtual machines need | 05-k3sparts, 05-k3sparts2, 06-k3sfromrecipes, 03-servertranche |
| D-20261227-1044 | 2026-12-27 10:44 | PAM is to be replaced by atomos's own login in Rust, but only after an exact study shows that everything depending on it works without trouble | clibsleft |
| D-20261227-1044-2 | 2026-12-27 10:44 | Access control lists stay | clibsleft |
| D-20261227-1045 | 2026-12-27 10:45 | Bluetooth is left out of atomos 1.0 wholly, for security: no BlueZ, no driver loaded, no page or switch, no Bluetooth codecs; replaces D-20261222-1240 | bluetoothout |
| D-20261227-1045-2 | 2026-12-27 10:45 | hostapd is out of 1.0: the wired 802.1X authenticator on router ports is atomos's own in Rust; Wi-Fi access points are not planned for 1.0; amends Q-448 and D-20261215-2325 | wiredauth |
| D-20261227-1045-3 | 2026-12-27 10:45 | util-linux is compiled by atomos, optimised, because systemd needs it anyway; what it brings is not rewritten in Rust | utillinuxkept |
| D-20261227-1051 | 2026-12-27 10:51 | NVIDIA graphics are not supported in 1.0; Intel and AMD get very good support with their open drivers; amends D-20261226-1651 and D-20261223-0556. The owner provides a laptop with AMD graphics in 2027 | nvidiaout, foldtrainb14 |
| D-20261227-1233 | 2026-12-27 12:33 | Kernel: every driver group proposed under krn-1 leaves our kernel: laboratory and measuring boards, InfiniBand and Fibre Channel, very old disk adapters, cluster file systems, disused network protocols, old bus systems, and TV receivers (cards and sticks). Further categories are gone through with the owner in the chat; the fewer drivers the better (security, build time). The owner agreed that all of it can be left out. | 03-kernelcut |
| D-20261227-1240 | 2026-12-27 12:40 | Kernel, categories of krn-2: old graphics cards (from before about 2013: radeon, gma500) and old framebuffer drivers, very old joysticks and the game port, tape drives, and parts for vehicles, industry and maker boards (CAN, 1-Wire, MTD) leave our kernel. Rule for hardware: normal laptops (touchscreen included), business laptops and PCs with the usual graphics cards are supported; special cases are not, on purpose, since their drivers are often badly kept. Xen, VirtualBox, Hyper-V, Chromebooks, Surface and Framework: open, the coordinator's view asked for. The owner agreed that all of these can go and that special cases are deliberately left unsupported. | 03-kernelcut |
| D-20261227-1254 | 2026-12-27 12:54 | Kernel, the rest of krn-2: atomos as a guest of VirtualBox, Hyper-V and Xen is not supported and their drivers and core code leave the kernel; KVM/QEMU, Proxmox and VMware stay (Q-425). Framework laptops yes, Microsoft Surface no, Chromebooks no. Standing: always look for further parts that could go because they are badly kept, not so secure, or not really needed, and propose them; the owner asked for that search to go on always. | 03-kernelcut |
| D-20261227-1327 | 2026-12-27 13:27 | Kernel drivers, the rule: atomos runs on x86-64-v3, so the kernel carries hardware of that generation and a little older (parts found on newer boards, expansion cards carried over). What is not PCI Express (or a bus in use today such as USB, Thunderbolt) leaves: PCI, AGP and older. He asked for a rough list of each of the four groups of krn-3 before the rest of them goes. | 03-kernelcut |
| D-20261227-1327-2 | 2026-12-27 13:27 | Before atomos builds a part itself, look at what the tools it already has can do, systemd first: what systemd does well stays with systemd; nothing is built twice; Debian's detours that are needless today go. | 02-systemdfirst |
| D-20261227-1338 | 2026-12-27 13:38 | krn-3: the four groups leave as listed to him (Wi-Fi b/g and other old chips, network cards older than PCI Express and old server cards, the unused network protocols with L2TP, the rarely used file systems). | 03-kernelcut |
| D-20261227-1338-2 | 2026-12-27 13:38 | File systems: ZFS, ext4, Btrfs, NTFS, exFAT, FAT, CD and DVD stay as decided; F2FS leaves (kernel and Q-636's list); XFS is supported on foreign disks and then with its user-space tools (xfsprogs) behind the mkfs/fsck dispatcher. Changes Q-636's f2fs and the earlier plan that XFS is never supported. | 03-kernelcut, 06-mediatools, 56-btrfsxfsjobs |
| D-20261227-1338-3 | 2026-12-27 13:38 | VPN: as a server WireGuard alone; L2TP is not supported in any form. Which client types beyond WireGuard, OpenVPN and OpenConnect's (D-20261223-0652-3): IPsec/IKEv2 asked as vpn-1. | 12-vpnclients |
| D-20261227-1351-3 | 2026-12-27 13:51 | Phones by USB: an Android phone is plugged in and its storage is reached in the file manager, over MTP, after 1.0 (D-20261228-0305-3). F2FS stays out: the phone hands files over MTP, not its file system. iPhones: whether and how is open until the study. | 03-phonefiles |
| D-20261227-1526 | 2026-12-27 15:26 | The kernel keeps Intel and AMD sound, HDMI sound, USB sound and ordinary webcams (krn-4). Television, satellite and radio receivers, FireWire sound and old sound cards go. Capture cards: he asks what is meant; open. | 03-kernelcut |
| D-20261227-1526-5 | 2026-12-27 15:26 | Upkeep is written down as working processes for everything there is and everything to come, down to the last detail, and automated as far as it goes. Checks are professional and cover classes of faults; no gate for a single careless slip. Priority 0. | 00-upkeepstudy |
| D-20261227-1526-6 | 2026-12-27 15:26 | Rights and separation of every program are set everywhere and consistently: security as high as it goes, never in the person's way, nothing lost in function or speed. The coordinator sees to it himself. | 00-confinementwhole |
| D-20261227-1526-7 | 2026-12-27 15:26 | Before any question, and before any answer to a work session, every past decision on it is looked up. A recommendation that departs from a decision says so, and names what changed since. His decisions and rules may always be questioned that way. | none: applied at once by the coordinator |
| D-20261227-1526-8 | 2026-12-27 15:26 | The intrusion detection keeps reading a copy and cuts connections right after (ids-1): no connection waits for it (Q-457, F54 stand). He asked whether the recommendation had changed: the coordinator withdraws his own of 11:00. | 03-idsprotocols |
| D-20261227-1526-10 | 2026-12-27 15:26 | Checksums in the build program by our own building block through OpenSSL, no foreign command started (dig-1). | 03-digestvalue, 06-checksumleaf |
| D-20261227-1526-11 | 2026-12-27 15:26 | Device keys are made at the installation, which does not go through without them; none is ever made anew silently later (st-6). | 01-madeonce, 05-setupbundle, 04-deviceproof, 01-tpmsigner, 02-hostidentitykept |
| D-20261227-1526-12 | 2026-12-27 15:26 | Google's protection against dangerous sites is on by default in our browser, as it is safer, and can be switched off (web-1). Replaces 'nothing to Google' for this one service. | 05-websafety |
| D-20261227-1526-13 | 2026-12-27 15:26 | The browser has settings of its own, set centrally in the atomos YAML; Chromium's policies are no longer looked at (web-3). | 05-webmodule |
| D-20261227-1526-14 | 2026-12-27 15:26 | The browser is called Web, with a globe (web-4). | 03-webengine2 |
| D-20261227-1526-15 | 2026-12-27 15:26 | uBlock's substitute scripts are taken in the way that is best for the architecture; the part that needs it may stand under the GPL (web-5). | 05-webfilterres |
| D-20261227-1526-16 | 2026-12-27 15:26 | No substitute until our browser stands: nobody uses atomos before 1.0; Chromium serves measuring and testing alone (web-7). | 03-webengine2 |
| D-20261227-1526-17 | 2026-12-27 15:26 | The browser's defaults (web-8): pages preloaded, private windows, developer tools on; camera, microphone and place ask through the system's own dialog; unencrypted pages open after a warning; certificate faults passed only for devices in one's own network. | 05-webmodule |
| D-20261227-1526-18 | 2026-12-27 15:26 | Speedometer, JetStream and MotionMark may be downloaded and become part of the CI, with other tools that are the market's standard for speed and security. | 01-webmeasure |
| D-20261227-1526-19 | 2026-12-27 15:26 | Signing out, restarting and shutting down happen at once where no program has open work; otherwise the person is asked (cl3-1). | 04-sessionends |
| D-20261227-1526-20 | 2026-12-27 15:26 | The sign-in screen offers 'Forgot password?': recovery key and a new password; after an administrator's reset it asks for the key too (cl3-2). | 05-forgottenpassword |
| D-20261227-1526-21 | 2026-12-27 15:26 | Do not disturb as in the newest GNOME: a switch in the quick menu and in Settings (cl3-3). | 04-quicksettingstiles |
| D-20261227-1526-22 | 2026-12-27 15:26 | An app whose service is missing enters the image only when it works; the Camera leaves for some weeks (cl4-1 b). | 04-appservices |
| D-20261227-1526-23 | 2026-12-27 15:26 | Units follow one fixed rule without a switch: memory GiB, disks and files GB, network bits per second (cl1-1). In general few settings: atomos ships the best, newest and safest standard. | 03-quantities |
| D-20261227-1526-24 | 2026-12-27 15:26 | Archive Manager goes into Files (cl2-2): no archive options, folders kept, one question for equal names, e-books and Word files are no archives. | 05-archivesinfiles, 05-archivehandover |
| D-20261227-1526-29 | 2026-12-27 15:26 | No Fonts and no Characters app (app-1). Fonts can be brought into an image by a module. | 04-imagefonts |
| D-20261227-1526-30 | 2026-12-27 15:26 | Accounts (cl5-3): people come from Identity, or are fixed in the YAML with a password, or without one and then cannot sign in, or choose their password at their first sign-in. Nothing more; no provisional password. | 07-setuppersons |
| D-20261227-1526-33 | 2026-12-27 15:26 | Unsafe code: the coordinator decides alone, after searching for the best way: only where it is needed or clearly better, well enclosed, tested, reasoned, tidy in the crates; never to paper over something (0286, lk-2). | 00-lostkeys, 03-coverseam |
| D-20261227-1526-37 | 2026-12-27 15:26 | No help for moving databases or storage from other providers (pg-2). | 47-primarysite2 |
| D-20261227-1526-38 | 2026-12-27 15:26 | Graphics for server applications, artificial intelligence included, on the one kernel (pg-5). | 40-kubevirtdevices, 45-kvmplugin2 |
| D-20261227-1526-39 | 2026-12-27 15:26 | KubeVirt and PostgreSQL come as the makers' finished images. | 47-kubevirt |
| D-20261227-1555 | 2026-12-27 15:55 | Capture cards for a slot in the machine go from the kernel too; USB ones that act as a webcam stay. | 03-kernelcut |
| D-20261227-1555-3 | 2026-12-27 15:55 | The time zone is set in the YAML, either dynamic or fixed; where a machine provides services, atomos recommends a fixed one. | 00-languagestudy |
| D-20261227-1555-5 | 2026-12-27 15:55 | Google Safe Browsing on by default is fine for an open source project; whoever uses atomos commercially sees to an agreement with Google themselves. | 05-websafety |
| D-20261227-1555-7 | 2026-12-27 15:55 | Freedesktop's conventions are kept only where they make sense or Chromium's engine needs them: only our own programs and our own desktop are supported, so one way, more modern and safer. The old transfer encryption for passwords is to be looked at anew under this (0242). | 03-ownsecretway |
| D-20261227-1555-10 | 2026-12-27 15:55 | Applications get more copies under load and lose them again, within a bound the operator sets; atomos does as much as possible by itself, the project sets the frame (pg-3). | 03-morecopies |
| D-20261227-1555-11 | 2026-12-27 15:55 | Brightness, volume, mute, airplane mode and every special key a keyboard may have (media, calculator, screenshot and the rest) work; brightness and airplane mode are kept over a restart (systemdfirst F3 a). | 02-mediakeys, 03-systemdrecipe2 |
| D-20261227-1555-12 | 2026-12-27 15:55 | The filter program that sits right behind the network card and drops floods of connection and address requests before they cost processing time is kept only where it brings really large gains and is thoroughly tested; the coordinator gives his estimate of that and decides on it | 05-ownxdp, 06-xdpwhere |
| D-20261227-1708 | 2026-12-27 17:08 | Why a computer, an app or a service is slow is shown whole, in the Grafana dashboard of the single machine and at any time in the Resource Monitor (desktop and resmon), which follows that dashboard; every reading a machine gives can be read there; easy to understand, and problems are found and highlighted by themselves | 00-whyslow, 07-resmonviews, 07-resmonresources, 07-resmonresources2, 07-dashboardpages3 |
| D-20261227-1912-2 | 2026-12-27 19:12 | One collector on every machine gathers all core metrics and atomos's own; it feeds Grafana, and the Resource Monitor and resmon turn to the same collector and see what their permission allows, showing and judging the same; nothing is read or analysed twice. Every core metric for every case is in both. The graphs glide instead of jumping, with no more samples than sense asks. The form may be challenged by a better one. | 03-collectorunit, 04-readingsstream, 04-readingsstream2 |
| D-20261227-1912-3 | 2026-12-27 19:12 | Grafana names the programs that run on a machine as the local Resource Monitor does (amends decision 0122 for the names of programs). | 03-metricnames2, 04-readingsstream2 |
| D-20261227-1912-6 | 2026-12-27 19:12 | The Calculator has sensible defaults with which everything is fast; a higher precision is a person's choice in its settings. | 05-uicalculator1 |
| D-20261227-1912-7 | 2026-12-27 19:12 | The documentation is English and on the web alone at 1.0, not multilingual; there are no manual pages; --help is the only help in the terminal. | 05-manpagesout, 30-clapremoval |
| D-20261227-1912-8 | 2026-12-27 19:12 | New pace target: 200 work-days a day, with everything running side by side as far as it goes. | none: the coordinator |
| D-20261227-1936 | 2026-12-27 19:36 | elfutils is compiled from its official release, with an exception for the one hardening flag its code cannot meet (-fstrict-flex-arrays), rather than rebuilt in Rust; the choice between the two he left to the coordinator's recommendation. | 03-mesarecipe |
| D-20261227-1936-2 | 2026-12-27 19:36 | The security barrier at boot that fails halts the machine at once: no second try. D-20261223-0809-3 stands (r84-2). | none: built |
| D-20261227-1953 | 2026-12-27 19:53 | Foreign Rust libraries: harfrust, jiff, libc, memchr, serde and skrifa stay; what the list proposes to drop is dropped, and the coordinator decides alone whether it goes into something atomos has or a small crate of its own. | 03-ownsmallparts, 03-owntestparts, 03-ownnetlink |
| D-20261227-1953-2 | 2026-12-27 19:53 | Own loader for the network filter programs (aya and aya-obj go); quick-xml, thiserror and tracing are replaced by atomos's own XML, error and event libraries. | 03-ownbpfloader, 03-ownxml, 03-ownerrors, 03-ownevents |
| D-20261227-1953-4 | 2026-12-27 19:53 | PDF pages are drawn by the graphics card; the processor draws only where that truly makes sense. | 00-documentrecord, 01-geometryadopt, 01-cardcoverage, 01-pagesoncard1, 01-pagesoncard2, 01-drawingworker |
| D-20261227-1953-7 | 2026-12-27 19:53 | Tools that are not shipped may use what large projects use: mdbook and its followers, regex, toml, syn, quote, proc-macro2, afl stay; proptest stays in tests. | 03-dependencypolicy |
| D-20261227-2012-2 | 2026-12-27 20:12 | PDF and all desktop drawing only on the graphics card, no processor path: servers carry no desktop. vello_cpu and kurbo leave. | 00-documentrecord, 01-geometryadopt, 01-cardcoverage, 01-pagesoncard1, 01-pagesoncard2, 01-drawingworker |
| D-20261227-2012-3 | 2026-12-27 20:12 | Brotli stays readable; its Rust library is a third party's translation of Google's, so it is taken into atomos. libinput stays, a C library linked, with a binding of atomos's own. | 03-ownsmallparts, 00-cbindings |
| D-20261227-2012-4 | 2026-12-27 20:12 | What atomos does not take over stays an ordinary dependency from its makers, with the supply chain secured; not laid into the monorepo (PF1). | 00-upkeeprecord, 03-dependencypolicy |
| D-20261227-2100 | 2026-12-27 21:00 | Printing: every printer is supported, and every job is sent as raster, never as PDF (printers cannot be relied on to read PDF). The print service turns pages into raster without needing a graphics card: atomos's own drawing library gets a processor path for this one case. Drawing on the desktop stays on the graphics card only. | 07-printraster, 00-documentrecord, 01-tileraster1, 01-tileraster2, 01-printdrawer, 01-printerraster |
| D-20261227-2102 | 2026-12-27 21:02 | Drawing PDF and printing must always be fully clean and stable: no makeshift and no add-ons bolted to the side, thoroughly tested, inventive, only the very best is accepted; ultra important. | 00-documentrecord, 07-printraster, 07-printraster2 |
| D-20261227-2253-2 | 2026-12-27 22:53 | A machine others depend on without a UPS is warned of; the thresholds are the coordinator's, chosen by size and by what depends on the machine (K2). | 47-upsdeclared |
| D-20261227-2253-3 | 2026-12-27 22:53 | The better protection of copied secrets, all three parts: the system clears them after two minutes; a shown password's selection is not pasted by the middle button elsewhere; a program gets a copied secret only after a click or key in it (cso-1..3). | 03-secretselectionend |
| D-20261227-2253-4 | 2026-12-27 22:53 | The one collector may see every program of the machine; it only reads (oc-2). | 03-metricnames2 |
| D-20261227-2253-5 | 2026-12-27 22:53 | No man pages and no manual from the network for foreign programs: --help alone, in English (man-1). | 05-manualsout |
| D-20261227-2253-8 | 2026-12-27 22:53 | The screen keyboard is not in 1.0; it may follow later. Replaces D-20261227-1526-27. | 03-screenkeyboard |
| D-20261227-2253-9 | 2026-12-27 22:53 | Phones: Android alone, after 1.0 (D-20261228-0305-3); iPhones wholly out. Cameras: only as ordinary storage (exFAT cards), no camera protocol. | 03-phonefiles |
| D-20261227-2253-11 | 2026-12-27 22:53 | git, VS Code and the like keep their credentials in the person's password store (ownsecretway F1 a); the whole of it, SSH keys and certificates and the development environments' link to the store, is to be designed safe and easy, for tools atomos does not know as well. | 03-ownsecretway |
| D-20261227-2253-12 | 2026-12-27 22:53 | Older key exchange with foreign servers only as an acknowledged exception, named (r88-q1 b). | 03-highestexchange |
| D-20261227-2253-13 | 2026-12-27 22:53 | Package S may land with the warning that a TPM machine's backup opens only on that machine, provided the escrow really follows (by 2027-03-22) and quality does not suffer (Q-719 a); integrating comes first now. | 05-keyescrow |
| D-20261227-2253-14 | 2026-12-27 22:53 | A person's and a machine's local settings lie on top of the image, can be seen as such, and stay across every update. | 04-selectionsservice, 04-selectionskeyboard, 01-prefsdefinitions |
| D-20261227-2253-15 | 2026-12-27 22:53 | Program names in Grafana are kept longer than seven days; seven days is too little (oc-1; his words of 2026-12-27 in the chat, with the thresholds bundled and changeable). | 03-metricnames2, 04-readingsstream2 |
| D-20261227-2253-16 | 2026-12-27 22:53 | There is only help, and it is in English; the whole command line is always in English. Only the keyboard and the time zone can be changed there, which is quite normal. The time zone is dynamic, the keyboard is dynamic too; all of it must be settable, and for that we need command-line tools as well, so that it works not only in the graphical interface but on the command line, on a server for instance, when another keyboard is plugged in. And with such settings, hence our settings daemon, it should possibly be persistent as well; we should consider whether we can manage to make such things persistent with a settings daemon. | 04-selectionsservice, 04-zoneautomatic |
| D-20261227-2310-2 | 2026-12-27 23:10 | An administrator's key is a file with a password, no warning for want of a hardware key; hardware keys for administrators may come after 1.0. | 00-scopecut |
| D-20261227-2310-3 | 2026-12-27 23:10 | No BIOS updates from Microsoft's catalogue (vf-2): a patchwork. | 00-scopecut |
| D-20261228-0305 | 2026-12-28 03:05 | The line rustdocflags = target-cpu=x86-64-v3 enters .cargo/config.toml of imagelibraryrecord; the coordinator enters it (done 03:07). | imagelibraryrecord |
| D-20261228-0305-2 | 2026-12-28 03:05 | systemd's unneeded parts may be left out where that is clean; whether it is, the coordinator decides. A change of systemd's parts must be seen before an atomos release carries that systemd version, never after. | 03-systemdrecipe2, 06-firstimage |
| D-20261228-0305-3 | 2026-12-28 03:05 | Android phones after 1.0. | none: after 1.0 |
| D-20261228-0305-4 | 2026-12-28 03:05 | A new administrator is valid only once an existing one has signed. | 01-onepermregister |
| D-20261228-0305-5 | 2026-12-28 03:05 | A development environment is closed off: its own home, only folders a person shares, between environments and, under stronger separation, with the host. The coordinator works it out. | 24-envidentity, 25-envdesktop |
| D-20261228-0305-7 | 2026-12-28 03:05 | No command lshardware (replaces D-20261223-0444 there). Every hardware specification, health state, temperature and sensor that can be read reliably is shown in the Grafana dashboards, in the resource monitor and in its terminal form, all with the same information from the one central library. | 40-hardwarelibrary, 40-hardwarecompleteness, 50-resourcemonitorcli, 06-statushardware |
| D-20261228-0320-2 | 2026-12-28 03:20 | Firmware updates are left out entirely before 1.0: no registry, no LVFS, no capsules, no NVMe, graphics or peripheral firmware; a BIOS update is done at the machine. Looked at again after 1.0 (replaces D-20261228-0305-8). | firmwarerecord |
| D-20261228-0320-3 | 2026-12-28 03:20 | Every permission question, in development environments as everywhere (passwords, keys, camera, microphone, every access), offers allow once and allow always, as on a phone; the user decides (replaces the rule of 2026-12-24 that SSH use in an environment is asked every time). | 12-consentservice, 32-credentialagent, 24-envidentity |
| D-20261228-0320-4 | 2026-12-28 03:20 | A person's own secrets for the software they develop (API tokens) are kept by atomos and reach programs in a development environment by one way that works for every program, without changing programs or their configuration. | 05-secretdoor, 06-secretvariables, 02-secretfinder, 05-consolemask |
| D-20261229-0216 | 2026-12-29 02:16 | Just because something lands here while not all tests are green does not mean that it is a problem in principle. One has to divide: test runs that can be repeated quickly and easily are fine. Test runs that are lengthy should first be taken as knowledge, and then, if need be, at least up to 1.0, be fixed at least that far before a release is made. We make a release, the first one, only at 1.0. That means everything must be fixed by then, and then there can be extra workers who take care of only that, so that the state is nonetheless already in and can be built on. | none: a rule of the landing until 1.0, no block builds it |
| D-20261229-0221 | 2026-12-29 02:21 | Landing until 1.0: before a landing the exact tree proves what is quick or cannot be repaired afterwards; coverage, replay, flakes, the rest of the QEMU stage and stage 3 run on develop right after. A quick red is repeated five times alone and mended; a long one lands with a row in the list of open reds and a worker within the hour. Never lands: what does not build or start, loses data, breaks security itself, or reddens the other lanes. Ends at 1.0, whose release is refused while a row is open. It replaces the rule that every gate must exit with 0 for develop, not for a release. Amended 2026-12-30 by the coordinator, until 1.0 (D-20261230-1900, D-20261230-1920-6, D-20261230-2313, D-20261227-1953-6): from the third cut of the landing line on, landings reach develop in waves, and the exact tree proven before develop is the wave's last tree, on which the generators, derive, the fold check, workspace clippy, contract, docbuild, the fuzz check, stage 1 with its secrets check, the short start set and the security modules of every crate a landing of the wave edits run; each block still proves its own crates before develop, while the tests of the changed crates and of those depending on them over the joined tree, the rest of the QEMU stage and the instruction count of atomos validate run on develop after the landing, beside coverage, replay, flakes and stage 3. A red found there gets its row in the list of open reds with an owner's lane at once, and the next wave does not wait for it; a red that turns the other lanes' runs red goes before all other work. What never lands stands as above. | 00-landuntilone, foldtrainb4p3, 03-processtexts |
| D-20261229-0227 | 2026-12-29 02:27 | No compatibility with GNOME or Debian for its own sake: where neither Chromium's engine nor a published standard foreign programs need asks for it, atomos takes the more modern, smaller, better form that fits its own parts (network manager and all else). The sound server is settled by D-20261229-0241-2: PipeWire stays. | 02-pipewireonly |
| D-20261229-1109 | 2026-12-29 11:09 | Every public, official test collection (the W3C's XML suite first) is fetched by our CI in its current version and always tested against, for everything we build; one behind an account, a payment or terms is asked first | 01-publicsuites |
| D-20261229-1109-2 | 2026-12-29 11:09 | Anything of Debian may be downloaded at any time without asking, the two comparison texts of its rebuilders among it | toolchaindebian |
| D-20261229-1109-5 | 2026-12-29 11:09 | The desktop has several workspaces in any case, and the top left corner shows which workspace is the current one. | 07-uiportshell2 |
| D-20261229-1128 | 2026-12-29 11:28 | Touchpads: a press on the right side of the pad is a right click by default, and two fingers stay one too; both at once, no setting (the owner, 2026-12-29 11:30, being used to the right side and content that two fingers stay). | 00-secondaryclick, 01-libinputbinding |
| D-20261229-1147-2 | 2026-12-29 11:47 | The settings people change and the applications people use are collected automatically, never asked for, and shown in Grafana as part of the fleet's management, for its statistical evaluation; a selling point of atomos. | 05-preferencestatistics, 05-preferenceplane |
| D-20261229-1147-3 | 2026-12-29 11:47 | No parental control: a child gets an account without administrator rights, and an administrator installs for everyone. | none: built |
| D-20261229-1147-4 | 2026-12-29 11:47 | One installer only, in the terminal, never a graphical one (it would need a graphics card); English at 1.0. | 06-setupdialogue |
| D-20261229-1147-5 | 2026-12-29 11:47 | Boot screen, the same on every machine: the maker's logo stays until the terminal or the desktop is there and nothing is shown; only an error takes the logo away, on a black screen; everything else is in the log. A security stop shows its reason the same way until the machine is switched off. | 03-consolepolicy |
| D-20261229-1147-6 | 2026-12-29 11:47 | No emergency access on a running system's screen, only through the installer, which gets real rescue functions (opening the vault and the disks among them), thought through by the coordinator. | 06-setuprescue |
| D-20261229-1147-7 | 2026-12-29 11:47 | An SSH sign-in on a server starts no personal background services; settings are synchronised only where something consumes them (the shell's on a server). | none: the coordinator briefs it |
| D-20261229-1147-8 | 2026-12-29 11:47 | A new version is signed by the owner himself with the release key, with a backup key at most; no small signing computer signs it. [amended 2026-12-31 by the coordinator, decisions-r26 N3 (b): the registrar had widened the text by also excluding anything automatic; the owner named his key, a backup key and no small signing computer, and the making of a release around his signature is automated as far as it goes (D-20261229-2152-22)] | 02-ownersigns, 03-releasesigner, 03-releaseverdict, 05-releasegaps |
| D-20261229-1147-9 | 2026-12-29 11:47 | atomos chooses the order of updates across a project by itself, by rules from the project's configuration and infrastructure; the coordinator thinks all cases through. | 05-projectmodel1, 05-updateorder1, 05-ordermigrate, 05-updatequiet, 04-updateanswer |
| D-20261229-1147-10 | 2026-12-29 11:47 | Closed parts for hardware support (Intel, AMD, codecs, microcode and the like) are always used where well maintained and sensible, for ever and without asking. No switch and no question: whoever builds an atomos image agrees, and the documentation says so openly. | none: the coordinator briefs it |
| D-20261229-1147-11 | 2026-12-29 11:47 | Images are built in the management; the way for images built elsewhere is the coordinator's to choose, signed by an administrator. | none: the coordinator |
| D-20261229-1147-13 | 2026-12-29 11:47 | WirePlumber is replaced by atomos's own part in Rust if the coordinator finds it right; upstream is not asked. | mediapolicy |
| D-20261229-1147-14 | 2026-12-29 11:47 | The systemd fault (a step at start given up in about 7 of 30000 starts) is not reported for now. | none: open |
| D-20261229-1147-15 | 2026-12-29 11:47 | The Ghent PDF Output Suite may be fetched by the coordinator itself; nobody asks the workgroup. | pdfcorpus2 |
| D-20261229-1147-17 | 2026-12-29 11:47 | TimeNL's time servers are used without asking. | none: standing |
| D-20261229-1150 | 2026-12-29 11:50 | Standing reviewers run 24 hours a day, several at once, and look critically for everything that can be better: security, speed, stability, function in the finished images, simplification and removal, interplay, and our own way of working; their findings are acted on, the coordinator asks only where unsure. | none: standing keepers |
| D-20261229-1205 | 2026-12-29 12:05 | A standing reviewer examines all decisions, built and to come, as one whole: conflicts, gaps, better ways, things built past their goal; never a patch. It keeps one text of the whole concept. | none: standing keeper decisions |
| D-20261229-1348 | 2026-12-29 13:48 | Encryption is the standard of every persistent pool, and persistent storage pools are ZFS alone; it is switched off only by an acknowledgement. A person's home therefore lies on a pool, never on a plain mount. | 04-encrypteddefault |
| D-20261229-1348-3 | 2026-12-29 13:48 | No warnings for parts that are not built yet: atomos is unpublished, and a question to the owner is how it shall be, never what is so today. The screen lock is built before a release (the start PIN struck by D-20261230-0009). [amended 2026-12-31 by the coordinator, decisions-r28 N3 (b): the sentence on the screen lock is the registrar's reading, with D-20261224-0550-3, of the owner's words that the warning is moot and that the work is planned and done; the first sentence is his] | none: the coordinator |
| D-20261229-1348-4 | 2026-12-29 13:48 | atomos's terminal interface library is its own, wholly in Rust, shared by every command line tool that draws (the installer, the resource monitor and others), and is judged by looks and use as well: every window size, resizing, terminal emulators and the bare console, stable, efficient, fast. | 01-tuiscreens |
| D-20261229-1348-5 | 2026-12-29 13:48 | No second mount of /usr. | none: nothing to build |
| D-20261229-1348-6 | 2026-12-29 13:48 | No SSH key for root: administration goes through the administrator's own access, on small devices too, unless a friction shows. | 02-rootloginclosed, 43-sshrights |
| D-20261229-1348-7 | 2026-12-29 13:48 | netlink-packet-core and netlink-packet-route are released without a last day; whether they are taken in as our own is the coordinator's to say. | none: foldtrainmends |
| D-20261229-1348-9 | 2026-12-29 13:48 | The Secure Boot test is on the evening of Friday 1 January 2027, not at 14:00. | none: 00-securebootday, done |
| D-20261229-1411 | 2026-12-29 14:11 | PipeWire stays, controlled by atomos's own policy in Rust; WirePlumber, GLib and Lua go. The one crate that binds PipeWire's C plugin interface (SPA) for the sound cards is granted: complete, stable, fast, safe, its unsafe code in that crate alone. | mediapolicy |
| D-20261229-1411-2 | 2026-12-29 14:11 | One owner for each thing in media: PipeWire is the one way to every microphone, loudspeaker, camera and screen, for atomos's programs and for the browser alike; atomos's media library reads, writes, decodes, encodes and edits media and never opens a device. No second way beside it. | mediapolicy |
| D-20261229-1411-3 | 2026-12-29 14:11 | netlink-packet-core and netlink-packet-route are not taken into the repository as crates of our own: they are actively maintained upstream and grow with the kernel, and atomos uses a small part of them through its own wrapper crate; the owner agreed with the coordinator's recommendation. | none: nothing to build; the two crates stay foreign dependencies as they are |
| D-20261229-1539 | 2026-12-29 15:39 | Every reviewer also searches for speed and for resources saved, in image builds, in atomos's programs, in the CI and everywhere else, by better caching, better algorithms and work no longer done; such gains need no question to the owner, and none is bought with a weaker check, a lost security property or a stale result. A standing line of its own measures what our own work costs. | none: the standing reviewers and the standing line on build speed |
| D-20261229-1816 | 2026-12-29 18:16 | No app and no part of the UI library is given out as a web app: one app is one native program on atomos, no second rendering and no second test. Access from other devices is to come by atomos running on those devices; phones are an idea to be judged (Fairphone 5 asked), after 1.0. The UI library stays, optimised for atomos alone. | none: the coordinator; phone study queued |
| D-20261229-1822 | 2026-12-29 18:22 | No browser extension and no web app for the password manager, before or after 1.0: our own browser fills, saves and updates logins from it by itself, and everything else is a native app on atomos. Web apps of atomos are not wanted at all; phone printing by a later web app (D-20261224-1431) falls with it. | none: nothing is built; the roadmap's rows struck by acts |
| D-20261229-1929 | 2026-12-29 19:29 | Quality, upkeep and the search for faults, weaknesses and speed are a dedicated standing task: defined processes, run by the CI now and after 1.0, by the best practice of other large projects, that never only repeat themselves but always explore unknown ground; the parts of atomos work together as one, and the CI, new versions, builds and every published artefact go hand in hand. The coordinator defines it on his own. | 00-assurance-r1 |
| D-20261229-2052-3 | 2026-12-29 20:52 | atomos no longer follows Debian's opinions, presets, preferences and technology choices as such; each is judged anew for atomos, AppArmor against SELinux among them | 00-inheritedchoices, 00-lsmchoice |
| D-20261229-2152 | 2026-12-29 21:52 | When a machine cannot start, Setup first states what is broken, before any key is asked, with as much error detail as it has, in a full-screen terminal interface. Normally the firmware vendor's logo stays on the screen; on an error the screen is cleared and the error shown. systemd is not bent for it: what works sensibly and comes close is taken. | 06-setuprescue, 06-setupdialogue |
| D-20261229-2152-4 | 2026-12-29 21:52 | A restart that interrupts others happens outside the site's working hours, where the project gives them. Downloading a new version and writing it into the other slot happen in the background, unnoticed; only the restart switches over, and migrations run at the new image's first start. An update marked security-critical enforces its restart within a standard time frame that can be changed; switching that off needs an acknowledgement, and it can be made stricter so that every update enforces its restart. Other updates wait for the next restart. The management plane calculates the order across the infrastructure. | 00-updatedeadlines3, 05-restartrule, 05-updateclass, 05-updatequiet |
| D-20261229-2152-5 | 2026-12-29 21:52 | The look of the terminal interface shown on 2026-12-29 is accepted, everywhere and in one form: clear, good on every screen size, on the desktop and on the bare console, fast and simple to use, with a search field wherever a list is long. | 03-tuicore, 03-tuiwidgets1, 03-tuilists |
| D-20261229-2152-9 | 2026-12-29 21:52 | The real password dialog shows no personal picture: it is the dialog as GNOME has it, with its design and animations, and isolated as well as atomos can make it. | none: the protected dialog (M22.229) keeps Q-616; nothing to change |
| D-20261229-2152-10 | 2026-12-29 21:52 | A person is not told when an administrator becomes root on her machine; the administrators' own log records it. How atomos's rights are given, bounded and traced is studied. | 01-devicerights, 01-privacyindicator, 01-administerright |
| D-20261229-2152-11 | 2026-12-29 21:52 | While only sound plays, the screen may go dark and lock after the usual time, and the machine never suspends; while video plays, there is no dimming, no lock and no suspend. This holds for sound and video from every program, the browser included; the media app playing only sound counts as sound. | 01-sessionidle |
| D-20261229-2152-12 | 2026-12-29 21:52 | A device's name is given at its installation and is the one it has in Identity, DNS and DHCP. Dependencies are counted per project and infrastructure, never per image or machine: a router alone without Identity stays allowed. | none: carried by the network manager blocks that send the name |
| D-20261229-2152-14 | 2026-12-29 21:52 | One privacy concept for all of atomos: sensible defaults by the data protection standards, a stricter setting, diagnostics such as the counting of settings and apps can be switched off, and the retention is set per project. What is collected where is generated as a document for a works council and a data protection officer. A person sees, exports and deletes their data in Settings through one central interface, and who did what, when and for how long is recorded. | 01-privacyconcept, 05-preferencestatistics |
| D-20261229-2152-15 | 2026-12-29 21:52 | Before 1.0 atomos has a drive service like OneDrive: no web page, in Files; a central interface on the server over S3 storage, replicated over servers and sites; the Documents folder synchronised by default, the other folders as other systems do it, set in the YAML and by the person, folders added and left out; folders shared with people of the project, not publicly for now; sign-in by Identity. | 01-drivestudy |
| D-20261229-2152-16 | 2026-12-29 21:52 | Several administrators without a management plane are not needed: a project without a plane has one administrator, and atomos says so when another is added. | 03-admissiononce |
| D-20261229-2152-19 | 2026-12-29 21:52 | VPN access is integrated with Identity: foreign devices with VPN access are written in the project, a dynamic access exists only through a person of Identity, and no person sponsors another device's access. VPN profiles are rolled out with the images. Replacing a router's disk never breaks access already given. | 04-pushproof2 |
| D-20261229-2152-21 | 2026-12-29 21:52 | The development sessions' cloud credential stays as it is; the cloud environment ends with 1.0. | none: nothing changes |
| D-20261229-2152-22 | 2026-12-29 21:52 | atomos is a rolling release: the newest version always receives the security fixes, for as long as atomos exists, and replaces the one before it; a release comes every 7 to 14 days, security fixes faster. The making of a release is automated as far as it goes; the signature on it stays the owner's own act (D-20261229-1147-8). [amended 2026-12-30 by the coordinator, decisions-r29 N3 (a): the owner's own words on making a release, automated as far as it goes, set beside his signature; before: the text ended at 'security fixes faster.'] | 04-standardpagesrouter, 00-decision0444, 04-releasegate2 |
| D-20261229-2152-23 | 2026-12-29 21:52 | Failure reports are collected in the project's management and nowhere else; nothing is sent to atomos by itself. An administrator who finds a fault of atomos writes to the project by mail. | 01-privacyconcept |
| D-20261229-2152-24 | 2026-12-29 21:52 | atomos prints to driverless printers only (IPP Everywhere, AirPrint), never through a vendor's driver; the print server converts every document into a format the printer names, since many printers do not read every PDF or picture. | 06-printcommands |
| D-20261229-2152-25 | 2026-12-29 21:52 | The print command prints every common format atomos supports: pictures, PDFs, text and the rest. What the interface can do, a command can do. | 06-printcommands, 05-printapi, 07-plaintextprint |
| D-20261229-2152-26 | 2026-12-29 21:52 | curl is not shipped on atomos machines; it is in development environments only, and no download command of atomos's own is built. | 02-kernelsign |
| D-20261229-2152-29 | 2026-12-29 21:52 | A new version does not reach every machine at once: atomos builds, tests and simulates the whole infrastructure first and then rolls out by itself in stages, by the best strategy it determines; a few switches in the YAML may steer it. | 04-updateanswer, 05-releasephases, 47-rehearsal |
| D-20261229-2152-30 | 2026-12-29 21:52 | The drive is no backup: it keeps a person's own data alike wherever she signs in; it must be fast and efficient and work well in the background, and it should never lead to conflicts or problems. | 40-driverecord, 40-drivemodel2 |
| D-20261229-2152-31 | 2026-12-29 21:52 | The time zone is automatic; a machine that provides something to others is given a fixed zone, since such machines do not move. | 04-zoneautomatic |
| D-20261229-2201 | 2026-12-29 22:01 | Settings travel only where something uses them: a device asks for and receives only the settings of programs its image holds; the server keeps the rest, and a device that gains a program by an update fetches its settings then. A program marks a setting as bound to the device where travelling would break another device, and such a setting never travels. The synchronisation is proven for every one of atomos's programs, not a sample. The atomos Shell's settings travel too, on machines without a desktop where people of Identity may sign in, such as a developers' server or an IoT system. | 24-settingssyncmodel, 26-settingssync, 26-settingssync2, 01-prefsdefinitions |
| D-20261229-2201-2 | 2026-12-29 22:01 | Who may sign in on a machine is said by groups, in the YAML or in Identity, per machine or group of machines; on a server where nothing is said, the administrators may, or a named group of them. | 01-devicerights |
| D-20261229-2229 | 2026-12-29 22:29 | Before an installation atomos offers a test of the hardware under load, up to about 15 minutes: memory, processor, cooling, disks, links and power; it says that all is well or names the part and the fault. The same test runs later on a machine in use. First a study of every fault software can measure. | 02-screeningcore |
| D-20261229-2242 | 2026-12-29 22:42 | Every machine keeps checking each version it is offered; counting how many versions come in a short time moves to the management. | 01-brakestateless |
| D-20261229-2242-2 | 2026-12-29 22:42 | Every device belongs to the project; a person's data always belong to the person. For the fleet's management a device can be assigned to a person, only where Identity exists, at installation or later through the atomos console; the assignment gives no right of any kind and says who has which device. For servers, IoT systems and the like the recommended holder is the administrator. | none: 06-assignedperson of the devicerights study, queued by acts-r7 |
| D-20261229-2242-4 | 2026-12-29 22:42 | Recovery codes exist for persons only, never for devices: a device belongs to the project and an administrator can always reset it, the administrator's own account is protected by their recovery code, and nobody but the person reads the person's data. So a device's own unlock key stays escrowed to the project's recovery key alone, and each device writes that escrow anew at its next start after the recovery key is rotated, with no recovery code per device. [This sentence added 2026-12-30 by the registrar on the coordinator's ruling B2 (a) of 22:21: the coordinator's reading of this answer (his note of 2026-12-29 22:46, item 3), not the owner's words.] | 04-escrowrotation |
| D-20261229-2242-5 | 2026-12-29 22:42 | atomos's own code in the monorepo is audited as it stands. Of foreign code only large, well-supported dependencies are taken; those less well maintained and therefore open to a build-time attack are found and named, and a middle way without AI scanning and without taking everything into the repository is sought; if there is none, taking them into the repository is weighed. | 00-dependencycare |
| D-20261229-2242-6 | 2026-12-29 22:42 | No comments are posted to the two foreign projects for now; the problems are known there. The prepared texts stay where they are. | none: nothing to build |
| D-20261229-2242-7 | 2026-12-29 22:42 | atomos's own drive service is called atomos-drive. | 01-drivestudy |
| D-20261229-2242-8 | 2026-12-29 22:42 | The owner's own printer, a Brother HL-L2370DN (network, black and white, duplex; AirPrint by its maker's manual), is the real device the driverless printing is tested against; nothing is printed on it without a word to him first. | 01-printdevices, 07-printendtoend |
| D-20261229-2247 | 2026-12-29 22:47 | atomos's mandatory access control is SELinux, as strict as it can be: enforcing on every image, its rules generated from the one description of each program by atomos's own compiler (secilc only as an oracle in a test guest, no reference policy), and at every choice inside it the stricter side, as long as isolation does not obstruct work. AppArmor leaves atomos once SELinux enforces; until then the AppArmor protection in force stays. | 00-lsmchoice |
| D-20261229-2247-2 | 2026-12-29 22:47 | A machine without a PIN does not open because its own network answers: that cannot be relied on for laptops nor for servers, since a server can itself be the router, so srv-1's answer (a) is refused. Something better and safer that works for every class of device is researched (00-unlockanywhere); until it reports, srv-1 stays open. | 00-unlockanywhere |
| D-20261229-2258 | 2026-12-29 22:58 | The hardware test's plan of 2026-12-29 22:30 is accepted in every point. Compatibility is always checked, never offered as a choice: whether all hardware is recognised, whether the kernel and its subsystems support it, and whether the machine meets the recommendations ZFS and others make for the given configuration (memory, disks). The test under load is offered in two forms: a quick one of about 15 to 20 minutes and a long one over several hours. | 02-screeningcore |
| D-20261229-2258-2 | 2026-12-29 22:58 | One energy management for every machine, covering the kernel, atomos's own services, the desktop and the apps, and the hardware with disks and fans, each part tuned to the others and to what the machine has. Where a machine has a battery, Settings holds a standard power mode on mains and one on battery, set automatically and overridable in the quick settings; a machine without a battery has one standard mode. The energy service ships in images without atomos's desktop too. Everything can be preset in the YAML, with advice where a setting costs (disks that spin up and down wear faster unless rarely used). Energy figures reach Grafana by the project's privacy choice. Nothing is optimised past its goal: a kernel tuned for low power must not make a server too slow. | 01-energymodes |
| D-20261229-2306-4 | 2026-12-29 23:06 | Administrators oversee maintenance messages, every other message about a device, and its monitoring; the one act a device's holder has is to report the device lost. Settings shows a person their devices in one place beside their account and their data, and a command does the same. A device can be assigned to a group too, only where Identity exists, as fleet management alone. A server is always assigned to the administrator, the only identity that exists without Identity. (Amended 2026-12-30 by the coordinator's ruling A1 to the owner's own words: he said administrators oversee, not that a person is told nothing; decision 0256's desktop that says by itself when something is not running right stands beside it.) | none: 06-assignedperson and 47-lostdevice of the devicerights study, 08-uiprivacydata of the privacyconcept study |
| D-20261229-2306-5 | 2026-12-29 23:06 | Rights are given in the services, finely, never by devices; assigning a device to a person or a group gives no right. | none: 06-assignedperson of the devicerights study |
| D-20261229-2306-6 | 2026-12-29 23:06 | Bringing up an infrastructure with atomos has no deadlock: every dependency met while it is built, such as a server that runs Identity before Identity exists, has a solution, and every order and variant is played through and tested. | 00-coldstart |
| D-20261229-2306-7 | 2026-12-29 23:06 | No build barrier applies to the owner's own Claude sessions; he trusts them, and his personal Claude folder stays untouched. | none: nothing to build |
| D-20261229-2343 | 2026-12-29 23:43 | Counting how apps and settings are used is one central switch of the project, on or off; the person is not asked, since in a company the works council agrees by a works agreement. | none: 02-privacylevel of the privacyconcept study, rewritten by acts-r7 |
| D-20261229-2343-4 | 2026-12-29 23:43 | Where people keep their work is their own workflow; atomos sets no rule for it beyond a reminder to hand over. An account is either deactivated (away and coming back: nothing is erased, no sign-in) or deleted (after a period, everything that belongs to the person alone is erased by itself); records that others depend on, such as an order made as an actor, stay longer, in grades. | 05-erasureonrestore2, 41-driveleave |
| D-20261229-2343-6 | 2026-12-29 23:43 | When all members of a project folder are deleted, not merely deactivated, the folder erases itself. | none: 41-driveprojectkey, rewritten by acts-r7 |
| D-20261229-2343-8 | 2026-12-29 23:43 | atomos does not support old X11 programs, and does not describe how to run them either. | none: 00-standardsboundary, rewritten by acts-r7 |
| D-20261229-2343-9 | 2026-12-29 23:43 | The Linux desktop standards are kept, and atomos's own programs use them too by preference; an own way only where it is a real gain in security, performance, stability or how things work together, never a scaffold built twice nor a stopgap, and every own way gets its reason written. Portals and the other interfaces are offered whether or not a given foreign app runs, so that an app installed in a development environment feels native; compliance matters, so that no one meets needless obstacles with other software. | none: 00-standardsboundary, rewritten by acts-r7; 00-ownorstandard |
| D-20261229-2358 | 2026-12-29 23:58 | The order of work is thought through and follows every change of plan: what will be replaced is not measured; the kernel, the base, the file system and the UI toolkit come first, then energy, start times and battery; the dashboard is always current. When to measure what is the coordinator's. | none: the coordinator's order of work |
| D-20261229-2358-2 | 2026-12-29 23:58 | Battery, app start times and performance are measured as permanent steps of the CI, not as a campaign for 1.0, each with nothing else running; the CI is comprehensive and validates everything, so that the figures stay good and get better. | none: the CI briefs of measurement |
| D-20261229-2358-3 | 2026-12-29 23:58 | A keyboard never powers a machine off, locked or not; at most it locks it. Powering off is done at the machine itself and confirmed there. | none: 04-lockedinput, released by acts-r7 |
| D-20261229-2358-4 | 2026-12-29 23:58 | Without a management plane updates come from an online store the project sets up, fetched by the machine itself, in stages, installed in the background and applied with the next restart, migrations included, so that an atomos desktop can be published for everyone without infrastructure of their own; or from the live Setup, which must carry the newer version; or by a command on the machine from a file; or from the administrator's project by the command line over the network, for IoT devices above all. Never a downgrade, by any way. It is an administrator's tool, nothing in the Settings app. [amended 2026-12-31 by the coordinator, decisions-r26 N3 (d): without a plane nothing composes a security version by itself; an administrator builds and publishes it, and machines on a store then fetch and apply it by themselves; these four ways replace Q-471's two ways to update] [amended 2027-01-02 by the coordinator, dr26-1 (a): fetched at once became fetched by the machine itself, in stages, each at its place in the schedule the administrators sign, all at once only as a shown setting of the project] | 04-updatefetch2, 05-updatehandin |
| D-20261229-2358-5 | 2026-12-29 23:58 | An administrator gets full rights on a machine from afar through Identity, and through the vault where Identity is not reachable; there is no list of administrators on the machines, since it goes stale; if the vault is gone, the vault is repaired first. Where there is no vault, the project has one administrator anyway, as was decided, so the administrator cannot really change; when the circumstances change, this has to be considered, and it has to work well. | 43-personcert, 44-sshadmincert, 03-admissiononce, 47-emergencyaccess, 03-adminlistsgone |
| D-20261229-2358-6 | 2026-12-29 23:58 | Servers and routers unlock themselves, always, and start everything, since unattended restarts for updates demand it; what cannot start does not hold up the rest; there is no tier that opens the network alone. | none: 00-unlockrecord and 01-earlytier of the unlockanywhere study, withdrawn or cut |
| D-20261229-2358-7 | 2026-12-29 23:58 | No security key opens a device in place of a PIN. Read since D-20261230-0009: no machine has a start PIN; a machine's start never asks for one. | none: 02-securitykeyfactor of the unlockanywhere study, withdrawn |
| D-20261229-2358-8 | 2026-12-29 23:58 | Whoever can boot Setup can erase the device; atomos cannot prevent it, and recommends a firmware password, in Setup and in the manual. | 06-setuprescue |
| D-20261229-2358-9 | 2026-12-29 23:58 | atomos does not open foreign encrypted sticks and takes no further library for it. The disk program becomes a complete tool instead: every file system atomos has, formatting, partitioning, checking and repairing, images taken and written, everything such a program should hold and atomos can do reliably, measured against GNOME Disks, GParted, KDE Partition Manager and other liked tools. | none: the study 00-diskscomplete; 07-disksencryption shrinks or goes |
| D-20261229-2358-10 | 2026-12-29 23:58 | Whoever sells a product with atomos reports exploited vulnerabilities to the authority; the atomos project does not. | none: nothing to build |
| D-20261229-2358-11 | 2026-12-29 23:58 | Reports of a vulnerability in atomos come to the owner by mail, and he looks at them. | none: the security policy text |
| D-20261229-2358-13 | 2026-12-29 23:58 | The desktop gets GNOME's new fonts, Adwaita Sans and Adwaita Mono. | 05-adwaitafaces |
| D-20261229-2358-14 | 2026-12-29 23:58 | atomos's own jq may write to the terminal directly; jq is kept if it is already as good as finished, and left out if it has barely begun (grants-1, item 37.3). | none: the jq grant |
| D-20261229-2358-15 | 2026-12-29 23:58 | One service speaks to the TPM, like a driver, and gives one interface to the vault, the clock, the password manager and the rest; it is built as cleanly and extensibly as the architecture allows (grants-1, item 37.2: the clock's purpose yes, its access through that service). | 01-tpmservicecore, 02-vaultbyservice, 03-tpmdeviceowned, 02-clockfloor, 02-hostidentitykept |
| D-20261229-2358-16 | 2026-12-29 23:58 | Outside apps may be downloaded onto the test machine for trying (question 56). | none: the study 00-foreignapps |
| D-20261230-0009 | 2026-12-30 00:09 | No machine has a start PIN: a machine's start never asks for one, and no setting turns one on; the data stays closed without it, as a person's data opens only with that person's sign-in (pin-1). | 03-nostartpin |
| D-20261230-0009-2 | 2026-12-30 00:09 | What is encrypted is the vault and the volumes, the ZFS datasets: a machine's and a server's under the TPM's vault, a person's under the person's sign-in, from Identity or local. The system itself is not encrypted; it holds nothing an attacker is after. | 03-nostartpin |
| D-20261230-0009-3 | 2026-12-30 00:09 | Nothing is encrypted twice: each dataset has exactly one encryption, and no key lies over another layer's. | 04-oneencryptionroot, 47-s3blobcrypt2 |
| D-20261230-0011 | 2026-12-30 00:11 | The atomos Shell builds on atomos's own shared parts (atomos-syscall, atomos-syscall-process and any other it needs), like every other program, whatever their licence; nix and the Shell's own second system call layer go (dr11-1 (a)). | 03-aoshu1 |
| D-20261230-0011-2 | 2026-12-30 00:11 | No licence is ever a reason to build a thing twice; every part uses the others, cleanly, as the book says. | none: every brief; 00-decisionstate reads it on develop |
| D-20261230-0011-4 | 2026-12-30 00:11 | The licence of atomos's own code is set part by part, as the coordinator sees fit: a shared part that a program under another licence needs is offered under MIT beside Apache-2.0; never globally, and never for code that is not ours. This amends D-20261223-0532, whose Apache-2.0 stays the rule. | 00-sharedlicence |
| D-20261230-0015 | 2026-12-30 00:15 | An administrator builds a project's images on the own machine without a virtual machine, in the one sealed build environment; whether the management plane builds in a virtual machine is still open (vm-1 in part). | 04-nobuildvm, 06-statuscheck, 47-buildhosts, 47-buildsonatomos |
| D-20261230-0015-2 | 2026-12-30 00:15 | atomos must be buildable and testable on atomos, everything, with no virtual machine for the building. | 47-buildsonatomos |
| D-20261230-0015-3 | 2026-12-30 00:15 | What atomos is built and tested on after 2027-02-28 is the owner's own business; no lane plans, prices or proposes machines for it (PF3 withdrawn). | none: nothing to build |
| D-20261230-0015-4 | 2026-12-30 00:15 | A lock acts at once wherever it arrives, even when most sites cannot be reached (cs-3). | 47-registerstream2, 09-handact, 10-absencefence, 03-coldplays |
| D-20261230-0015-6 | 2026-12-30 00:15 | One test may use userfaultfd: the row in ci/owners.tsv lets only the system test of atomos-syscall call it, on the build machines' kernel, and no program of the finished system gets it (uf-1). | uimmap |
| D-20261230-0028-5 | 2026-12-30 00:28 | The own ways that pay are kept, and atomos goes back to the standard where the ownorstandard study says so; the browser's key through the portal is looked at again when the browser's work gets there. [amended 2026-12-31 by the coordinator, decisions-r28 N3 (c): the owner said he would look at the browser again when it is due and gave no assent to its direction; the text before had said its direction was agreed] | none: the ownorstandard briefs, taken in by acts-r7 |
| D-20261230-0028-6 | 2026-12-30 00:28 | atomos mounts foreign media with its own program, not udisks; it also opens ISO files and reads and writes, burns, CDs and DVDs, all from Files (usb-1). | 43-udfreader, 43-imagewrite, 05-discsout |
| D-20261230-0028-7 | 2026-12-30 00:28 | atomos's own UI library is built with time taken, from everything learnt of the other libraries and patterns, questioning what is built already: stable, secure and above all fast, testable, quick to develop with and with mature tooling; its design is given centrally, as libadwaita does, and as many components as possible are gathered centrally for reuse, small ones and finished larger controls made of them, so that a new app, atomos's or a fork's, is only put together from what is there. | 01-uicomponentmodel1, 01-uicomponentmodel2, 02-uiscenelocal, 03-uimotion2, 04-uistyle, 04-uistyle2, 04-uilayout2, 04-uilists2, 05-uicomponents9, 05-uicomponents10, 05-uicomponents11, 10-uitimings |
| D-20261230-0055 | 2026-12-30 00:55 | A machine's identity never changes by itself: no start ever makes a new SSH host key where one was ever kept, whatever fails, and it is done properly; no grant is given for the kernel to compute a checksum for it (37.1). | 02-hostidentitykept |
| D-20261230-0055-2 | 2026-12-30 00:55 | Anyone may build an own atomos with a changed kernel or other base parts on an own machine, if that costs the project little, and the project gives no support for such variants (ob-1); the rest as recommended: the name atomos only beside an own name and only when releasing an own version (ob-3). | 03-ownline |
| D-20261230-0055-3 | 2026-12-30 00:55 | A person sees when and why their data was looked at, by role and without a name: an access log on the same Settings page where they see, download and have their data deleted, plain and not elaborate but readable there, and hidden while an investigation runs (prv-2). An administrator's session as root on the person's machine is not an entry of that log, as the owner decided (D-20261229-2152-10: the person is not told when an administrator becomes root; the administrators' own log records it), and the page says in one sentence that it cannot show what was read that way. [amended 2026-12-31 by the coordinator, decisions-r28 N3 (d): the recommendation the owner took (prv-2) shows when and why, without names; before, it said a person sees who looked at their data] | 00-privacyrecord, 06-accessrecord, 08-uiprivacydata, 09-accesslogpage, 03-personaldatamachine, 04-personaldataplane, 07-privacydocuments, 11-actforperson |
| D-20261230-0055-4 | 2026-12-30 00:55 | The management plane builds images on the server without a virtual machine too; a build never gets a key, and signing is done by a separate service (vm-1, the plane half). | 04-nobuildvm, 08-enginesigning, 09-planeparts, 47-runnerimage, 47-planejobs, 47-sharedresults1, 02-kernelsign, 03-kernelreleasekey |
| D-20261230-0055-5 | 2026-12-30 00:55 | No tray icons; apps running in the background are shown at the top right in a list that opens, as in the newest GNOME, where each can be brought to the front or ended (tray-1). | 09-backgroundapps |
| D-20261230-0055-6 | 2026-12-30 00:55 | No extra barrier in the kernel keeps an administrator with full rights from the TPM: it is not the intended way, atomos's services go through the one central place, and whether a broker makes sense at all is decided by the study tpmservice on its own (tpm-root). | 03-tpmdeviceowned |
| D-20261230-0055-7 | 2026-12-30 00:55 | In the overview, typing into the search at once stays as built; there is more space between the search and the workspace, between the workspace and the dock and perhaps above the search, read from GNOME Shell's code; the top bar fades from black to the overview's grey on opening and back on leaving. | 00-overviewspacing |
| D-20261230-1900 | 2026-12-30 19:00 | What is being brought in must first be taken over, with a few exceptions made here and there, so that further work builds on it and more of it runs in parallel; its quality check may come after that, but must be done before 1.0. Read as: every debt of quality of what was taken over so (an owed review of adopted or taken-in code, a gap in its tests or coverage, a standard it still owes) falls due before 1.0; D-20261231-0543-2 as amended applies this to the debt lists. | none: D-20261231-0543-2 as amended carries it; no block of its own |
| D-20261231-1815 | 2026-12-31 18:15 | The move of the images from the Debian packages onto the base line is no one-to-one exchange: before the first image switches, the build path is analysed for what exists only because of Debian and for the levers of build time and robustness; every switching block takes the old path out with it, improves what it touches, and reports what it deleted and the build time before and after. | 00-basecutover |
| D-20261231-1818 | 2026-12-31 18:18 | One optional AI interface serves the whole system: a central server for the Model Context Protocol, a module of its own that a project chooses or leaves out, calls the commands, the apps and the desktop and returns their full state. Every action is declared once and serves menu, shortcut, command and tool alike. An image without the module carries no trace of it and spends nothing on it. The toolkit and the desktop are designed for it from now on. | 00-aiinterface, 00-aiinterfacelab |
| D-20261231-1827 | 2026-12-31 18:27 | One place alone starts every child program, with one bound on time and output and one clean end of its whole group; the six places that started programs themselves lose that right. The project's own commands that a person runs aim to start no foreign program once the images are built from the base line; the CI calls outside tools only where nothing of the project's own serves. | boundedrunner, 00-basecutover |
| D-20261231-1827-2 | 2026-12-31 18:27 | The one shared accepting place of the services accepts TCP connections too, in all three spellings of the call, and the services' own loops go. The layering of accepting, load balancing, high availability and the reverse proxy is examined as a whole, so that each stands once and where it serves best. | 01-tcpaccepting |
| D-20261231-1857 | 2026-12-31 18:57 | A grant of the owner lists follows unchanged code to the file it moves to within its crate, the old entry goes, each with its reason in the evening report. The repository is kept clean and uniform in structure and code, new code and old alike, tests to the same standard. | 03-codequality-r1 |
| D-20261231-1857-2 | 2026-12-31 18:57 | The coordinator grants entries of the owner lists for files himself where no more places may do a thing than before, for pure test code, and where the purpose is granted already; such grants are reviewed regularly: is it still needed, is there a better way. New kinds of rights stay with the owner. | 03-codequality-r1 |
| D-20261231-1857-3 | 2026-12-31 18:57 | No stopgap is built for what a decided, later part will do properly, since atomos is unreleased: the gap goes on the list of things to be done properly with its carrier and day, is not forgotten, and the owner is not asked again. The two parts of systemd run without a profile until SELinux. | accountlookup3, 04-refusalnamespace |
| D-20261231-1857-4 | 2026-12-31 18:57 | There is no time pressure: the dates are forecasts, the release date moves where the work takes longer. Identity stays in 1.0. | 47-identitycore, 40-recordwording |
| D-20261231-1857-5 | 2026-12-31 18:57 | The coordinator decides between an own mounter and udisks and how it is confined. Conditions: mounting and unmounting work reliably, as fast as a plain mount, and the confinement stops where it would break the function. | mediamounts, homeplaces |
| D-20261231-1857-6 | 2026-12-31 18:57 | Asleep and locked are two things. A machine put to sleep is secured, the person's data closed to whoever takes it. A machine that is locked or left running keeps its background work and its disk open, however long. | 00-safesleep |
| D-20261231-1858 | 2026-12-31 18:58 | Waiting for an event replaces asking again and again everywhere, state of the art, saving processor time; the files the change needs get their entries. | programpolls, 05-pausesrest3, 05-pausesrest4 |
| D-20261231-1858-2 | 2026-12-31 18:58 | A laptop checks names itself in foreign networks, as securely as possible, but every Wi-Fi network must work reliably, sign-in pages included. The rest is the coordinator's. | clientdns, 43-portalcheck |
| D-20261231-1908 | 2026-12-31 19:08 | In every backup matter, what lies in the drive or in other local services of the project is neither erased nor saved nor backed up twice without need: the system is seen whole, space is used sparingly, and everything is still backed up and kept correctly and reliably. | none: the backup line carries it with D-20261231-1909-2 |
| D-20261231-1909 | 2026-12-31 19:09 | The backup endpoint may write the data stream to its standard output for the program that started it. | backupendpoint |
| D-20261231-1909-2 | 2026-12-31 19:09 | Everything is backed up rightly and nothing twice without need: what the drive keeps in step is not backed up once from the machine and once from the drive; the system is seen as a whole, reliable and sparing of space. | 00-backuponce |
| D-20261231-1910 | 2026-12-31 19:10 | A machine that sleeps powers itself off after one hour. | 04-standbypoweroff |
| D-20261231-1910-2 | 2026-12-31 19:10 | A lost device vault is brought back from the backup, else the machine is installed anew; there is no act that gives the vault up. | none: vaultgivenup is withdrawn |
| D-20261231-1910-3 | 2026-12-31 19:10 | The compiler protections go into every build where C is compiled. Foreign projects are built as safely, fast and stable as possible and never changed; a protection that breaks one or makes it unstable is left out there. C written and kept by atomos itself is to go. | linkdefaults, 05-owncout |
| D-20261231-1922 | 2026-12-31 19:22 | The vault is the one central place for everything encrypted, in the project and on a machine; nothing lies encrypted on its own beside it. This is checked continuously, for what exists as for what is new. Where hardware is changed, a live image is started and the hardware assigned anew, the TPM taken over in the same act, and what lies in the vault, the SSH host key among it, goes on being used. | 05-startvault, 05-setupdeviceact2, 06-hostkeyhandback, 06-hostkeycopy, 04-vaultgate, 06-vaultgate2, 05-bundleasvault, 04-signingvault, 05-recovervault, 06-recoverchip |
| D-20261231-2130 | 2026-12-31 21:30 | Release 1.0 carries the AI interface whole, as the owner asked for it: beside commands, atomos's own apps and the desktop with undo also pictures of windows and the clipboard, each by a grant of its own, web pages in the browser, and an identity of its own for every AI program. Only injected keys and clicks into foreign programs stay refused. [amended 2027-01-02 by the coordinator (05:30, decisions-r78-7; decisions-r78 N3 (b), reading (ii), taken as recommended past four hours): the identity of its own is every AI client app's; an AI program a person starts by hand in her terminal acts as her, each of its acts leased per act as 00-operateleases builds it] | 00-mcppictures, 00-browserpages, 00-aiclientidentity |
| D-20261231-2131 | 2026-12-31 21:31 | atomos keeps its own writer of the journal's catalogue and gets its own writer of the hardware database, so that making an image from the recipes starts no foreign program; systemd's two programs run at a build's end no longer once both stand. | 01-hwdbwriter, 05-imagekept, 01-desktopbase, 05-ownwords3, 06-firstimageboot |
| D-20270101-2350 | 2027-01-01 23:50 | No check or test rule is made for one single case, such as refusing a new folder in the repository's root. First two or three agents work out together the best structure for the repository and for everything in it; fixed general rules follow from that design, and only from those rules the checks, each valid over the whole tree. The same holds for every check and test, existing, running and to come: the tests are made stable, it is settled what happens when one fails (red and green only, or a stage between), and work integrates fast. Priority 0. | 00-testsorder |
| D-20270101-2353 | 2027-01-01 23:53 | The repository is put in order by one uniform, binding structure, sensibly divided, instead of new things piling up: what a user of atomos reads goes into the manual, what the developers write for their own work and for development goes into docs; the crates are sorted into subfolders and those that are one thing are joined. The plan the coordinator laid out on 2027-01-01 at 23:44 is accepted: the crates move into folders by subject on the move day of 2027-01-09, no longer put off for other work (the 10th is as good to the owner), the tests get one layout everywhere, and a target picture of the whole structure comes first. | movegreen2, 01-manualordocs, 00-testsorder |
| D-20270102-0002 | 2027-01-02 00:02 | And then it is once more very, very important to me: please rethink the order of your work, very urgently. I really ask myself why the base system without Debian is to be finished only by 16 February, while on the other side desktop and apps are to be finished already by 4 February. That means desktop and apps are tested on a system that is not yet wholly without Debian. Honestly that sounds completely crazy to me. That is why the order of work matters so much. Of course we can develop our own apps and our own UI toolkit fairly independently of Debian at first, that is clear. But where it goes towards servers, testing, integration and the like, we must now use all the resources we have first to get away from Debian, and integrate and test that so; beside it we of course build at the same time on our own apps, the UI toolkit and so on, or rather we need not build further on the apps before the UI toolkit is finished. That is a decisive point. We need set no agents on anything where we still make apps with GTK; that is a total waste of time. And of course on the desktop we can already do a lot, but not on the things that still use GTK, because that goes out anyway. So here we must see that we do not, I am sure we waste far too much time. Make a self-critical analysis here and rearrange the order so that it really makes sense, that we do nothing pointless, that we also do nothing twice, and see that our integration finally becomes faster and more agile too. For some things only make sense to test once they are as they are planned. And that now has top priority. | 00-goalsfirst |
| D-20270102-0005 | 2027-01-02 00:05 | And then beside it once more on the general order: things like the installer, server services and network and router things, as well as all our own commands and own system tools, which also draw somewhat into this way away from Debian, but also the installer and so on, can all run in parallel all the time. So, as I said, really look at everything, also identity here, atomos Identity and so on, always look, because much can run in parallel; one only has to see when one integrates it. And that is why I want this clear difference between is built and is integrated in my dashboard. Because, let me say, we will not have all the servers and so on for much longer. That is why building is at first more important to me. Of course integrating too, that is clear; we need leave no capacity lying idle for it now, let me say. | 00-goalsfirst |
| D-20270102-0040-2 | 2027-01-02 00:40 | We must be ultra innovative in all points, in everything we do, set the limits anew, think anew. And above all put security, stability and functionality, and of course performance too, at the top with equal rank. | none: a principle every brief reads, no block builds it |
| D-20270102-0040-3 | 2027-01-02 00:40 | And also the whole matter that we have all our programs and all our artefacts, and they are then assembled by atomos at the end user's, and how this assembly and test process is: that everything at the end user's that makes sense to test there is tested again there, but also that everything of our programs, of our code and of the things we compile can already be tested at our place before it goes out. And above all the whole interplay, the building, the dependency analysis, the caching, the analysis of how things connect, the parallelisation, both in the CI and in building atomos, that this is so important. That is an elementary point. | 03-buildtestgraph, 01-chainmeasure, 02-resultseal |
| D-20270102-0515 | 2027-01-02 05:15 | The system of cargo xtask, approved by the owner after two rounds on a picture of it: (1) xtask installs nothing on the host and never asks for a password; Git, rustup and uidmap are each person's own to install, and where something is missing it names the command. (2) Its main commands are setup, build, install, test and publish; build and install run setup by themselves. (3) install builds the release form and lays it in the person's own store of versions, the one atomos self install uses, without a test and without a package. (4) test takes --level rules, quick, change, system or full, each holding the ones before it, the nearest and quickest first; with no level named it runs full, and every caller of our own names one. (5) publish needs a green full run, fresh, of exactly the commit it publishes. (6) Each level has a bound of time that is kept as a budget. (7) atomos's own code and foreign software are built in the one box of D-20261224-0027; only a small starter in Rust alone is compiled on the host, so that the host needs no C compiler. (8) What foreign software needs building comes finished and signed; whoever wants builds it from source. | 02-testlevels, 02-setupnohost, 03-testaim, 03-testlevelsystem, 05-xtaskinstall, 03-publishneedsfull, 04-roomstarter, 06-editorinbox, 03-devsandbox1 |
| D-20270102-0515-2 | 2027-01-02 05:15 | What matters to me, and it is a general rule: we should take care that we have no C code at all of our own that we must maintain, and that the libraries have no C code in them either. Of course, if one needs some header files to use a C library, that is not real C code. But I mean that one does not go and write some C functions or the like, because one really does not need that. But yes, you are right, for that one will probably need a C compiler, which is also all right; that is no problem at all. | 05-ownxdp |
| D-20270102-0528 | 2027-01-02 05:28 | The manual is the one documentation of atomos, for the people who use it and for the people who develop, fork or contribute to it, and the folder docs is dissolved into it by version 1.0 at the latest, as soon as it can be: architecture, the design and its reasons, the way of working, the rules, testing, releasing and how one contributes stand in the manual, professionally and to an academic standard, fit to be published. What serves only the coordination of the work leaves the repository. README, CONTRIBUTING, SECURITY and LICENSE stay in the root, refer to the manual and are kept in step with it. The manual is complete, kept current with every change, and tests hold it so. This amends D-20270101-2353 in the one point that what developers write for their work goes into docs. The part for developers describes everything from front to back: every interface and every library of atomos, internal ones too, what each is for, how it is built and how they hang together, so that anybody can work on atomos as its authors do. The project's milestones and planning are not part of it. | 00-developermanual, 03-recordsout, 05-docsclosed, 06-contributingbook, 05-manualcurrent, 01-codebook, 02-codeinterfaces1, 02-codeinterfaces2, 02-codemap |
| D-20270102-0528-3 | 2027-01-02 05:28 | The one box in which atomos and foreign software are built is the current Debian stable, and it is the same base the development environments start from: one code path and one kept base, used by cargo xtask, the development environments and the CI. Setting one up is fast: no apt and no dpkg run where a box is set up, they run at most once where the base is made. What nothing uses any more of the older ways is removed. | 02-onebox, 03-onebox2, 03-devsandbox1, 22-envrunner |
| D-20270102-0539 | 2027-01-02 05:39 | Long term, the way goes through the vault, and a warning should be shown when one does not go through the vault. That is quite clear. And so, vault in the sense of the system vault: it must be an atomos system where you keep these secrets. | 03-webupload |
| D-20270102-0605 | 2027-01-02 06:05 | The releases of atomos are published on the release pages of the public host that holds the repository's mirror, and fetched from there; the website with the manual stands on that host's static pages; every publish puts up all three. This takes the place of the web space of D-20270102-0528-2, whose rest stands: one act, after a green full run, its access data never in the repository, a log or an image. It changes D-20261224-0130-3 in one point: atomos updates itself over HTTPS from the address one setting names, today that host's, no longer from a web server of atomos's own. atomos's own signature stays the only trust, never the host's. | 03-webupload, 03-sitehostform, 06-releasepublish, 05-hostselfupdate, 04-releaseindex |
| D-20270102-0627 | 2027-01-02 06:27 | One hardening standard for everything atomos builds, foreign sources and its own programs alike, with no choice per program: the same flags in one place, official build options of each project only, and a gate that reads every built program. Memory use does not count against it, except a service whose memory keeps growing. A hardening that costs measurable time or breaks compatibility goes to the owner with its figures first. The exception for elfutils stays, as decided before. | 03-hardeningstandard |
| D-20270102-0627-2 | 2027-01-02 06:27 | One allocator for everything atomos runs: the C library's. jemalloc leaves, its recipe included, unless a measured situation is more than five per cent slower without it; then it stays for now and the figures go to the owner. Memory use is no reason to keep it, and the reason given in Q-098 no longer counts. No second, hardened allocator is taken for single programs. | 00-oneallocator |
| D-20270102-0656 | 2027-01-02 06:56 | The C library atomos builds itself is hardened by its official configure options alone, without patches, and its project's own test suite is run once for each release taken. This is the one exception to the rule that foreign projects' suites are not run. | 03-glibcproven |
| D-20270102-0710 | 2027-01-02 07:10 | With the website everything works now; that is settled for the moment. The deploy token we set up later, around 1.0. What matters to me now again, in the documentation and on the website but above all in the documentation: it must be academic and professional. Of course everything must be explained sensibly and written understandably for people without previous experience. But it sounds so itchy and sketchy, like AI rubbish; it must be simply professional and well-mannered, and in its structure too, like reading a book, like a guide, like someone who takes you by the hand and leads you through atomos, or through all the IT and protocols and norms and standards and terms and so on. For we do not explain only atomos; we also explain everything around it that one needs to understand atomos, and atomos itself: this triangle of tension of stability, security and performance, where everything stands in tension with each other, which we apply to every functional requirement, and that all three are of equal rank for every functional requirement, and that we always try to give the user the best possible, and all these mantras of atomos and the oracles and so on; all of that must be explained completely, from front to back, like a book. That is how the documentation must be built. The same of course holds for the programming interfaces, for all our internal libraries. It holds for the developer just as for the administrator, the user, the home IT person or whoever. That is how it must be. And it is a big book. And this standard of wording must be kept constantly at this scientific level, professionally. Always. Checked, automatically. | 00-bookstyle, 00-modelchapter, 02-bookbeginning |
| D-20270102-1042 | 2027-01-02 10:42 | No service stops working only because updates stay away, and none gets a special way for that case: a machine does not go past its router for names when the router went ninety days without an update. What runs out is renewed at the site without an update. This holds for every service: a site works without updates for ever. | 02-expirystudy |
| D-20270102-1042-2 | 2027-01-02 10:42 | The way out to the internet always has a physical port of its own; this is fixed and cannot be changed. A port for internal networks carries either one network untagged, or several networks that are then all tagged; never one untagged beside tagged ones. | 03-trunkedwayout |
| D-20270102-1042-3 | 2027-01-02 10:42 | The agents that work on atomos keep running under the developer's account until 1.0; accounts of their own are looked at after it. How the final release key is protected is talked through with the owner when the release is that far; the present key is not the final one. | none: looked at after 1.0; 01-laneaccount, 01-laneinbox and 40-laneaccounts are kept aside |
| D-20270102-1042-4 | 2027-01-02 10:42 | atomos's own programs survive a crash of the compositor and go on, in step with the own UI toolkit, and after it the screen is locked exactly if it was locked before. That state is held by the system's central interfaces, never by a loose file. Crashed parts come back by themselves, tested under short memory, a full disk, an overloaded processor and software faults. | 04-uireconnect, 02-prefsstate |
| D-20270102-1042-5 | 2027-01-02 10:42 | PCRE2 may be linked if the check finds it widely used, well kept and low in risk; otherwise atomos writes its own in Rust. One solution for regular expressions serves every part of atomos; no part keeps one of its own. The coordinator checks and chooses. | 02-patterncheck, 03-aoshu4b, 03-aoshu4c |
| D-20270102-1042-6 | 2027-01-02 10:42 | Fonts are part of the infrastructure and cannot be changed on a running machine, by nobody. A module of the project adds font files per system at the administrator's own risk, and tests them; the fonts atomos ships are the recommended ones. There is no way for a person to install a font on a machine. | 05-fontsound |
| D-20270102-1042-7 | 2027-01-02 10:42 | The emergency sheet with its words, waits and objections is gone. At the top of every project stands one top key, the original local administrator's, given out once and kept on a stick in a safe. Work is done with an everyday key under it; the top key can revoke the everyday key, never the other way round. Without Identity there is one administrator with two keys; with Identity everybody gets keys under the top one, and several equally entitled administrators are allowed and recommended from some size on. | 02-topkeystudy |
| D-20270102-1042-8 | 2027-01-02 10:42 | An infrastructure is never encrypted anew because a recovery secret may have been seen. The recovery concept is built so that the case does not arise. | 02-topkeystudy |
| D-20270102-1042-9 | 2027-01-02 10:42 | Everything that cannot be replaced hangs under the project's top key, the keys that sign versions for the own machines included; what can be replaced stays in the vault. No copy of the project's vault is laid on every machine. Large files go through the ordinary backup. The coordinator checks the concept in every detail and builds it so. | 02-topkeystudy |
| D-20270102-1042-10 | 2027-01-02 10:42 | When the register of machines and administrators has to be founded anew after a total loss, the top key signs it, as a step of the ordinary restore, at once and without any wait. | 02-topkeystudy, 47-planerestore2 |
| D-20270102-1042-11 | 2027-01-02 10:42 | Wrong passwords lock the person who typed them, never the whole machine. It comes with Identity and atomos's own sign-in in place of PAM. | 05-tpmlockoutpolicy |
| D-20270102-1042-12 | 2027-01-02 10:42 | How long a person may go on working while the central sign-in is out of reach is one default for all rights alike, without a special case, set after comparing common systems and the standards and rather stricter than they are. The project may change it; a value that weakens security needs an explicit acknowledgement. | 02-offlinelimit |
| D-20270102-1042-13 | 2027-01-02 10:42 | Before the password at the sign-in stands a key combination no program can catch, Ctrl+Alt+Del, on every machine alike, built cleanly in atomos's own compositor. | 02-attentionkey |
| D-20270102-1042-14 | 2027-01-02 10:42 | A permission hangs on a proven identity: programs of the signed image and apps may be allowed once or for ever, in a terminal too; a program without an identity only until its terminal tab closes; on servers and devices without a person the project states the permission and the system's central interfaces enforce it. | 00-aigrantterms |
| D-20270102-1042-15 | 2027-01-02 10:42 | The interface for AI programs is set in the Settings to ask every time, the default, or to allow always, which shows a warning and is meant for experienced people. As every setting it can be set and locked from the project, so an organisation can allow the interface and still demand the confirmation. | 00-aigrantterms |
| D-20270102-1042-16 | 2027-01-02 10:42 | Persons' home folders on one machine are strictly separated. People share through Identity and the drive; a shared place on a machine is a decision about the infrastructure and is stated in the project. | 06-cilmls |
| D-20270102-1042-17 | 2027-01-02 10:42 | No access path records the terminal of a root session. The ordinary journal and its central evaluation suffice. | 40-shellrelay |
| D-20270102-1042-18 | 2027-01-02 10:42 | A person calls up all personal data about themselves from the whole infrastructure in the Settings, as an excerpt over a chosen time. What is recorded anyway is in it, sessions of an administrator as root on their machine too. Deleting is possible only whole, together with the account. The data are condensed, scale, follow the standards of large data systems and last for decades. | 06-accessrecord1 |
| D-20270102-1042-19 | 2027-01-02 10:42 | There is no right to restart a single service without being an administrator. One restarts the machine or calls an administrator. | none: nothing is built |
| D-20270102-1042-20 | 2027-01-02 10:42 | On a server people only reach remotely the home folder belongs to the machine: encrypted and opened by its TPM. | 39-personkeys |
| D-20270102-1042-21 | 2027-01-02 10:42 | Each person's programs write into a journal of their own in that person's encrypted area. The central collection of what matters for the infrastructure runs on whole beside it and works together with it. | 40-personnamespace |
| D-20270102-1042-22 | 2027-01-02 10:42 | The record of which program ran on which machine counts as evidence for security and is kept ninety days by default. | 03-metricnames2 |
| D-20270102-1042-23 | 2027-01-02 10:42 | The drive knows two rights alone, to read and to read and write; there is no administering role. The last person who may write cannot leave a shared folder, only delete it after a warning. If that person's account goes, the folder goes with it, and the remaining readers are told the day beforehand so that they can copy. | 40-driverecord |
| D-20270102-1042-24 | 2027-01-02 10:42 | There is no finished public desktop image for download for now. | 05-storephases |
| D-20270102-1043 | 2027-01-02 10:43 | Every update, a security update too, passes the full tests on its own. A fault that existed before does not hold it up and is worked on separately; a fault the update causes itself holds it back. | 55-faultgate |
| D-20270102-1043-2 | 2027-01-02 10:43 | The command atomos test plays everything when nothing is selected, every failure included. Nobody without a management plane is forced to test; a plane always plays the full test on itself before it rolls out. The aim is 16 GB of memory for it, 32 GB at most would be good, and a fully extended configuration never needs more than 64 GB. Memory is not saved at the price of speed. | 55-faulttiers, 55-faultgate, 02-planememory |
| D-20270102-1043-3 | 2027-01-02 10:43 | A fixed link between two own sites needs no management plane by itself. The store for updates is open to every system without a plane, not to routers alone. | 04-planelesslinks |
| D-20270102-1043-4 | 2027-01-02 10:43 | A program in a development environment is reachable from the same machine only, by default and on every machine. More is opened explicitly, as for every other service. | 23-envnetwork |
| D-20270102-1043-5 | 2027-01-02 10:43 | atomos gets its public certificates with its own program, inside and outside alike. | 07-edgecertificates |
| D-20270102-1043-6 | 2027-01-02 10:43 | Session tickets are allowed within the narrow bounds proposed: the key never on disk and at most 24 hours old, each ticket once, none between atomos machines and none where a certificate signs in. | 05-sessiontickets |
| D-20270102-1043-7 | 2027-01-02 10:43 | The whole release document is in English, the emergency view, the view for the management and the first page too. | 10-docviews |
| D-20270102-1043-8 | 2027-01-02 10:43 | atomos never restarts a machine by itself by default: it asks, on the screen or the console, and the person may put it off without end. Whether a restart is forced can be set. After a switch-off from sleep the programs open again by themselves; when a person switches off or restarts, a tick in the dialog decides. Every application should go on where it was left. Switching off after an hour of sleep stays as long as it is the best way. | 05-restartrule, 05-programsreopen |
| D-20270102-1043-9 | 2027-01-02 10:43 | Updates are fetched and take effect at the next restart. With automatic patching, set per image and recommended for everything that provides services, the management plane coordinates the restarts; at machines people sit at atomos asks, unless the administrator forces it there too. Open work is then protected in every case. | 05-restartrule |
| D-20270102-1043-10 | 2027-01-02 10:43 | atomos does not open foreign network storage such as SMB or NFS, certainly not in 1.0 and probably never; people use the drive. | 05-locationsaid |
| D-20270102-1043-11 | 2027-01-02 10:43 | The coordinator decides which settings atomos's programs offer. Looks and arrangement are never a setting; much may be cut, and only what is absolutely necessary stays. | 03-settingsfew |
| D-20270102-1043-12 | 2027-01-02 10:43 | Playing music, video and voice messages pause when the headphones are pulled. | 05-outputreturns |
| D-20270102-1043-13 | 2027-01-02 10:43 | A ringing alarm can be stopped and snoozed over the lock screen, and the playing media can be controlled there. | 06-lockclient1 |
| D-20270102-1043-14 | 2027-01-02 10:43 | No outside firm is paid to audit atomos before 1.0, and no offers are asked for. | 01-edgedecision |
| D-20270102-1043-15 | 2027-01-02 10:43 | atomos keeps its present domain, without DNSSEC for now. | none: nothing is built; the documentation names the dependence |
| D-20270102-1043-16 | 2027-01-02 10:43 | VMware is no supported target of 1.0, as it cannot be tried. It is kept in mind. KVM with QEMU and Proxmox stay. | 40-guestparity |
| D-20270102-1043-17 | 2027-01-02 10:43 | The small legal risk of carrying out CIS's recommendations without using its text is borne (the coordinator's reading of a misheard answer). | 40-cishardening |
| D-20270102-1043-18 | 2027-01-02 10:43 | atomos publishes the vulnerabilities of what it builds itself, generated automatically and laid on the static web site, complete and professional on every level, as a central property of atomos. | 03-ownadvisories |
| D-20270102-1043-19 | 2027-01-02 10:43 | A fault in foreign software is brought to the owner for a report when the software stays in atomos for long, the fault matters and meets others too, and nobody has reported it. Software that leaves anyway, such as GTK and GNOME, gets no report. | 40-libtpmsreport |
| D-20270102-1043-20 | 2027-01-02 10:43 | The coordinator puts new rules of development into force without the owner confirming each, and examines earlier decisions, the owner's and its own, by whether they made things better. Rules that say what only the owner decides are not changed without him. | 02-principlerules |
| D-20270102-1043-21 | 2027-01-02 10:43 | The coordinator moves the days on the lists of open gaps itself. When an entry comes up, it is first asked whether it still holds, then estimated anew or moved. | 01-listdaysmoved |
| D-20270102-1043-22 | 2027-01-02 10:43 | The SSH service may send the one fixed sentence of refusal in the clear, as a named exception. Whether a common front before the services serves this better is examined first by the coordinator. | 05-sshburst, 03-connectionfront |
| D-20270102-1043-23 | 2027-01-02 10:43 | There is no list for after 1.0: the date moves back. The reviews go on at full strength. Their findings are sorted by use and built when it makes sense, not all at the highest priority; what leaving Debian or the own toolkit settles anyway is postponed and looked at again, or refused. | none: the order of work and the reviewers' standing brief |
| D-20270102-1043-24 | 2027-01-02 10:43 | A router serves a way out that has no IPv4 address of its own, by DS-Lite, on the line to the provider alone and as long as the effort stays small; inside everything stays IPv4. | 04-dslite |
| D-20270102-1043-25 | 2027-01-02 10:43 | After an update the machine judges its whole state of health, not the connections alone, against what worked before. If something is missing it starts the old version once; if it works there the old one stays, with a message and a record, else the new one returns. That a start follows an update is known by a clean and reliable way, never by loose files. | 02-healthstate |
| D-20270102-1043-27 | 2027-01-02 10:43 | Atomos proves its own checks by letting them fail before each release; at the user's, atomos test lets only the checks fail that the user wrote. Everything is still checked there. It is built soon. | 04-breakersours |
| D-20270102-1043-28 | 2027-01-02 10:43 | A project may switch the camera or the microphone of a machine off for everybody; it can never allow one. | 01-privacyindicator |
| D-20270102-1043-29 | 2027-01-02 10:43 | An office suite from the own server is planned for the long run; 1.0 ships none. | none: after 1.0 |
| D-20270102-1044 | 2027-01-02 10:44 | The Settings have a real page for default applications, where every assignment is seen and changed. | 04-defaultapps |
| D-20270102-1044-2 | 2027-01-02 10:44 | When the signed list of updates has run out, only new atomos versions wait for the owner's signature. A business's own changes on the running version go on when an administrator signed them, and every device shows that the list has run out. | 05-updateguard |
| D-20270102-1044-3 | 2027-01-02 10:44 | atomos is never installed beside another operating system; it always gets the whole machine, and no such way is tested or offered. | 05-editorout |
| D-20270102-1044-4 | 2027-01-02 10:44 | atomos's own configuration interface holds values only one program sees and can hold state; programs and persons are isolated from one another in it. Where run-time data belong is chosen by the coordinator after comparing the large systems, by security, stability and speed. | 02-prefsstate |
| D-20270102-1044-5 | 2027-01-02 10:44 | The coordinator examines and decides whether one common part before the services takes, bounds and bars connections, and whether the reverse proxy and high availability belong to it. | 03-connectionfront |
| D-20270102-1044-6 | 2027-01-02 10:44 | The local administrator of a project is always called Admin and has only a password: atomos asks for no name and no mail address. This part is independent of Identity. | 02-localadmin |
| D-20270102-1044-7 | 2027-01-02 10:44 | On a server a person's shell profile follows them, and their files where the drive does not carry them; settings of graphical apps do not. The project states which persons or groups may sign in where and how. | 26-settingssync2, 03-signinrule2 |
| D-20270102-1044-8 | 2027-01-02 10:44 | atomos separates data of the infrastructure, which pass the full test before they are published, from run-time data such as users and rights, which are changed at once at any time. | 02-principlerules |
| D-20270102-1044-9 | 2027-01-02 10:44 | Whatever atomos tells a person or asks of one works completely on the console and on the screen alike. | 02-principlerules |
| D-20270102-1044-10 | 2027-01-02 10:44 | It is examined on paper alone how an atomos image could be rolled out automatically at Hetzner; AWS and the like are left out. The owner then decides whether it belongs to 1.0. | 05-hetznerstudy |
| D-20270102-1044-11 | 2027-01-02 10:44 | atomos answers the one question whether the machine is in order for everything together, services, network, hardware and disks, by a fixed protocol of checks that fits the machine. | 02-healthstate |
| D-20270102-1044-12 | 2027-01-02 10:44 | atomos avoids special cases as far as it is possible and sensible: of two ways nearly as good the one without an exception is taken, and one rule holds for all. | 02-principlerules |
| D-20270102-1044-13 | 2027-01-02 10:44 | The light of a keyboard is set in the quick settings, at laptops and external keyboards, and by the keyboard's own keys where it has them, for all common models. | 05-keyboardlight |
| D-20270102-1052 | 2027-01-02 10:52 | atomos 1.0 has nothing for CD, DVD or Blu-ray: no disc is played, read, copied, burnt or mounted, and no optical drive is supported. ISO images stay, as files only: writing one to a stick as decided before, and looking into one. Earlier decisions stand in everything they say that is not about discs. | 05-discsout, 03-kernelcut, 04-desktoptranche, 43-udfreader, 46-archiveiso, 43-imagewrite, 43-windowsstick, 05-archivesinfiles |
| D-20270102-1102 | 2027-01-02 11:02 | atomos 1.0 has no OpenVPN: WireGuard is the one VPN, as a server and as a client connection. IPsec, L2TP and the makers' own protocols stay out as decided before. | 05-openvpnout, 05-profilekeys, 08-firstrouter, 40-projectpeer |
| D-20270102-1102-2 | 2027-01-02 11:02 | atomos 1.0 has no graphical video editor; it comes later. atomos Media is complete and ready for one: what belongs to it, where still pictures live and what comes from FFmpeg is settled once from beginning to end, and everything such an editor needs of the engine is built and proven without a screen. Converting files stays in 1.0. | 00-mediaextent, 05-mediaplan, 10-editmodel, 10-editmodel2, 10-editcomposite, 10-editsources, 12-editexport, 13-editmulticam, 16-editacceptance |
| D-20270102-1102-3 | 2027-01-02 11:02 | Everything else that was examined on 2027-01-02 for leaving 1.0 stays as planned, among it converting files, HTTP/3, the Sound Recorder, editing and RAW photos, the own terminal editor, RAR, JPEG XL, the weather app, spare disks that step in, UPS, MACsec, the desktop used by AI programs, virtual machines on the server and the automatic change to another site (D-20270102-1116). | none: nothing is built anew |
| D-20270102-1116 | 2027-01-02 11:16 | The automatic change to another site stays in 1.0 exactly as planned, and nothing of it is cut: where a majority of the sites remains, the system heals itself wholly and no person is needed; where none remains, an administrator with the permission declares the lost sites. | 47-primarysite1, 47-primarysite2, 47-primarysite3, 47-copyplacement, 47-singleinstance |

Held back until the register gives each a text fit for the repository: 31 decisions, D-20261222-2036, D-20261222-2202, D-20261222-2204, D-20261222-2254-3, D-20261223-0803-2, D-20261223-0842, D-20261224-0540, D-20261224-0601, D-20261224-0609, D-20261224-1413-7, D-20261225-0413-2, D-20261225-0414-3, D-20261225-0915-3, D-20261226-2118, D-20261227-1526-4, D-20261227-1526-9, D-20261227-1526-34, D-20261227-1526-35, D-20261227-1526-42, D-20261228-0305-6, D-20261228-0320-5, D-20261229-0241, D-20261229-1109-3, D-20261229-1147, D-20261229-1147-12, D-20261229-1147-16, D-20261229-1348-8, D-20261229-1511, D-20261230-0015-5, D-20261231-1850, D-20270102-1053-2.
<!-- the end of the part decided-page.py writes -->
| D-20261229-1147-10 | 2026-12-29 11:47, the owner, by voice | Closed parts for hardware support -- Intel's, AMD's, codecs, microcode -- "everything that is well maintained and sensible, we take"; "whoever builds an atomos image agrees to use these parts ... we write that quite transparently into the documentation ... then we do not need this switch either ... That is how we do it, not otherwise." The consent of [decision 0118](../decisions/0118-one-consent-for-everything-proprietary.md) goes (roadmap M3.356). |
