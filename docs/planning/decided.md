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
keyring opens it itself, its unit and the early unit each, before
`sysinit.target`; no `LoadCredentialEncrypted=` hands it a key. Left: Setup's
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
  Q-343 and Q-489, NTS its one user, until roadmap M4.207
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
  **Replaced 2026-12-13** (reconciliation R-52, 2026-12-20): "Ed25519 the one signature algorithm"
  gave way to RFC 10073's composite, ML-DSA-87 with ECDSA P-384, for every
  atomos signature ([Q-410](../QUESTIONS.md#settled)), SSH keys staying
  Ed25519; the internal CA stays P-384 with a planned move to ML-DSA
  ([Q-413](../QUESTIONS.md#settled); roadmap M4.14, M4.16, M4.31; decision
  0074).
  **Superseded 2026-12-29** (bootkeysets1, roadmap M4.26): Secure Boot's
  RSA-2048 gave way to crypto-policy section 3.6 ([Q-409](../QUESTIONS.md#settled),
  [decision 0074](../decisions/0074-the-cryptography-crate.md)) -- a key set
  of PK, KEK and db, `rsa-4096` for every machine, `rsa-3072` for one whose
  recorded firmware refuses RSA-4096, and `rsa-2048` only for one that
  refuses RSA-3072 as well (D-20261225-0925). RSA-2048 stays for the PCR
  policy key until 04-pcrkeyecdsa lands (EX-3b, rewritten there).

### Keys

- **Secure Boot keys are made with OpenSSL** (Q-163) by `atomos keys
  secure-boot` alone (Q-164); the signing is OpenSSL's too since Q-204. An
  image built without them is unsigned and warns loudly at every build.
  **Superseded 2026-12-13** (Q-405): every project has its keys, and no
  build is unsigned. **Built 2026-12-13** (roadmap M20.5): `atomos init`
  makes the machine's db key and certificate, RSA-2048 (Q-202), and a build
  without them is refused. **Changed 2026-12-29** (bootkeysets1, roadmap
  M4.26): `atomos init` makes the project's `rsa-4096` Secure Boot key set
  -- PK's and KEK's private halves into the vault, the db key and the three
  certificates into the machine's keys -- and `atomos key create
  secure-boot` a set for a project or a machine that has none; each
  machine signed by the set its enrolment record names (crypto-policy
  section 3.6). **And the PCR policy key** (2026-12-13, decision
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
  `sth1` and `sth2.nts.netnod.se`, and since decision 0207 TimeNL's
  `ntppool3` and `ntppool4.time.nl` — two of each of three operators, so
  that one server that lies is outvoted and an operator that lies is
  outvoted by the other two —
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
  acceptance tests leaving nothing out -- every disturbance, every claim --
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
  `audio`, `microphone`, `camera`, `serial`, `tpm`, `kvm`, `tun`, each
  documented with the device files it opens; the kiosk always has the console
  and input. **Built 2026-12-25** (nativeservices, M3.22) for services, with `gpio`
  added for the GPIO character devices: one table, each word's files, classes
  and group ([services](../modules/services.md#devices)), which the kiosk's
  render-node grant reads too; a `devices` key of the kiosk's waits.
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

**Left:** the image -- the plan written into it behind the preview feature
`network-manager-preview`, which release builds refuse, and the units, with
`CAP_NET_ADMIN` and `AF_NETLINK` and `AF_UNIX` alone --;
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
