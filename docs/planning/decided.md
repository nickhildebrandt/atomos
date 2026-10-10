# Decided, not built yet

What the owner has decided and nobody has built yet, in full, so that the
decision outlives the question that asked for it. An entry leaves this page in
the change that builds it, for the place it then lives — a decision record, a
module's page, the schema — and the [questions' index](../QUESTIONS.md#settled)
points there instead.

Answered 2026-10-07 unless an entry says otherwise.

---

## Q-085 — Six output formats, several per build, and `write-image`

**Built:** the formats `uki`, `qcow2`, `vmdk`, `vhd` and `raw`, several per build,
written in parallel (Q-110) — [decision 0027](../decisions/0027-every-disk-from-one-layout.md) —
and `atomos write-image` ([the CLI](../cli.md)). **Left:** `live_installer`,
which waits for the installer and the live image.

**The formats:** `uki`, `qcow2`, `vmdk`, `vhd`, `live_installer`, `raw`. The
system is built once and wrapped in every format the `output:` list names.

- `raw` is the GPT disk the qcow2 writer already lays out, written sparse. For a
  target that is installed, a `raw` image holds only the ESP — a boot stick, not
  an installed system — and the build **says so loudly** (§6a), so that nobody
  takes one for the other. That the installer is missing from it is no special
  case: `network_boot` and the virtual formats have none either.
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

## Q-112 — A PPPoE network's session has its name

**The session device has the network's name**: the `ppp` device that carries
the traffic and the public address is `external`. The **port** gets a derived
name — `external_port`, cut to the kernel's fifteen characters — refused where
it collides with another network's. The rule stays one rule: the device that
carries the addresses has the network's name; the port is touched by nothing
but the session, so its name only has to be stable.

NetworkManager's confinement (Q-091) gains `/dev/ppp` and the `AF_PPPOX` socket
family for the `pppd` it starts — granted with the profile and proved by its
boot, not before.

**Condition:** atomos makes sure **by itself** that every firewall rule and
every other rule applies to the **right** interface, and where the physical
port needs securing of its own, it secures it. The configuration is as safe as
it can be and the right decision is always made automatically, so that a
misconfiguration by the user is practically impossible.

## Q-114 — The build makes a virtual machine's pools; persistence follows from the configuration

**Built:** mounts by UUID, label or btrfs subvolume, on every target —
[the schema](../schema/README.md#a-filesystem-that-exists-already-is-mounted-by-what-it-is),
[the storage module](../modules/storage.md) — and persistence decided from the
pools, a stateless image saying that it is one —
[the schema](../schema/README.md#pools-decide-what-the-first-boot-remembers).
**Left:** the pools the build makes, by the writer Q-118 decided; interface
assignments in the YAML, as Q-119 decided.

**The build** makes a virtual machine's pool partition a filesystem when it
writes the disk: the pool's name as its label, its subvolumes, and UUIDs derived
from the configuration so that the same configuration is the same disk (§13) —
written by atomos's own btrfs writer, because `mkfs.btrfs` cannot be made to
write the same bytes twice (Q-118). The
build is the one place that knows deterministically what belongs on the disk,
and **nothing that runs on a machine ever decides "looks empty, I will format
it"** — that logic belongs to the installer alone, where a person assigns the
disk.

**Persistence is a property of the configuration, not of the delivery** (Q-063):
a configuration without pools is stateless, one with pools persistent, and one
configuration can in principle be either — a runner without, a development VM
with. Who makes the pools follows from the delivery:

- **a virtual machine** — the build, as above;
- **network boot with persistence on real hardware** — the installer, still to
  come; `network_boot` refuses `state` until then (Q-093);
- **live or network boot without state** — boots through and is never set up.

**Every configuration can be built stateless**, the one exception being disks
and pools, which are incompatible with statelessness by nature and not needed
there. Everything else has to be expressible without persistence.

**Mounts, a general feature.** A mount is declared by **UUID, label, or
btrfs-specifically**, and becomes a systemd `.mount` unit — "always mount the
disk with this UUID". It is the **one disk and storage feature available in a
stateless image**, a VM or network-booted, because runner VMs often have no disk
at all.

**Assignments without persistence.** The hardware-bound checks the installer
otherwise makes — the PPPoE connection, the assignments — cannot run on a
stateless machine; the build says, as an **info**, that they do not. *The
service this answer decided — the assignment file in the image, applied at
every boot by a small Rust service of atomos's own — is **withdrawn by
Q-119**: a stateless image is bound by the build at compile time, an installed
machine by the installer on its disk, and neither needs a service at boot.*

**No separate persistence option.** atomos **decides by itself** whether
persistence, and so an installer, is possible, and says — an **info**, not a
warning — only for a stateless image that it is one.

**How a stateless configuration comes about.** **As much as possible in the
YAML**: everything that is not sensitive, network interface assignments
included. When something needed is missing, that is a **clear build error**.
**Secrets never go into the YAML**; they always go through the **vault** —
interactively, through a terminal interface that asks and configures, or
configured beforehand and then run through non-interactively. **None of this
interactive configuring happens on the machine the image is built on.**

**Interface assignments in the YAML generally**, in the persistent case too:
identical machines whose interfaces are known can be assigned in advance — by
the identifier that identifies an interface best. Every other non-sensitive
setting can be kept in the YAML as well.

## Q-115 — The vault at boot

All four points as recommended:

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
3. **`atomos-agent` holds the open vault** — the one process with the master
   keys in memory (`secrecy`, `zeroize`), confined like every unit, answering on
   a Unix socket only.
4. **The build writes a table** — each entry and the unit allowed it — from the
   `vault:` references and the modules that consume them. The agent asks the
   **kernel** which unit is on the other end of the socket (the peer's cgroup),
   **never what it says it is**. NetworkManager's two secrets go through a secret
   agent of atomos's that asks the same way.

---

The entries below were answered 2026-10-10, in the round after.

## Q-117 — Two cuts at the package step, and no third

The measurement stands, and with it the verdict on building our own: **no apt
or dpkg clone, no fork, no fetching of the `.deb`s ourselves.** dpkg can do
nothing by itself, unpacking in parallel would be a few seconds at most and not
worth a fork carried across releases, and fetching ourselves gains nothing,
because the link is the limit. The `srcpkgcache` fix already built
(38.4 s → 30.7 s) stays.

Of the three cuts: **a and c, not b.**

**a — one index check per build.** Only the first package step of a build
checks the archive's state, running `apt-get update`; the later steps trust the
same **signed** state established in this build — recognised through the
existing Q-079 mechanism, the digest over the `Packages` lists named in
Debian's signed `InRelease` files. Not trust out of the blue: the signed state
established once instead of eleven times.

**c — an overlay at the sandbox's boundary.** The existing tree is laid under
read-only, each step gets a fresh upper layer, and only that layer — exactly
what the step changed — is read back. It scales with the change instead of the
image, and the gain grows with large images. The tree stays data (decision
0010's principle); only the mechanism beneath it changes.

**Not b**, adjacent package steps as one apt run: it gives up the cheap single
edit Q-106 bought — a changed module's packages would reinstall all of them —
and that edit is the one a person waits for most often while developing.

Both are wanted changes, and the rules they touch may be adapted in
CONTRIBUTING: §13's line for a, decision 0010 for c.

## Q-118 — A btrfs writer of atomos's own

**Way a.** atomos gets **its own btrfs writer**, as it already writes squashfs,
FAT, GPT, qcow2, VMDK and VHD itself. It writes **only the empty btrfs
filesystem a pool starts as**, deterministically and byte for byte the same —
the superblock and its copies, a leaf for each internal tree, every UUID and
time derived from the configuration. **No btrfs driver, no rewrite**: at run
time the real kernel btrfs takes over without any restriction.

Why: `mkfs.btrfs` draws the chunk tree's and the subvolumes' UUIDs at random
and sets the times from the clock (it does not read `SOURCE_DATE_EPOCH`); two
runs differ in 2032 bytes, and §13's byte identity would be impossible.

Held to two oracles: `btrfs check` must call the result valid, and the tree
dump (`btrfs inspect-internal dump-tree`) must match the one of a real
`mkfs.btrfs` — but for the UUIDs and times derived on purpose. Fuzzed at the
writer besides, and mounted and booted in the VM. Should a future btrfs change
the layout, the comparison fails in the test at once.

**Condition:** worked on very carefully and tested enormously thoroughly — it
has to be sound, and work with btrfs without any restriction.

## Q-119 — Bound at compile time, and no service at boot

**Way a, and the boot-time service is dropped** — deliberately taking back that
part of Q-114 ("a small Rust service applies the assignment at every boot").

A **stateless image** is bound by the build at compile time (`atomos build
--settings` writes the `.link` files and keyfiles) — no service at run time. An
**installed machine** has its binding written to its disk by the installer,
where it is at boot anyway and loaded natively. **Neither** needs a service
that runs before udev, and so the §15 exception with the `PrivateTmp` ordering
cycle is not opened at all.

**What stays of Q-119:**

- **The identifier in the YAML:** `port:` on a network takes a hardware
  address, a bond **or a PCI path** (`pci-0000:03:00.0`, udev's `ID_PATH`,
  matched by a `.link` file with `Path=`). A PCI path names the same slot on
  every machine of the same build — exactly what "identical machines, known
  interfaces" needs.
- A network assigned in the YAML is not asked by the installer; binding it a
  second time in the settings is refused (one place per thing, §11c). A
  stateless target with a declared network that neither the YAML nor
  `--settings` binds is a **build error** that names it — instead of today's
  "not built yet".

## Q-120 — zbus for the secret agent, and a hypervisor credential for a VM

**Part 1 — D-Bus through `zbus` (way 1a).** The secret agent speaks D-Bus
through `zbus`: pure Rust, the ecosystem's standard, static with musl without
trouble. D-Bus is the right way, and further systems can be connected through
it later.

async comes in as a **named §14 exception**, and **narrowly**: "`zbus` and its
executor, in the secret agent alone, for the D-Bus traffic with NetworkManager
alone" — not "async allowed", just as §14 keeps the exception for `atomos-oci`
named and narrow. The reason for the narrowness: this is the process that holds
the vault's master keys in memory as root, and its audit surface stays as small
as it can be.

**Part 2 — a VM opens its vault unattended (way 2a).** A virtual machine may
open its vault from a **hypervisor credential** — systemd takes credentials from
the hypervisor (SMBIOS type 11; QEMU, libvirt, Proxmox) — **for `target: vm`
only**, and said by name in its summary. **Never** as a fallback after a failed
TPM seal; Q-115 stands untouched. Why: a runner VM is exactly the machine
nobody types at and no installer seals, the hypervisor is the one thing a VM
trusts anyway — and it is the only way the acceptance test can open a vault
without a person.

## Q-121 — A socket only PPPoE uses

**Way a.** A socket that carries **only PPPoE networks, each tagged**, is
allowed and named after the network: the socket `external_port`, the VLAN
device on it `external_vlan`, the session `external` — each cut to fifteen
characters and refused on a collision, as Q-112 decided. Only the session
carries an address; the firewall's rules name `external`; the port and the VLAN
device accept nothing (default deny). For every other socket the port rule
(§11c, Q-046: exactly one untagged network per socket) stays as it is.

The background: the commonest German uplink is PPPoE tagged with VLAN 7 on the
modem's port, which carries nothing else — and it could not be bound until now.
And to place it: this is **not an internal network** opened for use, but **the
interface to the provider** — rules of its own hold there, deliberately narrow
and exactly defined, and there setting the VLAN is allowed.
