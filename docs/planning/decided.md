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
**Left:** the pools the build makes, which wait for
[Q-118](../QUESTIONS.md#q-118--a-virtual-machines-pool-mkfsbtrfs-makes-a-different-disk-every-time);
the assignment file in the image and the service that applies it, and interface
assignments in the YAML, which wait for
[Q-119](../QUESTIONS.md#q-119--the-assignment-at-boot-what-the-service-applies-and-when).

**The build** makes a virtual machine's pool partition a filesystem when it
writes the disk: `mkfs.btrfs` from the image's own `btrfs-progs`, in the build
sandbox, the pool's name as its label, its subvolumes, and UUIDs derived from
the configuration so that the same configuration is the same disk (§13). The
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
stateless machine; the build says, as an **info**, that they do not. The
**assignment file** the installer otherwise writes, which updates use too, goes
**into the image**, and a **small service of atomos's own, in Rust, in a crate
of its own**, reads it **at every boot** and applies it. As much as possible at
compile time; only the assignment at run time. The settings format is reused,
so the permutations stay few and nothing is special-cased:

1. **Reading the one assignment file is the approach** — one source of truth,
   the `atomos-settings` format that the installer and updates already share; a
   second mechanism would drift. Everything but the assignments — hardware
   bindings, secrets — is baked into the image.
2. **A unit of its own, not `atomos-init`.** `atomos-init` is PID 1 in the
   initramfs: no network, no vault, no finished root. Applying configuration
   needs a running system — NetworkManager there, the vault open, the mounts
   ready — so it is systemd's territory, with real `After=` and `Wants=`.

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
