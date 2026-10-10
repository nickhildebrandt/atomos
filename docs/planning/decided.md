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

## Q-111 — `atomos write-image` asks, and zeroes the rest with `BLKZEROOUT`

**It asks**, naming the disk — vendor, model, size, removable or not, read from
`/sys/block` — and writes only after `yes`. `--yes` answers it for a script;
without a terminal and without `--yes` it refuses. A question that names the
disk costs a second and is the one protection against the mistake the checks
cannot see. A non-removable disk is **not** refused for being one.

**What the image does not hold is zeroed with `BLKZEROOUT`**: the device's own
command where it has one — fast on an SSD or an NVMe drive — and otherwise no
slower than `dd`.

**Condition:** `write-image` is **at least as fast as `dd`**, ideally faster:
optimised as far as it goes, and measured against `dd`.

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

## Q-113 — The kiosk, in three dimensions

**Navigation** is configured in the YAML, and both are possible: only the page's
own origin (that of `kiosk.url`), or a list of further allowed sites in an
`allow` field.

**And the kiosk is broader**, in three dimensions that combine freely:

- **What is shown.** A web page — **remote**, or **served on the machine
  itself** by code deployed there, whose dependencies on the system have to be
  right (an app hangs off the network target anyway, and so does Chromium) —
  **or any application instead**: any command, things copied over. Every kind of
  application and command can be named for a kiosk.
- **With or without a display — several backends.** A graphical application
  needs Weston; one that is not does not, and the configuration can say so.
- **Root or not.** A `needs_root` field: when true, the kiosk runs as root —
  a hardware service, say — and **the build warns** that this may be unsafe.

**Chromium's defaults:** for a web page atomos configures Chromium sensibly
through the managed policies it ships, so the browser is right for a kiosk from
the start. Language and the like come from the settings that hold for the whole
system: the locale and the keyboard.

**Fixed frame:** no unit Debian ships is changed. No shipped file is touched;
only units of atomos's own are added (§12a).

## Q-114 — The build makes a virtual machine's pools; persistence follows from the configuration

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

## Q-116 — Bonds in the settings file

A **`bonds:` part of the settings file**, each bond a name and the hardware
addresses of its ports; a network's `port:` names a bond as it names a hardware
address. The bond **is** the port, the port rule is unchanged, and a bond name
that collides with a network's is refused.

**Not only LACP**: the common modes — **LACP** (802.3ad) as the main and default
case, the link checked every 100 ms, the switch on the other side configured to
match; **active-backup**; and the **balance** modes — under clear names rather
than the kernel's abbreviations (`lacp`, `active-backup`, `balance-rr`,
`balance-xor`, …), mapped to the kernel's internally.
