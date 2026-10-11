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

---

The entries below were answered 2026-10-11.

## Q-123 — The vault block, and what a VM's credential holds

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

## Q-124 — A rate holds each direction

**Way a, with a split form on top.** A route's `rate` **counts and holds each
direction on its own**. Until now it counted only the route's own direction and
the replies came back through `ct state established` uncounted — a rate on the
way out held the upload and let the download run at the line's speed, against
what the schema promises.

Two forms, both wanted:

- **The plain form** `rate: 1mbyte/second` — the **same** limit each way (the
  usual case, the way a line is sold).
- **The split form**, e.g. `rate: { ingress: 10mbyte/second, egress:
  1mbyte/second }` — in and out held **differently**; a direction left out is not
  held at all.

In the same change, two faults the review found, whichever form: a **group's**
and a **client's** rate count everything the client sends from its network
rather than only what the routes narrowed to the group carry (against Q-089),
and a group narrowed in **two routes** gets two buckets rather than one. Both are
mended: a group's and a client's rate become named limits like a route's,
counted by the rules of the routes narrowed to the group and by nothing else —
one group, one bucket.

## Q-125 — An account's id comes from its name

**Way a.** An account's id is **derived from its name** — a digest, into the
account's id range — and on the rare collision the next free one, in the order
of the names; the collision is said loudly at build time.

The same name keeps its number whatever else is added, removed or reordered;
nothing is written down, and two builds of one file still agree (§13). It mends
the trap at its root: each account took the lowest free id in declaration order
and the database was made afresh every build, so on a pool or a mounted
filesystem, which holds owners as numbers, removing an account moved the ids of
those after it, and their files belonged to nobody or to the next account made.

Way b — an optional `uid` per user and group — may be added **beside it later**,
should a machine ever have to match ids it does not own.

## The template engine becomes atomos's own

**Answered 2026-10-11, without a question number.** The patched MiniJinja copy
under `third_party/` (Q-104: MiniJinja 2.24.0 plus the patch for repeating a
sequence and for printing one past the output's bound) becomes **a crate of
atomos's own** — atomos's Jinja engine, in `crates/`, no longer under
`third_party/`. Taken over whole, and then:

- gone through **completely**, and optimised as far as it will go;
- brought **fully to atomos's standards** — CONTRIBUTING, the shape of a crate,
  errors, style;
- made **testable**, with a **very large test coverage**;
- **faster and sturdier**, every fault that can be reached removed.

The patch is part of it then, and the matter is closed — no waiting for a
MiniJinja release and no carrying the copy forward. To be done **carefully, well
and sensibly**.
