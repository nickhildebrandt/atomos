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

**Built:** the early unit and `atomos-agent` holding the open vault (points 2
and 3, by the passphrase and by a VM's hypervisor credential — [decision
0031](../decisions/0031-the-vault-opened-at-boot.md)), and NetworkManager's two
secrets through the agent ([decision
0032](../decisions/0032-networkmanager-asks-the-agent.md)). **Left:** the
installer's seal and opening by it (point 1, with the installer), and the
table of services and their entries with the socket (point 4, with its first
customer).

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
3. **`atomos-agent` holds the open vault** — the one process with the master
   keys in memory (`secrecy`, `zeroize`), confined like every unit, answering on
   a Unix socket only.
4. **The build writes a table** — each entry and the unit allowed it — from the
   `vault:` references and the modules that consume them. The agent asks the
   **kernel** which unit is on the other end of the socket (the peer's cgroup),
   **never what it says it is**. NetworkManager's two secrets go through a secret
   agent of atomos's that asks the same way.

---

The entries below were answered 2026-10-11.

## Q-123 — The vault block, and what a VM's credential holds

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

The entries below were answered 2026-10-16.

## Q-126 — `| raw` goes, and a list prints as Jinja2 prints it

Rather than mend `| raw`, it **goes**. It was the one way out of decision 0021
— every value is exactly one clean YAML value — and it has little left to do:
a list or a table atomos prints as YAML anyway, and YAML from a command comes
in through `parse: yaml` (Q-073). What is left is the gap for broken or
smuggled YAML.

**First, a check:** is there a case in the examples or the tests that only
`raw` solves? If none, it goes without replacement, its documentation with it.
If one, that case becomes a new question.

Otherwise way a: the engine prints a list and a table as Jinja2 does. A table
still walks in the order of its keys, documented as a deliberate difference
from Jinja2.

## Q-127 — The Jinja2 built-ins a configuration can use

**Way a.** Added, each held to Jinja2 by recorded cases: `tojson`,
`truncate`, `center`, `wordwrap`, `wordcount`, `urlencode`, `filesizeformat`,
`striptags`, `xmlattr`, `forceescape`, the test `callable`, and the functions
`cycler` and `joiner`. **Not** `random` and `lipsum` — they answer by chance,
against §13 — nor `pprint` and `urlize`, which are for web pages and of no use
here. Quality as high as ever.

## Q-128 — The runtime vault, and the host keys

1. **Where (1a):** a subvolume of its own on the first pool, made where the
   pool is made, for the agent alone. Without a pool there is no runtime vault
   (stateless, Q-114).
2. **What protects its key (2a):** a key derived with HKDF, under a label of
   its own, from the build-time vault's master key. A rebuild from the same
   vault file opens it, a changed passphrase too.
3. **The host keys — changed from 3a:**
   - **Ed25519 alone.** No RSA, no ECDSA. A principle: whatever is generated
     is as strong cryptographically as it can be.
   - Debian's `sshd-keygen` makes them on the first boot; the agent keeps them
     in the runtime vault.
   - **Handed over as systemd credentials, not written back to `/etc/ssh`:**
     `LoadCredential=` points at the agent's socket, systemd asks when the unit
     starts, and the secret lies only in that one unit's private credential
     directory — never on a disk, never swapped out. The agent recognises the
     unit asking and gives out only what the Q-115 table allows. `sshd` reads
     the key from its credential directory through a drop-in; Debian's unit
     stays untouched.
   - **This is the general way** the vault gives files to any service systemd
     starts. No FUSE or proc-like file system of its own. NetworkManager stays
     with the secret agent.

The machine id goes on the pool, not in the vault. A name in both halves stays
an error.

## Q-129 — At most 100,000 values in a configuration

**Way a.** The 16 MiB stay for text; and a configuration prints at most
**100,000 values**. The error names the number.
