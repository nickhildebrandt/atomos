---
type: explanation
area: secrets
---

# Trust and keys

A machine needs secrets: a password for its uplink, a key for a tunnel, the
host key its SSH server answers with. atomos keeps what a project gives in one
sealed file per project, the vault, and lets each machine open only what it
uses, only on the hardware it was installed on, and only while it runs the
image that was signed for it; what a machine makes for itself, such as its
SSH host key, it keeps in its runtime vault or seals to its TPM. This page explains the chain that makes this so: who opens the vault,
how a secret reaches a machine, and what the firmware and the TPM add.

## The chain at a glance

Each step opens the next, and each step's key is held by something different:
a person, the build, the firmware, the TPM, a service of atomos's own.

{{#diagram trust-and-keys}}

## The vault

The vault, `atomos.project.vault`, lives beside the project file and goes into
the project's Git repository with it. It is one file: a line for each secret,
the secret's name readable and its value sealed, and a final seal over the
whole file, so that a line taken out, added or swapped for another is noticed
when the file is opened.

The values are sealed with AES-256-GCM-SIV (RFC 8452), an authenticated cipher
that stays safe when the same random nonce comes up twice. One random key, the
file key, seals every value. The file key is in turn sealed once for each
administrator, as `age` seals a file for an SSH key: the administrator's
Ed25519 key is mapped to an X25519 key (RFC 7748), a key agreement with a key
made for this seal alone gives a shared secret, and HKDF-SHA-256 (RFC 5869)
derives the key that wraps the file key. So adding an administrator seals the
file key once more, and removing one seals the vault under a new file key.

The recovery key is one more such recipient. atomos prints it once, when it
makes the project; it opens the vault and admits a new administrator when no
administrator is left. Keep it offline, apart from every administrator's
machine.

## The machine's vault

A machine does not carry the project's vault. When `atomos build` builds an
image, it seals the secrets that machine's configuration refers to, and only
those, into a vault of the machine's own, which the image carries. A stolen
image gives away what one machine uses, sealed; never the project's other
secrets.

The machine's vault and the passphrase it opens with are kept in the
project's vault, in a compartment of the machine's own, `machines/<machine>`:
sealed with the project's vault key, its name in the clear and nothing of what
it holds. The project's vault is the only one; no file beside the machine's
keys holds a private key of it. The first build makes the machine's vault,
and every later build keeps it, sealing it again only where what it holds
changed. It has to be kept: the machine's state on its pool, and its backups,
are opened by keys derived from it, and so the project's vault and an
administrator's key alone open a machine's backups again. So the project's
vault is an input of the image like the configuration and the packages, and
the same project, vault and keys directory build the same image, bit for bit.
A build that made the machine's vault or sealed it again says so; the
project's vault it wrote is committed with what changed.

To build a machine on another computer, nothing of its vault is brought: the
project's vault, which the repository keeps, holds it. What is brought is the
keys directory, for the keys its images are signed with. A build leaves a
witness of the vault beside the project,
`atomos.project.keys/<machine>/vault.kept`, which names the compartment and
the vault's identity, a digest that says nothing of its secret. On that
computer, a project's vault that lost the compartment -- put back to one
before it, or written over -- or keeps another vault of the machine in it --
a merge that kept another computer's first one -- stops the build before it
writes anything: a vault made anew, or another one, would be one the machine
opens neither its pools nor its backups with. The witness is that computer's
alone: a fresh clone has none, so commit the project's vault after every
build that says it wrote it. Where the machine was set up anew from the
vault the project's vault keeps now, take the old witness away. Only a
machine that is installed anew, and keeps nothing, starts over with `atomos
vault remove <project> machines/<machine>`, confirmed by typing the
machine's name; the next build then makes a new vault.

Where a person types the key that opens a vault, atomos stretches it with
Argon2id (RFC 9106) at 128 MiB of memory and three passes, so that every guess
costs an attacker the same.

## Secure Boot and measured boot

A machine starts one signed file, the unified kernel image, which holds the
kernel, its command line and the initial file system. The firmware checks its
signature against the machine's Secure Boot keys before it runs a byte of it;
the command line carries the root hash that verity checks every block of the
system against. A changed system, a changed command line or an unsigned kernel
does not start.

The TPM 2.0 adds memory to that check. Each step of the start measures the
next into the TPM's platform configuration registers (PCRs), which can only be
extended, never set:

- **PCR 7** holds the Secure Boot state and the keys the firmware trusts.
- **PCR 11** holds the unified kernel image the machine started.
- **PCR 12** holds any command line added to it, and has to be empty.

A secret sealed to the TPM opens only while those registers hold the values
the seal names. atomos does not seal to one exact image, which would make every
update unseal and seal again; it seals to a policy, signed with a key of the
machine's own, that names the PCR 11 values of every image signed for that
machine (TPM 2.0 `PolicyAuthorize`). As soon as the machine leaves its early
start, PCR 11 is extended again, and the seal no longer opens: a service that
runs later cannot ask the TPM for the key.

## While the machine runs

`atomos-keyring`, a service of atomos's own, opens the machine's vault and
holds it. It has no capabilities and talks to nothing but local sockets. It
hands each service the secrets that service names, one credential each, as
systemd's `LoadCredential=` passes them, and nothing else.

What a machine with a pool makes for itself, such as its SSH host key, it
keeps in a runtime vault on that pool, sealed under a key derived from the
machine's vault with HKDF; a machine whose vault keeps no such key seals it to
its TPM instead ([The SSH host key](#the-ssh-host-key)). A vault that does not open stops the machine and says why: a
machine that starts without its secrets would serve without them.

## The passphrase from a hypervisor

A virtual machine whose configuration sets `vault.unlock: hypervisor` does
not open its vault by a TPM: its hypervisor hands it the vault's passphrase
at every start, in the systemd credential `atomos.vault`. A credential is a
named secret systemd hands a service, as
[systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
describes. A hypervisor passes one in the machine's SMBIOS tables, as an
original equipment manufacturer (OEM) string, SMBIOS type 11, that reads
`io.systemd.credential:<name>=<value>`. systemd reads it at boot and hands
`atomos.vault` to `atomos-keyring` alone, which opens the vault with it. One
line break at the end of the value is not part of the passphrase. A machine
started without the credential does not open its vault, and says on its
console that the hypervisor passed no credential `atomos.vault`.

With QEMU, pass the credential from a file:

```text
-smbios type=11,path=<file>
```

The file holds one line, `io.systemd.credential:atomos.vault=<passphrase>`,
and only the user QEMU runs as can read it: mode `0600`, owned by that
user. QEMU also takes the string on its command line:

```text
-smbios type=11,value=io.systemd.credential:atomos.vault=<passphrase>
```

A command line is no place for a secret, though: every user of the host can
read it, in `ps` or in `/proc/<pid>/cmdline`, for as long as the machine
runs. Another hypervisor passes the same string where its settings offer
strings of SMBIOS type 11.

Whoever controls the hypervisor can open this vault, and root inside the
machine can read the passphrase from the SMBIOS tables for as long as the
machine runs. This way is to go (decision 0063): a virtual machine is then
to open its vault by its virtual TPM, as a PC opens its vault by its TPM.

## The SSH host key

An SSH server proves who it is by signing each connection with its host key
(RFC 4253). A client remembers the key the first time and warns when it
changes, which is the one defence SSH has against a server that only claims
to be the machine. A key that changed at every start would teach people to
accept a changed key, so every atomos machine keeps one host key for its life:

1. **Made on the machine, never in the image.** A key in the image would be
   the same on every machine built from one configuration. On its first start
   the machine makes one Ed25519 key.
2. **Kept.** A machine whose runtime vault opens at boot, on its pool, keeps
   it there. Every other machine -- one without a pool -- seals it to its
   TPM and keeps the sealed copy
   on its EFI System Partition, beside its machine ID: the signed policy of
   [Secure Boot and measured boot](#secure-boot-and-measured-boot), with
   PCR 7 and PCR 12, so the copy opens only on this TPM, under the Secure Boot
   state it was sealed in, and only while the machine runs an image signed
   for it. When the system has started its services, systemd
   measures past the policy's moment, and the machine stops rather than run
   on where that measurement fails.
3. **Opened at every start.** Before the system starts its services, while
   the policy still opens it, the machine opens the key. A start that finds
   one makes none. The EFI System Partition is not signed, so anyone who
   held the disk could have put a copy there sealed some weaker way, which
   systemd would open all the same. Before anything opens the copy, the
   machine's first program checks that it is sealed exactly as atomos seals
   it: to the TPM, by the image's policy key, to those PCRs. It refuses any
   other copy, says why on the console, and makes a new key.
4. **Held by an agent, never by the server.** The key goes to an `ssh-agent`
   of its own, and `sshd` asks it to sign; a flaw that reads the server's
   memory finds no key there.

When the key does not open (another TPM after the mainboard is replaced, the
TPM cleared, Secure Boot switched on or off, or an update of the Secure Boot
databases, which today changes the key too), the machine says so on its
console, makes a new key and seals that in place of the old one, which it
keeps aside on the EFI System Partition -- the first one it replaced, never
written over -- and its claims report that the key changed. Clients then warn
once, and rightly where the machine's identity did change; where the old key
failed for a passing reason, an administrator puts it back, and where the
change was real, deletes it. A machine without a TPM, which atomos does not
support, makes a key of the start's own and says at every start that it keeps
none.

## What this protects, and what it does not

- **Every administrator can read every secret**, and the Git history keeps
  every older value. Removing an administrator stops future reads; it does not
  take back what they could read. Change the secrets they knew.
- **A vault file replaced whole by an older copy still opens.** The seal over
  the file notices a line changed, not the whole file rolled back; Git's
  history is the record of which copy is current.
- **Every image signed for a machine opens its seals**, an older one too,
  until atomos keeps the lowest version a machine accepts in the TPM itself.
- **The TPM alone does not protect a machine stolen whole**: it starts, and
  opens its vault, wherever it is plugged in. Where a machine is not physically
  secured, a PIN at start closes that gap; it is planned.
- **Sealed at installation, kept by the machine**: atomos Setup seals the
  vault's passphrase to the image's signed policy and the Secure Boot state
  (PCR 11 and PCR 7) when it installs the machine; the machine's first start
  opens it and seals it again, bound to PCR 12 besides, and every later start
  opens it before the system starts. The passphrase is never asked for on
  the machine: a vault that no longer opens -- another Secure Boot state,
  another TPM -- is recovered through atomos Setup (decision 0258).

## Related

- [Keep a secret](../get-started/keep-a-secret.md)
- [Manage administrators and the recovery key](../guides/users/manage-administrators.md)
- [Manage Secure Boot keys and the TPM policy](../guides/secrets/manage-secure-boot-keys.md)
- [Image-based and stateless](image-based-and-stateless.md)
- [Updates and boot assessment](updates-and-boot-assessment.md)
