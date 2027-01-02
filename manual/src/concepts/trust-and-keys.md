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
SSH host key, it keeps in its device vault or seals to its TPM. This page explains the chain that makes this so: who opens the vault,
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
owner, each administrator who holds `full`, as `age` seals a file for an SSH
key: the administrator's Ed25519 key is mapped to an X25519 key (RFC 7748), a key agreement with a key
made for this seal alone gives a shared secret, and HKDF-SHA-256 (RFC 5869)
derives the key that wraps the file key. So adding an owner seals the
file key once more, and removing one seals the vault under a new file key.

The recovery key is one more such recipient. atomos shows it once, as 27
words, when it makes the project, and you write them on paper by hand. It
opens the vault and admits a new administrator when no administrator is
left. Keep the paper offline, apart from every administrator's machine.

There is one vault for the whole project, because that is what a reference
means: the configuration never holds a secret, only `vault:<entry>`, and
the same entry is the same secret in every file of the project. The vault
has no passphrase of its own. Each owner opens it with their own
administrator key, so the passphrase an `atomos vault` command asks for is
the passphrase of your administrator key.

### Whom a new vault is sealed for

The project file is anyone's who can write to the repository, so its list
of administrators is no proof of whom to seal a vault for. `atomos vault
init`, which makes a vault where the project has none, names each owner
and the recovery key by name and fingerprint first, and writes nothing
until you vouch for them: you type `yes`, or, where nobody is asked or under `--yes`,
you give `--fingerprint` for each of them and for no other. It asks for no
passphrase, because sealing needs only public keys.

A project that lists no administrator is refused; `atomos admin init`
makes the first administrator's vault itself. A second vault where one
exists is refused too: it would lose every secret in the old one, with no
way back.

## How secrets go in and come out

- **Everything is asked before the work starts.** A command asks for the
  passphrase and the secret before its first step. A passphrase typed wrong
  is found when the key is opened, right after you typed, not in the middle
  of the command's work.
- **Nothing secret is typed on the command line.** An argument is visible in
  the process list to every account on the computer. A passphrase and a
  secret are typed on the terminal with the echo off, or read from the
  file their flag names: `--passphrase-file` for your administrator key's
  passphrase, `--file` for a vault entry's secret, `--recovery-key-file`
  for the recovery key's words, `--vault-passphrase-file` for the vault
  `atomos test --vault` opens. Where a flag names `-`, it is standard
  input, for one secret of a run. That is what a script uses. Nothing else
  reads standard input: where nobody is there to type, or under `--yes`, a
  secret with no file named is refused before anything is asked, and the
  refusal names its flag. While the echo is off, an interrupt, a hang-up,
  a termination or a stop puts the terminal back first; a stopped prompt
  asks again once it is continued.
- **The names are in the clear, on purpose.** `atomos vault list` shows the
  entries without a passphrase, and `atomos validate` checks references
  without one.
- **A secret is printed only when you ask for it by name.** A command that
  prints secrets ends up in a shell history, a terminal's scrollback and
  somebody's screen recording, and what needs a secret is the machine, which
  takes it from the vault itself. `atomos vault show` prints one entry, and
  only with `--reveal`, which says that this is what you want. It prints the
  secret as it was put in, with nothing added; a secret that is not text is
  printed in base64, and the command says so.
- **A check opens everything.** `atomos vault verify` opens the vault and
  every entry in it, names any entry that does not open and says how many
  administrators' keys the vault is sealed for.

## Secrets the project derives

Some entries are keys atomos derives for the project rather than secrets a
person chooses. Among them are the root of the project's internal
certificate authority, `ca_root`; a WireGuard key, `wireguard_<network>`
for a network reached by WireGuard and `wireguard_<link>_<end>` for each
end of a link; a router pair's authority; the key a machine's receiver of
pushed versions answers with; the backup's SSH keys; and the SSH host
authority, `ssh_host_authority`. The names of these entries contain an underscore, which no name a person gives can,
so the two never meet. A build makes such an entry where it is missing.

`atomos key rotate` makes one of them anew, in place of the one the vault
holds. You name it by its kind -- `ca-root`, `wireguard`,
`pair-authority`, `receiver`, `backup` or `ssh-host-authority` -- and, with
`--of`, by the network, link, pair, machine or entry it is of, where the
project derives more than one key of the kind. A link's two ends' keys are
rotated at once. Rotating the internal certificate authority's root issues
the certificates under it anew as well. The new secret
goes into the vault, and its public part into the project's keys directory,
over the one there. The summary names the machines to build again: each of
them trusts or carries the old one until it is built again. A device or a
peer that was given the public part by hand needs the new one too. On the
machine that issues the internal certificate authority's certificates, the
keyring says every day, from sixty days before the root expires, that it is
time to rotate it.

An entry a person put in is no kind of key: `atomos vault set` replaces
it. What is missing is not rotated but made, by the build. The SSH
host authority rotates through a transition, as [The project's SSH host
authority](#the-projects-ssh-host-authority) explains.

## What checking a configuration needs of the vault

`atomos validate` resolves every `vault:` reference against the vault, and
needs no passphrase to do so. A reference the vault does not hold is an
error, with the line it is written on. The exception is an entry the project
derives, which the build makes: the summary's `Secrets` row names it, with
the field that needs it.

A vault that is not there at all is only a note. A configuration is often
checked on a computer that does not hold its secrets, and refusing it there
would make `atomos validate` useless. What needs the secrets is the machine:
`atomos build` refuses a machine whose own vault opens at boot, however it
opens, the TPM's way too, when the project's vault is not beside the
project file, because the image carries the machine's vault.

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
[The keys of a build](the-keys-of-a-build.md#the-machines-vault) explains
what that makes of the project's vault for the build.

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
vault delete <project> machines/<machine>`, confirmed by typing the
machine's name; the next build then makes a new vault.

### The vault this computer wrote last

A build writes into the project's vault what it makes: a machine's
compartment, the root of the internal certificate authority, a receiver's
key. Throw your edits away, or lay an older copy of the project's folder
back, and the vault goes back with them. So every command that writes the
project's vault also keeps it, sealed exactly as it wrote it, beside the
witnesses: `atomos.project.keys/atomos.project.vault.1` is the newest of
the last three vaults this computer wrote, `.2` and `.3` the two before.
Each is written in the same step as the vault itself, so that a power cut
never leaves one without the other, and each is readable by you alone.

Before it writes anything, a build, a test of the project's machines and
every command that writes the vault hold the vault to the newest copy, by
the names that are in the clear. A vault this computer wrote before the
newest, one that lacks an entry or a compartment the newest holds, or none
at all, stops the command with one sentence that says so and names the way
back: `atomos vault restore` puts the newest back, and `atomos vault
restore --dry-run` first says what would come back, asking nothing. Where
the vault was written on another computer meanwhile, and each side holds
something the other lacks, both are named and nothing is merged until you
run the restore: it puts back what the vault lacks, each entry and
compartment opened from the copy with your administrator key and sealed
into the vault, and keeps what the vault holds. Where you put the vault
back, took it away or deleted something from it on purpose -- on another
computer too -- the same sentence names the other way: `atomos vault
accept` keeps the vault as it is, or that there is none, as the vault this
computer wrote last, and keeps the one it wrote last before as an older
copy; `atomos vault accept --dry-run` says first what it keeps and lets
go. No file is to be deleted by hand.

A copy is no second way into the project's secrets. It opens with the keys
the vault opened with when it was written, and a copy sealed to a key the
vault is not sealed to any more -- an administrator removed, the recovery
key replaced -- is not kept.

What such a write takes out of the vault is kept all the same, by the key's
fingerprint alone, in the clear:
`atomos.project.keys/atomos.project.vault.taken-out` names every key a
command on this computer took out of the vault, with the administrator who
held it or the recovery key. It never rotates with the copies. A vault
sealed to one of those keys again -- the removal reverted, the vault of
before laid back, or the person admitted again on another computer, which
this computer cannot tell apart -- stops a build, a test and every command
that writes the vault with one sentence that names the key and its holder.
`atomos vault restore` puts the vault this computer wrote last back in its
place; where the project's file was put back with the vault, as a revert of
the removal puts both back, the restore asks for that file to be put back
first. Where the person was admitted again on purpose, `atomos vault
accept` gives the key the vault back, and its summary names the key. A key
leaves the list only that way, or when a command on this computer admits
the same key again. A computer that never wrote the removal -- a clone made
afterwards, another administrator's -- keeps no such list and finds
nothing, and no computer finds a vault the removed person, who holds the
vault of before, seals anew to another key of their own. No guard for that
is built yet: take a removed person's write access to the repository away
at once.

A copy that is not this project's vault is refused by the restore and put
back nowhere: one whose first administrator or recovery key is another, or
one that keeps another register's seed than the register beside the
project, or than the project's vault, keeps. `atomos vault accept` lets
such a copy go. One that admits an administrator the project's file no
longer admits -- the folder put back after `atomos admin add` -- needs that
file put back first. A project that keeps no register yet is known by its
first administrator and its recovery key alone.

The copies are no backup. They lie in the project's folder, in the keys
directory that Git does not keep: they survive a checkout of the folder's
files, but a folder put back whole takes them back with it, and a lost disk
loses them. Back up the project's folder, its vault and its keys directory
together.

Every command that writes the project's vault writes it under one lock,
`vault.lock` in the project's keys directory: the `atomos vault` verbs that
write, a build that makes a machine's passphrase or a derived key, `atomos
init`, and every `atomos key` and `atomos admin` verb that writes the vault.
Each reads the vault once it holds the lock, changes it and writes it, so
two commands at once -- two machines' builds, a build and a `delete` --
each keep what the other wrote; the second waits for the first, and a lock
held longer than two minutes is said, naming its file. A vault changed
meanwhile by anything that takes no lock -- a checkout, an edit by hand --
is refused, never written over. `atomos init` holds the lock through its
whole founding, and where the founding cannot finish it takes back the
vault it made, under the same lock, with the lock's file and the keys
directory it made: a vault changed meanwhile is kept, and said.

Where a person types the key that opens a vault, atomos stretches it with
Argon2id (RFC 9106) at 128 MiB of memory and three passes, so that every guess
costs an attacker the same.

## Secure Boot and measured boot

A machine starts one signed file, the unified kernel image, which holds the
kernel, its command line and the initial file system; the command line
carries the root hash that verity checks every block of the system against.
Where the machine's firmware enforces Secure Boot and its `db` holds the
project's db certificate, the firmware checks the file's signature before it
runs a byte of it, and a changed system, a changed command line or an
unsigned kernel does not start. A machine installed with Secure Boot off,
which no installation refuses yet, starts whatever kernel and command line
it is given. atomos's image on it says so at the highest priority at every
start; once roadmap M4.139 is built, it stops on such a machine and says how
to turn Secure Boot on. atomos enrols no Secure Boot key in a machine's
firmware yet: the project's db certificate is enrolled by hand, in the
firmware's own key management, as
[UEFI Secure Boot](../foundations/boot/uefi-secure-boot.md#where-atomos-uses-it)
explains.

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

## The keys an image is signed with

Three keys sign a machine's images: the project's db key, in the
project's keys directory `atomos.project.keys/`, and the machine's own two
PCR policy keys, in its keys directory `atomos.project.keys/<machine>/`
beneath it. `atomos init` makes them all, the PCR policy keys for the
project's first machine. `atomos key create secure-boot-db` makes the db
key and its certificate for a project that has none, and `atomos key
create pcr-policy --machine <name>` makes the PCR policy keys for another
machine of the project:

- **The Secure Boot db key and its certificate**, `secure-boot-db.key` and
  `secure-boot-db.crt`. The key is RSA-2048, stored as PKCS #8. The
  certificate is self-signed and named after the project. It has no expiry
  date of its own, because the firmware compares no time with it. The
  firmware trusts what the certificate's key signed. A project has one db
  key, made once and kept in one place, which every machine's build reads;
  no machine's directory holds a copy.
- **The PCR policy keys**, `pcr-policy.key` and `pcr-policy-ready.key`,
  each an RSA-2048 key with the exponent 65537, stored as PKCS #8. They are
  the machine's own and never copied to another machine. They sign the PCR
  policy each image carries: the first for the start's early moment, which
  the machine's vault is sealed to, as the preceding section says, and the
  second for the running system's `ready` phase, which a person's data is
  to be sealed to.

Planned besides: the db key signs a policy for the kernel's Integrity
Policy Enforcement (IPE), in the same step as the image, on every machine
whose configuration runs nothing beyond its image -- no desktop session,
no member of a cluster, no kiosk that shows a web page. Under that policy
the kernel runs programs, kernel modules and firmware only from the image
the machine started from, and refuses a program written after the start,
to a disk or into memory. The kernel trusts the policy because the
firmware's db holds the db certificate, which the kernel reads at every
start. It never trusts the db key for a kernel module: only the release's
own key signs those.

What a build signs with each key, and what it refuses, [The keys of a
build](the-keys-of-a-build.md) explains.

A key that is already there is kept and never replaced. Each key is written
next to its place and moved into it whole, so an interrupted write never
leaves half a key.

## While the machine runs

`atomos-keyring`, a service of atomos's own, opens the machine's vault and
holds it. It has no capabilities and talks to nothing but local sockets. It
hands each service the secrets that service names, one credential each, as
systemd's `LoadCredential=` passes them, and nothing else.

What a machine with a pool makes for itself, such as its SSH host key, it
keeps in a device vault on that pool, sealed under a key derived from the
machine's vault with HKDF; a machine whose vault keeps no such key seals it to
its TPM instead ([The SSH host key](#the-ssh-host-key)). A vault that does
not open leaves the machine running without its secrets: what needs a
secret does not start, everything else serves on, and the console says why
and the way back at every start.

If the keyring ends while the machine runs -- killed, or out of memory --
it is not started again. The console and the journal say so once, as a
critical line that names what ended, the services it gave a secret to,
which do not start again if they stop, and the way back: start the machine
again when it suits, and the vault opens at that start. A service that
already has its secret keeps it. SSH logins go on: the SSH host key's agent
keeps its key across its own restarts until the machine stops.

## The SSH host key

An SSH server proves who it is by signing each connection with its host key
(RFC 4253). A client remembers the key the first time and warns when it
changes, which is the one defence SSH has against a server that only claims
to be the machine. A key that changed at every start would teach people to
accept a changed key, so every atomos machine keeps one host key for its life:

1. **Made on the machine, never in the image.** A key in the image would be
   the same on every machine built from one configuration. On its first start
   the machine makes one Ed25519 key.
2. **Kept.** A machine whose device vault opens at boot, on its pool, keeps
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
   memory finds no key there. Where the device vault keeps the key, the
   agent takes it from the keyring once a boot and keeps it, in memory no
   other process reads, in systemd's store for its service: if the agent
   is restarted, it gets the key back from there, without the keyring.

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

## The project's SSH host authority

A client that learns a host key on first use trusts whatever answers first.
atomos replaces that with an SSH certificate: the project's own SSH host
authority certifies each machine's host key, and every client trusts the
authority with one `@cert-authority` line, as [SSH and its
keys](../foundations/services/ssh.md) explains. A person checks a
machine's key once for the machine's life, not once for every client.

The authority is a key pair a build makes in the project's vault, as the
entry `ssh_host_authority`. It never goes onto a machine; its private half
is opened only on the computer that builds, to issue certificates.

### Recording a machine's key

`atomos ssh admit` records a machine's host key under `host_keys` in the
project file. You vouch for the key by its fingerprint as the machine's own
console shows it. Recording a key replaces the one recorded before and revokes it. atomos
refuses a fingerprint that is not the key's, a key that is not Ed25519, a
key the project revoked and a machine that is not a single machine or a
router pair's member: the devices of a class share one image, and a
certificate of one device's key does not belong in it.

### Certified at every build

Where SSH answers on a single machine whose key the project records, the
build opens the authority from the vault -- asking for your administrator
key's passphrase once, as for any key it makes -- and issues a certificate
for the machine's names, valid for 365 days. It keeps the certificate in
the machine's keys directory as `ssh-host-certificate.pub`, and the image
carries it, with the authority's public half and the list of revoked keys.

A certificate that still holds -- the same key, the same names, the same
authority and more than 60 days left -- is used again, and the vault is not
opened for it. A build on a computer without an administrator key -- an
automatic update -- never opens the vault: it ships the certificate it has.
From 60 days before that certificate ends, or where the image carries none,
the build says so with the warning `ssh-host-certificate-ending`, and
`atomos validate` says the same of the certificate kept.

### Revoking a key

`atomos ssh revoke` moves a machine's recorded key from `host_keys` to
`revoked_host_keys`. Every machine built after that carries it in its
revocation list, and every computer `atomos ssh trust` wrote for refuses it,
certified or not. A revoked key is never admitted again; the machine's next
key is.

### Trusting the project's machines from your computer

`atomos ssh trust` makes your OpenSSH client take the project's machines by
their certificates alone. It writes in `~/.ssh`, or in the directory
`--ssh-directory` names:

- **In `known_hosts`**, an `@cert-authority` line for the project's names --
  every name below the project's domain, or, where it has none, each single
  machine's and router pair member's name -- with the authority's public
  half, and a `@revoked` line for each revoked key. Each line is marked
  `atomos:<project>`, and the lines marked so before are replaced.
- **`atomos-<project>.revoked`**, the list of revoked keys.
- **`atomos-<project>.conf`**, a `Host` block for the project's names with
  `StrictHostKeyChecking yes`, Ed25519 alone for host keys, for the
  authorities' signatures and for the keys it signs in with
  (`HostKeyAlgorithms`, `CASignatureAlgorithms`,
  `PubkeyAcceptedAlgorithms`), and `RevokedHostKeys` naming that list: a key
  of one of the project's machines that the authority did not certify is
  refused, never asked about.
- **In `config`**, an `Include` of that file, first in the file under a
  `# atomos:<project>` line, so that nothing after it can weaken it.

Nothing else in either file is touched. atomos refuses to write where
another project's authority is trusted for names that this project's
patterns also match -- by OpenSSH's own pattern rules, so `*.example`
meets `*.office.example` and `g?` meets `gw` -- and names both projects,
their patterns and the name. It also refuses before a build has made the
authority, and for a project of classes alone without a domain, which
names no machine a certificate is for.

Run `atomos ssh trust` again after `atomos ssh revoke`, after an `atomos
ssh admit` that replaced a key and after the authority is rotated or
retired.

### Rotating the authority

`atomos key rotate ssh-host-authority` makes a new authority through a
transition. The old authority's public half is kept as
`ssh-host-authority.previous.pub` and trusted beside the new one, by every
machine built and by every client `atomos ssh trust` writes for, so that a
machine not yet built again stays reachable. `atomos key retire
ssh-host-authority` ends the transition: from then on, the next build of
each machine and `atomos ssh trust` trust the old authority no longer. It is refused while a machine
whose keys are kept beside the project still carries a certificate of the
old authority -- build that machine first -- and where no rotation is in its
transition.

Where the authority's key left with somebody, `atomos key rotate
ssh-host-authority --at-once` trusts the old authority no longer from the
next build on, with no transition. Either way, the summary tells you to run
`atomos ssh trust`.
## Every key, and where it lives

Every kind of key atomos makes or keeps has one row in a register, in
atomos's cryptography crate, and a new key is made by naming its kind:
its algorithm is the one the cryptography standard gives the kind's
purpose, and nothing else chooses it. A private key lives in one of three
homes: with a person, in the project's vault, or in a machine's TPM; a key
made at every start and held in memory alone has none at rest. A kind
outside the three is so by a recorded decision, until the decision's end,
or is a question still open, and its row says which; a kind kept elsewhere
today says what brings it home, and a copy kept beside its home names the
decision that keeps it. The table is written from the register.

| Key | Whose | Does | Algorithm | Home | Kept today | Lives | Made anew | Revoked | When lost |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| an administrator's own key (`administrator`) | a person | signature | Ed25519 | a person | the administrator's key file | 1 year | `atomos key rotate administrator` by its holder, signed by the old key; made by atomos | `atomos admin remove`, which seals the vault under a new key | another administrator removes it with `atomos admin remove` and admits a new one; where none is left, the recovery key admits one |
| the project's recovery key (`recovery`) | the project | signature | Ed25519 | a person | paper | until rotated | `atomos admin remove` with `--rotate-recovery`, as one who held its paper leaves; derived from its recovery code's words | rotated: the vault, and the escrow of each device installed after, are no longer sealed to it | made anew by an administrator, the vault sealed to the new one; a device whose escrow names the old one is installed again (roadmap M8.48) |
| the key of an administrator's credential for one connection (`admission`) | a person | authentication | ECDSA P-384 with SHA-384 | none at rest | memory | one connection | made for each connection; made by atomos | its certificate's minutes run out | nothing: it ends with its connection |
| the key an SSH agent is asked with whether it takes a key's constraints (`agent-question`) | a person | signature | Ed25519 | none at rest | memory | one run of what makes it | made for each question an agent is asked; made by atomos | taken away from the agent as soon as it answered | nothing: it ends with its question |
| the project vault's key (`project-vault`) | the project | key wrapping | 256 random bits | the project's vault | the project's vault | until rotated | `atomos admin remove` as an administrator leaves; made by atomos | made anew as an administrator is removed | wrapped to every administrator and the recovery key: lost only with all of them |
| a machine vault's key (`machine-vault`) | a machine | key wrapping | 256 random bits | the project's vault | the machine's compartment of the project's vault; a copy the machine's vault (roadmap M4.58); a copy the master wrap on the device's EFI System Partitions (decision 0258) | its holder's life | `atomos vault delete` `machines/<machine>`, the machine's compartment, for a machine installed anew; made by atomos | the machine installed anew from a vault made anew | kept by the project's vault, whose loss is the recovery key's to mend |
| the passphrase a machine's image's vault opens with (`machine-passphrase`) | a machine | key wrapping | 256 random bits | the project's vault | the machine's compartment of the project's vault | its holder's life | `atomos vault delete` `machines/<machine>`, the machine's compartment, for a machine installed anew; made by atomos | the machine installed anew from a vault made anew | kept by the project's vault, whose loss is the recovery key's to mend |
| a device's own unlock key (`device-unlock`) | a machine | key wrapping | 256 random bits | the machine's TPM | sealed to the TPM; a copy the escrow on the device's EFI System Partitions (decision 0258) | its holder's life | sealed again with the same key; made by atomos Setup: the kernel's and the TPM's generators, combined | the device installed anew | the escrow on the device's EFI System Partitions, opened by the recovery key |
| a machine's runtime vault's key (`runtime-vault`) | a machine | key wrapping | 256 random bits | not decided: a store on the machine's pool sealed under a key derived from its vault, which Q-489's three homes do not name | the machine's runtime vault | its holder's life | it lives as long as the machine's pool; made by atomos | the pool made anew | what the machine made for itself is made again |
| the key a machine's runtime vault opens with (`runtime-vault-opening`) | a machine | key wrapping | 256 random bits | none at rest | memory | one start | derived again at every start; derived from a device's own unlock key | with the device's unlock key | made again at the next start |
| a pool's encryption key (`pool`) | a machine | data encryption | 256 random bits | none at rest | memory | one start | derived again at every start; derived from a device's own unlock key | with the device's unlock key | derived again from the device's unlock key, which its escrow keeps |
| the early datasets' key (`early-datasets`) | a machine | data encryption | 256 random bits | none at rest | memory | one start | derived again at every start; derived from a device's own unlock key | with the device's unlock key | derived again from the device's unlock key, which its escrow keeps |
| the project's CA root (`internal-root`) | the project | certification | ECDSA P-384 with SHA-384 | the project's vault | its own compartment of the project's vault, `signing/` | 3650 days at the most | `atomos key rotate ca-root` then the machines it names built again; made by atomos | rotated, and the machines built again | kept by the project's vault, whose loss is the recovery key's to mend |
| a machine's issuing intermediate (`issuing-intermediate`) | a machine | certification | ECDSA P-384 with SHA-384 | the machine's TPM | the project's vault, the machine's vault; moves: decision 0392 and roadmap M4.207: born in the machine's TPM and issued against its attestation | 90 days at the most | issued again by a build of its machine in its last sixty days, which an update delivers, and with the root rotated; made by atomos | the root rotated | issued again by the machine's next build |
| an intermediate of the project's CA (`intermediate`) | the project | certification | ECDSA P-384 with SHA-384 | none at rest | memory | one run of what makes it | issued anew by every build for its clients, and at every start of a router pair's member; made by atomos | the root rotated | issued again at the next start or build |
| the key of an organisation's authority's constraint anchor (`constraint-anchor`) | the project | certification | ECDSA P-384 with SHA-384 | none at rest | memory | one run of what makes it | forgotten once it has signed: the anchor and the cross-certificate are made anew with another key where their file is taken away; made by atomos | the anchor's file taken away, and the machines built again | nothing to lose: forgotten once it has signed |
| a machine's TLS server certificate's key (`server-certificate`) | a machine | authentication | ECDSA P-384 with SHA-384 | none at rest | memory | one start | issued anew at every start; made by atomos | the root rotated | made again at the next start |
| a router pair's authority (`pair-authority`) | a router pair | certification | ECDSA P-384 with SHA-384 | the machine's TPM | the project's vault, the machine's vault; moves: roadmap M4.59 as changed 2026-12-22 (10.2 (b)): a name-constrained intermediate for the pair, which Kea 2.6.3 refused as its anchor -- the owner's again (decision 0392, item 5) | 3650 days at the most | `atomos key rotate pair-authority` `--of` the pair's name, and both members built again; made by atomos | rotated, and both members built again | kept by the project's vault, whose loss is the recovery key's to mend |
| a router pair member's certificate's key (`pair-member`) | a machine | authentication | ECDSA P-384 with SHA-384 | not decided: kept in the runtime vault, which Q-489's three homes do not name | the machine's runtime vault | until rotated | `atomos key rotate pair-authority` `--of` the pair's name: its authority made anew, the member's issued again; made by atomos | the pair's authority rotated | issued again by the pair's authority |
| a site's cluster's authorities (`cluster-authority`) | a site's cluster | certification | ECDSA P-384 with SHA-384 | the project's vault | the project's vault; a copy the machine's vault (roadmap M4.58) | its holder's life | kept for the cluster's life: a rotation of its own is roadmap M18.13; made by atomos | the cluster made anew | kept by the project's vault, whose loss is the recovery key's to mend |
| the key a cluster signs its service accounts' tokens with (`cluster-service-account`) | a site's cluster | signature | ECDSA P-384 with SHA-384 | the project's vault | the project's vault; a copy the machine's vault (roadmap M4.58) | its holder's life | kept for the cluster's life: a rotation of its own is roadmap M18.13; made by atomos | the cluster made anew | kept by the project's vault, whose loss is the recovery key's to mend |
| the token a member joins a cluster with (`cluster-token`) | a site's cluster | shared secret | 256 random bits | the project's vault | the project's vault; a copy the machine's vault (roadmap M4.58) | its holder's life | kept for the cluster's life: a rotation of its own is roadmap M18.13; made by atomos | the cluster made anew | kept by the project's vault, whose loss is the recovery key's to mend |
| the key a program of atomos's is a user of a cluster's by (`cluster-user`) | a machine | authentication | ECDSA P-384 with SHA-384 | the machine's TPM | the machine's vault; moves: Q-489: every machine and service identity a TPM-born key (roadmap M4.209) | 365 days at the most | issued again; made by atomos | the cluster made anew | kept by the project's vault, whose loss is the recovery key's to mend |
| the key a machine ships its journal with (`telemetry-client`) | a machine | authentication | ECDSA P-384 with SHA-384 | the machine's TPM | the project's vault, the machine's vault; moves: Q-489: every machine and service identity a TPM-born key (roadmap M4.209) | 365 days at the most | issued again by the build in its last days; made by atomos | the root rotated | kept by the project's vault, whose loss is the recovery key's to mend |
| the key a machine's receiver of pushed versions answers with (`receiver`) | a machine | authentication | ECDSA P-384 with SHA-384 | the machine's TPM | the project's vault, the machine's vault; moves: Q-489: every machine and service identity a TPM-born key (roadmap M4.209) | until rotated | `atomos key rotate receiver` `--of` the machine, and the machine built again; made by atomos | rotated: `atomos publish` takes the machine by the new key alone | kept by the project's vault, whose loss is the recovery key's to mend |
| the project's SSH host authority (`ssh-host-authority`) | the project | certification | Ed25519 | the project's vault | the project's vault | until rotated | `atomos key rotate ssh-host-authority` then `atomos key retire ssh-host-authority` ends the transition; made by atomos | `atomos key retire ssh-host-authority` after a rotation | kept by the project's vault, whose loss is the recovery key's to mend |
| a machine's SSH host key (`ssh-host`) | a machine | authentication | Ed25519 | the machine's TPM | the machine's runtime vault, sealed to the TPM; moves: D-20261230-0055: kept and sealed, never born in the TPM; brought back by the seal opened again or from its copy in the project's one vault (roadmap M4.54, 06-hostkeyhandback) | its holder's life | a machine's identity never changes by itself (D-20261230-0055); a key replaced on purpose is certified by the project's authority (decision 0268); made by ssh-keygen, on the machine's first start | `atomos ssh revoke` | never made anew by a start where one was kept (D-20261230-0055): the seal opened again, or the copy in the project's one vault |
| the server key of a WireGuard access (`wireguard-access`) | a machine | key agreement | X25519 | not decided: D-20261222-2218: made on the device, never in the vault; where the device keeps it at rest no decision says | the project's vault, the machine's vault | until rotated | `atomos key rotate wireguard` `--of` the network's name, and its peers given the new key; made by atomos | rotated | kept by the project's vault, whose loss is the recovery key's to mend |
| one end's key of a WireGuard link (`wireguard-link`) | a machine | key agreement | X25519 | none at rest | the project's vault, the machine's vault; moves: D-20261222-2218 and D-20261224-1337: made at every start, kept in memory and the kernel alone (roadmap M4.58, 04-hostkeytpm) | until rotated | `atomos key rotate wireguard` `--of` the link's name, and both ends built again; made by atomos | rotated | kept by the project's vault, whose loss is the recovery key's to mend |
| a foreign device's WireGuard key (`wireguard-peer`) | a person's device | key agreement | X25519 | a person | the device itself | until rotated | `atomos vpn add` with the device's new public key, after `atomos vpn remove` of its old one; made by atomos | `atomos vpn remove`, in force once the next version runs | a new one made on the device, and the device let in again by `atomos vpn add` |
| an account's SSH key the build makes (`account-ssh`) | a person | authentication | Ed25519 | not decided: never in the project's vault (the coordinator, 2026-12-24 13:00); its home stays the question of archreview-r11 and the personal secrets | the keys directory | until rotated | `atomos build` after its file is taken out of the keys directory; made by atomos | `keys: [generate]` taken out of the account | a new one made by the next build |
| the host key a backup endpoint answers with (`backup-host`) | a machine | authentication | Ed25519 | the machine's TPM | the project's vault, the machine's vault; moves: Q-489: every machine and service identity a TPM-born key (roadmap M4.209) | until rotated | `atomos key rotate backup` `--of` its entry, and both ends built again; made by atomos | rotated | kept by the project's vault, whose loss is the recovery key's to mend |
| the key a hub pulls its site's backups with (`backup-pull`) | a machine | authentication | Ed25519 | the machine's TPM | the project's vault, the machine's vault; moves: D-20261230-0225: no TPM key; made on the machine, kept and sealed like the SSH host key, its public half bound by the device's proof (roadmap M18.48, 04-pushproof2) | until rotated | `atomos key rotate backup` `--of` its entry, and both ends built again; made by atomos | rotated | kept by the project's vault, whose loss is the recovery key's to mend |
| the key a machine fetches its backups back with (`backup-restore`) | a machine | authentication | Ed25519 | the machine's TPM | the project's vault, the machine's vault; moves: D-20261230-0225: no TPM key; made on the machine, kept and sealed like the SSH host key, its public half bound by the device's proof (roadmap M18.48, 04-pushproof2) | until rotated | `atomos key rotate backup` `--of` its entry, and both ends built again; made by atomos | rotated | kept by the project's vault, whose loss is the recovery key's to mend |
| the key a machine signs its snapshots with (`backup-signer`) | a machine | signature | Ed25519 | the machine's TPM | the project's vault, the machine's vault; moves: Q-489: every machine and service identity a TPM-born key (roadmap M4.209) | until rotated | `atomos key rotate backup` `--of` its entry, and both ends built again; made by atomos | rotated | kept by the project's vault, whose loss is the recovery key's to mend |
| the project's backup key pair, which machines deposit their pools' keys to (`backup-key`) | the project | key agreement | Ed25519 | the project's vault | the project's vault | until rotated | made anew in the act that removes a holder of `full` or replaces the recovery key, every pair it had kept to open what was deposited to it (roadmap M18.23); made by atomos | made anew as a holder of `full` leaves, once roadmap M18.23 wires it | every deposit to it opens no more: the next build makes a new pair, which every machine built again deposits its keys to |
| the Secure Boot db key (`secure-boot-db`) | the project | signature | RSA-2048, PKCS#1 v1.5 over SHA-256 | excepted by Q-489 as amended 2026-12-20 (R-23), until L2 holds on real firmware | the keys directory | its holder's life | the key sets of roadmap M4.26; made by atomos | its certificate taken out of every machine's db | a machine is enrolled anew with a new key |
| a machine's PCR policy key (`pcr-policy`) | a machine | signature | RSA-2048, PKCS#1 v1.5 over SHA-256 | excepted by Q-489 as amended 2026-12-20 (R-23), until L2 holds on real firmware | the keys directory | its holder's life | never replaced today; rotated at every update by roadmap M4.27; made by atomos | the machine's secrets sealed again under a new key | the machine's sealed secrets opened by its recovery path once and sealed again under a key `atomos key create pcr-policy --machine` makes |
| the key in a machine's TPM that anchors its journal (`journal-anchor`) | a machine | signature | ECC P-256 or P-384, RSA-2048, RSA-3072 or RSA-4096, what the TPM offers; the SHA-256 bank | the machine's TPM | a TPM primary made again from its template or a persistent handle, never a blob at rest | its holder's life | a new template: its `unique`'s generation raised, or its policy changed -- another moment, a policy of another form --, each another key the journal anchors anew; made by the machine's TPM | the TPM cleared | never lost while the TPM keeps its owner seed: made again from its template |
| the key the editor seals what it writes for a person with (`editor-journal`) | a person | data encryption | 256 random bits | a person | the person's home | its holder's life | made anew where its file is removed; made by atomos | its file removed | made anew; what it sealed is no longer taken as atomos's |
| the key a person's secrets are sealed under by the Secret Service (`secret-service`) | a person | key wrapping | 256 random bits | a person | the person's home | its holder's life | not rotated; wrapped by the person's password and their TPM by roadmap M6.27; made by atomos | its file removed, with the secrets sealed under it | the person's secrets lost with it |
| the key of a person's collection, one for each generation (`collection`) | a person | data encryption | 256 random bits | a person | the person's collection, wrapped to each of their devices and their recovery key | until rotated | a new generation as a device leaves the person's roster or their root is replaced, every live entry sealed again under it; made by atomos | a new generation, wrapped to the devices that remain | wrapped to every device of the person and their recovery key: lost only with all of them |
| the key of a QUIC endpoint's stateless reset tokens (`quic-reset`) | a machine | symmetric authentication | 256 random bits | none at rest | memory | one start | drawn anew for each endpoint; made by atomos | the endpoint ended | made again at the next start |
| the key of the MAC in a QUIC endpoint's own connection IDs (`quic-connection-id`) | a machine | symmetric authentication | 256 random bits | none at rest | memory | one start | drawn anew for each endpoint; made by atomos | the endpoint ended | made again at the next start |
| the key a QUIC server seals its Retry tokens under (`quic-retry-token`) | a machine | data encryption | 256 random bits | none at rest | memory | one start | drawn anew for each server; made by atomos | the server ended | made again at the next start |
| a key of the test world, whose zone and clock a test image alone trusts (`test-world`) | a test | authentication | Ed25519 | none at rest | memory | one run of what makes it | made for each run; made by atomos | trusted by a test image alone | nothing: it ends with its run |
| a key of a server a test stands for one run (`test-server`) | a test | authentication | ECDSA P-384 with SHA-384 | none at rest | memory | one run of what makes it | made for each run; made by atomos | trusted by the test that stands it alone | nothing: it ends with its run |
| the account key a test's ACME client signs with for one run (`test-acme-account`) | a test | authentication | ECDSA P-384 with SHA-384 | none at rest | memory | one run of what makes it | made for each run; made by atomos | known to the test's authority alone | nothing: it ends with its run |
| a fuzz target's key for its process, one its input cannot have signed with (`fuzz-target`) | a test | authentication | ECDSA P-384 with SHA-384 | none at rest | memory | one run of what makes it | made for each process; made by atomos | known to the fuzz target alone | nothing: it ends with its process |

## What this protects, and what it does not

- **Every owner can read every secret**, and the Git history keeps
  every older value. Removing an owner stops future reads; it does not
  take back what they could read. Change the secrets they knew.
- **A project's vault file replaced whole by an older copy still opens.** The
  seal over the file notices a line changed, not the whole file rolled back;
  Git's history is the record of which copy is current.
- **A machine's device vault, and its persons' records, refuse an older copy
  put back.** Each is held to a counter in the machine's TPM, its anchor,
  raised as the store is written. An older copy put back -- the file alone,
  or the whole disk imaged and written back -- reads behind its anchor and
  is refused, said in the journal, and never repaired: the SSH server and
  what takes its keys from the device vault are held, and a person's record
  put back after a password change does not open with the old password.
  The way back is the machine's recovery under the administrator's key. A
  new installation on the same TPM is refused the same way while the
  earlier installation's counters stand: installing does not yet renew
  them, which takes the TPM's owner authorization at installation, planned.
  A TPM cleared, or a counter raised from another system, reads the same
  way.
- **Every image signed for a machine opens its seals**, an older one too,
  until atomos keeps the lowest version a machine accepts in the TPM itself.
- **Any key in a machine's firmware db can replace its IPE policy.** The
  kernel trusts a policy signed by any certificate in the firmware's db:
  the project's, and on a computer that keeps Windows or its maker's keys,
  Microsoft's and the maker's. Until SELinux guards the policy, which is
  planned, anyone who holds one of those keys and is already root on the
  machine can load a policy that lets everything run, at once and without
  a restart. A key in the db can already start any system on that machine;
  the policy adds that it works while the machine runs.
- **A stolen machine starts.** Today a whole stolen machine opens what
  its TPM opens, a disk taken out of it gives what its pools hold unless a
  pool is written `encrypted: true`, and a person's data has no key of its
  own yet. Once 04-encrypteddefault and 39-personkeys have landed, this
  holds. A whole stolen machine opens what its TPM opens -- the measured
  start holding out anything changed -- and a person's data stays closed
  until that person signs in; a reset-and-replay attack on a discrete TPM
  is not held out. Where a machine's desktop signs a person in at boot, the
  claim does not hold for that person's data: whoever starts the stolen
  machine finds that person's session open, and such a session is a
  finding on every machine. No machine's start asks for a PIN, and no
  setting makes it ask for one. The data that matters is the persons' and
  the services' datasets: a person's opens only with that person's login
  once 39-personkeys (roadmap M6.27) has landed, and the services' open by
  the TPM, so that a machine starts again by itself after a power cut. The
  system itself is public, signed and checked, and is not encrypted.
  [Encryption at rest](../foundations/storage/encryption-at-rest.md#where-atomos-uses-it)
  says all that atomos claims against theft.
- **Sealed once, at installation**: a vault that the TPM opens at boot
  opens with the device's own key, made at random as the machine is
  installed. The installation puts the vault's master key, wrapped under
  that key, on every ESP of the boot set, and beside it the key itself,
  escrowed to the project's recovery key where the project has one; where
  it has none, the key is escrowed to nobody, and the configuration warns
  of it (`unlock-key-without-escrow`). Last it seals the key once: to the
  image's signed policy for PCR 11, to the Secure Boot state in PCR 7 as
  the next start holds it, and to an empty PCR 12. Nothing seals it again;
  the first start writes nothing, and the keyring opens the seal at every
  start before the system starts. No passphrase is asked for on the
  machine. A vault that no longer opens -- another Secure Boot state,
  another TPM -- is recovered through atomos Setup from the escrow;
  without one, it stays shut, and what its encrypted pools hold is lost. A
  new installation starts over on another TPM; on the same TPM -- another
  Secure Boot state -- its device vault and persons' records are refused
  while the earlier installation's counters stand, until installing renews
  them under the TPM's owner authorization, which is planned. Today only
  the stand-in for Setup that `atomos test` lays in a test machine
  installs that way; atomos Setup seals once roadmap M8.30 is built, and
  until then every installer refuses a machine whose vault opens at boot.

## Related

- [Keep a secret](../get-started/keep-a-secret.md)
- [Projects, machines and settings](projects-machines-and-settings.md)
- [Administrators and their rights](administrators-and-rights.md)
- [SSH and its keys](../foundations/services/ssh.md)
- [Manage administrators and the recovery key](../guides/users/manage-administrators.md)
- [Manage Secure Boot keys and the TPM policy](../guides/secrets/manage-secure-boot-keys.md)
- [Image-based and stateless](image-based-and-stateless.md)
- [Updates and boot assessment](updates-and-boot-assessment.md)
