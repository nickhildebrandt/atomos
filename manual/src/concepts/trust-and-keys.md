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
  secret are read from the terminal with the echo off. Where nobody is
  there to type them, a passphrase is read from standard input, one line
  each, in the order they would have been asked, and a secret with `atomos
  vault set --file -`, standard input to its end after those lines. That is
  what a script uses. A secret is typed only at a terminal: without one,
  `atomos vault set` names where it is to come from. Under `--yes`, a
  standard input that is the terminal is refused before anything is asked,
  and the refusal names the answers that would have been read from it.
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
key replaced -- is not kept. A copy that is not this project's vault is
refused by the restore and put back nowhere: one whose first administrator
or recovery key is another, or one that keeps another register's seed
than the register beside the project, or than the project's vault, keeps.
`atomos vault accept` lets such a copy go. One that admits an
administrator the project's file no longer admits -- the folder put back
after `atomos admin add` -- needs that file put back first. A project that
keeps no register yet is known by its first administrator and its
recovery key alone.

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

## The keys an image is signed with

Two keys sign a machine's images: the project's db key, in the project's
keys directory `atomos.project.keys/`, and the machine's own PCR policy
key, in its keys directory `atomos.project.keys/<machine>/` beneath it.
`atomos init` makes both, the PCR policy key for the project's first
machine. `atomos key create secure-boot-db` makes the db key and its
certificate for a project that has none, and `atomos key create pcr-policy
--machine <name>` makes the PCR policy key for another machine of the
project:

- **The Secure Boot db key and its certificate**, `secure-boot-db.key` and
  `secure-boot-db.crt`. The key is RSA-2048, stored as PKCS #8. The
  certificate is self-signed and named after the project. It has no expiry
  date of its own, because the firmware compares no time with it. The
  firmware trusts what the certificate's key signed. A project has one db
  key, made once and kept in one place, which every machine's build reads;
  no machine's directory holds a copy.
- **The PCR policy key**, `pcr-policy.key`, an RSA-2048 key with the
  exponent 65537, stored as PKCS #8. It is the machine's own and never
  copied to another machine. It signs the PCR policy each image carries:
  the policy the machine's secrets are sealed to, as the preceding section
  says.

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
its TPM instead ([The SSH host key](#the-ssh-host-key)). A vault that does not open stops the machine and says why: a
machine that starts without its secrets would serve without them.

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

## What this protects, and what it does not

- **Every owner can read every secret**, and the Git history keeps
  every older value. Removing an owner stops future reads; it does not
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
  another TPM -- is recovered through atomos Setup.

## Related

- [Keep a secret](../get-started/keep-a-secret.md)
- [Projects, machines and settings](projects-machines-and-settings.md)
- [Administrators and their rights](administrators-and-rights.md)
- [SSH and its keys](../foundations/services/ssh.md)
- [Manage administrators and the recovery key](../guides/users/manage-administrators.md)
- [Manage Secure Boot keys and the TPM policy](../guides/secrets/manage-secure-boot-keys.md)
- [Image-based and stateless](image-based-and-stateless.md)
- [Updates and boot assessment](updates-and-boot-assessment.md)
