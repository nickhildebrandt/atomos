---
type: explanation
area: building
---

# The keys of a build

A build signs what it makes, and makes the keys a configuration asks for.
It signs the boot image for Secure Boot, signs the policy the machine's
TPM releases its secrets under, and writes the image's version inside what
Secure Boot's signature covers. It also makes the key material a machine or
a project needs and does not have yet. This page explains which keys a build reads,
which it makes, where it keeps them and why it refuses what it refuses.
[Trust and keys](trust-and-keys.md) explains the chain these keys are part
of.

## The keys directory

The project keeps its keys in `atomos.project.keys/` beside the project
file. What belongs to the whole project lies there: its Secure Boot db key,
which every machine of the project is signed with, and the internal CA's
root. Every machine has a directory of keys of its own beneath it,
`atomos.project.keys/<machine>/`, since two machines of a project are two
identities. The build reads the machine's keys there and writes what it
makes there. The directory stays on the computer that builds, and
`atomos init` adds it to `.gitignore`.

A private key found there is trusted the way `ssh` trusts its own keys:

- It is a file, not a link.
- It belongs to the person who builds, and nobody else can read it.
- Nobody else can write to the directory; its group can only where that
  group is the builder's own.

Anything else stops the build before it starts, and the build says which
file and how to correct it. A key that somebody else could have put there
is a key the image would let in.

## Signed for Secure Boot

The project's keys directory, `atomos.project.keys/`, holds the project's
**Secure Boot key set**: three keys apart, PK, KEK and db, of one size,
which [The keys an image is signed
with](trust-and-keys.md#the-keys-an-image-is-signed-with) describes. It
holds the set's **db key**, `secure-boot-db.key`, and the certificates of
all three -- `secure-boot-db.crt`, `secure-boot-pk.crt` and
`secure-boot-kek.crt`. PK's and KEK's private halves are never there: the
project's vault keeps them. A project has one set, for all its machines,
and it lies in this one place: no machine's own directory holds a copy,
and no command reads one there. The build signs with the db key:

- The unified kernel image, last and whole, with Authenticode, as the
  firmware checks it.
- The boot loader beside it.
- Every kernel module the build compiles, such as the OpenZFS modules of a
  machine with a pool.

The signed command line names the root hash of the system in its slot, so
one changed byte of the system is a byte the machine refuses to read. The
summary names the directory of the key the image is signed with.

No build is unsigned. A project whose keys directory holds no db key is
refused before anything is built, and the refusal names the directory and
the files. `atomos init` makes the project's first set, and `atomos key
create secure-boot` makes it for a project that has none, later too, its
PK and KEK into the vault. A machine added to the project needs nothing
more: its build reads the project's set. A key that does not belong to its
certificate, or a certificate without its key, also stops the build before
it starts.

A machine whose firmware does not take RSA-4096 is given a further set, of
the size its firmware takes: `atomos key create secure-boot --machine
<name> --set rsa-3072 --firmware "<vendor model version>"` makes the
project's `rsa-3072` set, saying that it is a further one, for that
machine's firmware, in a directory of its own,
`atomos.project.keys/secure-boot.rsa-3072/`, and records the machine with
it; where the project holds that set already, the machine is only
recorded. A further set is never made for no machine, never stronger than
the first, and never over one that is there.

The set is the machine's **enrolment record**'s,
`secure-boot-enrolment.yaml` in the machine's own directory, a public file
that names the set and the fingerprint of its db certificate, and the
firmware where the set is weaker. It is a recorded fact, not a choice, so
it is never in the machine's file. A machine without a record is built
with the project's first set, and its first build writes the record. A
record whose set or fingerprint is not the set's in the project's keys
stops the build before it starts, and is never repaired: what the
machine's firmware trusts is yours to know. A machine recorded with
`rsa-3072` or `rsa-2048` is built, and every build of it warns that it is
(`secure-boot-rsa-3072`, `secure-boot-rsa-2048`), naming the firmware.

A project made before the key sets holds one db key and its certificate,
and no PK or KEK. That pair is its first set, read where it lies: its
machines are built with it, unrecorded, as before, and the firmware of
each holds its certificate as PK, KEK and db.

The set is several files, made as one. A command that makes it holds the
set's lock, `secure-boot-db.lock` in its directory, while it looks for the
set and lays it, and lays each file new, never over one that is there. Two
commands at the same time lay one set: the second finds the first's, and
reads it and holds the key to its certificate. A command stopped between
the files, by a power cut for example, leaves a part of a set, and the next
command names a file that is there and one that is missing. atomos never
completes the set, never makes a new one over the part, and deletes
nothing. If nothing has been signed with it yet, as after a first `atomos
init` that did not finish, delete the set's files that are there and run
the command again. Otherwise restore the missing file from your backup.

A lost certificate can also be taken back from any image the key signed,
because the image's signature carries it. A command for this is planned
(M8.54). Until then, take it by hand with sbsigntool and OpenSSL, two
tools of the development host's list, here from `office-gw.efi`, the
unified kernel image a build of the machine wrote:

```text
sbattach --detach signature.p7 office-gw.efi
openssl pkcs7 -inform DER -in signature.p7 -print_certs | openssl x509 -out atomos.project.keys/secure-boot-db.crt
openssl x509 -noout -pubkey -in atomos.project.keys/secure-boot-db.crt
openssl pkey -pubout -in atomos.project.keys/secure-boot-db.key
```

The last two commands must print the same public key. If they do not, the
image was signed with another key: remove the certificate again.

A project made before the key had its one place kept a copy in each
machine's directory, `atomos.project.keys/<machine>/secure-boot-db.key`. No
command reads such a copy, and none is moved for you. A build of that
project is refused, and so is `atomos key create secure-boot`: each names
the files it found by name and says to move the pair the machines' firmware
trusts up into `atomos.project.keys/` and to remove the other copies. A new
key is never made while a copy lies there. Every machine whose firmware
trusts the old certificate would start nothing signed with a new key.

## The PCR policy keys

In the machine's own directory are its two **PCR policy keys**,
`pcr-policy.key` and `pcr-policy-ready.key`, the machine's own, which [The
keys an image is signed with](trust-and-keys.md#the-keys-an-image-is-signed-with)
describes. Every build reads both, trusted as every private key in the
directory is.

The build signs each unified kernel image's policy with them. The first
key's public half goes into the image's `.pcrpkey` section, and the second
key's public half goes at the end of the image's initramfs. Into `.pcrsig`
goes the value PCR 11 holds once systemd's stub has measured the image,
signed with the first key, and the value it holds once the running system
has reached its `ready` phase, signed with the second key. The machine
seals its vault to the first key's policy, and a person's data is to be
sealed to the second key's policy, so that the vault opens only early in
the start and a person's data only once the system runs. A new image
signed with the same keys opens them, and an image of another machine does
not. That is why the policy is never signed with the db key: the project's
machines share it, so an image of another machine of the project would
open what this one sealed.

A build never makes a PCR policy key unasked. A machine whose keys lack
either one is refused before anything is built, and the refusal names the
missing key and says how it is made. A key made where the machine's key
was lost would sign an update under which no installed machine opens what
it sealed.

`atomos key create pcr-policy --machine <name>` makes each of the two that
is not there, before the build. It is for another machine of the project,
whose first build it is; for a machine whose keys hold the first key
alone, made before there was a second; or for a key that is knowingly made
anew in place of a lost one. After that, every installed machine of it
opens what it sealed to the lost key once by its recovery path and seals
it again. Where both keys are there, it is refused. A file of either name
that is not an RSA-2048 key with the exponent 65537, or the same key in
both files, stops the build before it starts.

## The version, inside the signed image

A machine's version is inside its signed image: `IMAGE_VERSION` in the
image's `/usr/lib/os-release`, and so in the `.osrel` section of the
unified kernel image, which its Secure Boot signature covers. A machine
reads the version it runs from there, never from the name of a file on the
ESP, so the build signs nothing else for it and asks for no
administrator's passphrase. For a machine of a project that takes updates,
the same `os-release` carries `ATOMOS_DECLARATION_SHA256`, the SHA-256 of
what the version declares -- the administrators it admits, the project's
recovery key and the velocity brake's limits -- which a version published
to it is held to, as [The velocity brake](the-velocity-brake.md) explains.
Publishing a version is `atomos publish`'s, as [Updates and boot
assessment](updates-and-boot-assessment.md) explains.

## Keys a configuration asks for

A configuration can ask the build to make a key: `generate` among an SSH
user's `keys`, or `key: generate` for a WireGuard peer, whose device is
then handed a file of its own. The build makes the key in the machine's
keys directory and says so in a summary of its own, with every file it
wrote and that this is the only copy of the private half.

The private half is stored with the mode 0600 in that directory and
nowhere else: not in the image, not in the vault and not in the build's
output. A second build of the same configuration finds the key and uses it
again, and says it is kept from an earlier build, so an update does not
make every client trust the machine anew. Nothing in the directory is ever
overwritten: a file there that is not a key stops the build and is named.

The public half of a key whose private half is gone also stops the build,
and so does a key file that appears while the build makes that key: the
image would trust a key nobody has, and is not put in place.
`atomos validate` makes no key, so you can run it on a computer that is
not allowed to hold one.

## Keys the project derives

Some keys are the project's, not one machine's: the root of the project's
internal certificate authority, the server key of each WireGuard access
to a network that a machine serves, and the keys of both ends of each
WireGuard link.
A machine needs the root where its clock or its database is certified by
it, or where it trusts the root and its vault opens at boot. [Secrets the
project derives](trust-and-keys.md#secrets-the-project-derives) explains
these entries and how `atomos key rotate` replaces them.

Where the project's vault lacks one of these keys, the build makes it, as
`atomos key rotate` makes one, before it reads anything of it. It asks
for the passphrase of your administrator key once for the command. The key
goes into the vault as `ca_root`, `wireguard_<network>` or
`wireguard_<link>_<end>`. Its public part goes into the project's keys
directory as `ca-root.crt`, `wireguard-<network>.pub` or
`wireguard-<link>-<end>.pub`, where every machine of the project built
after it finds it, and so does a device or a peer you configure by hand.
Making them is a step of the route, `Make <entries> in <vault>`, and each
is a row of the summary's section **Made by this build**. The next build
finds them and makes nothing.

A public part in the keys directory whose entry the vault lacks is refused
rather than made again, because something may still trust it, and the
refusal names `atomos key rotate`. A vault that cannot be written fails
the build, naming the entries it was to keep.

Before it makes anything, the build holds the project's vault to the last
one this computer wrote, which the keys directory keeps: a vault put back
to an older one stops the build, which names `atomos vault restore`, and
`atomos vault accept` where it was put back on purpose
([The vault this computer wrote last](trust-and-keys.md#the-vault-this-computer-wrote-last)).
What a build makes, it makes under the vault's lock, `vault.lock` in the
project's keys directory. The build reads the vault again once it holds the
lock, and makes only what is still missing, so two builds at the same time
never make two roots: the second finds the first's. A lock held for longer
than two minutes is reported, naming its file. A command that builds
several machines of a project, such as `atomos build` or `atomos test` of
the project, first makes what all of them need, with a route and a summary
of its own, and builds the first machine after that: no machine is built
before the root it trusts exists. A machine with no secret of its own is
not asked for the passphrase, and trusts the root once a machine built
before it has made it.

## The machine's vault

A machine of a project whose vault opens at boot carries a vault of its
own, which the build keeps up to date from the project's vault: the
entries the machine's configuration refers to and no others. The build
asks for the passphrase of your administrator key for it, before anything
that takes minutes, and a note after the summary says what the machine's
vault holds. [The machine's vault](trust-and-keys.md#the-machines-vault)
explains why it is kept rather than made anew, and what to do to build the
machine on another computer. To type the machine's passphrase at a machine
that asks for it, `atomos vault show <project>
machines/<machine>/passphrase --reveal` shows it.

So the keys directory and the project's vault are inputs of the image,
like its configuration, its sources and its packages: what the keys sign,
and the machine's vault, kept in the project's vault, are in the image's
bytes. The same configuration, sources, packages, project's vault and
keys directory make the same image, bit for bit.

## Related

- [Trust and keys](trust-and-keys.md)
- [What a build delivers](what-a-build-delivers.md)
- [Updates and boot assessment](updates-and-boot-assessment.md)
- [Manage Secure Boot keys and the TPM policy](../guides/secrets/manage-secure-boot-keys.md)
- [UEFI Secure Boot](../foundations/boot/uefi-secure-boot.md)
