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

The project's keys directory, `atomos.project.keys/`, holds the **db
key**, `secure-boot-db.key`, and its certificate `secure-boot-db.crt`
beside it, which [The keys an image is signed
with](trust-and-keys.md#the-keys-an-image-is-signed-with) describes. A
project has one, for all its machines, and it lies in this one place: no
machine's own directory holds a copy, and no command reads one there. The
build signs with the key:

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
the two files. `atomos init` makes the db key, and `atomos key create
secure-boot-db` makes the pair for a project that has none, later too. A
machine added to the project needs nothing more: its build reads the
project's key. A key that does not belong to its certificate, or a
certificate without its key, also stops the build before it starts.

The pair is two files, made as one. A command that makes it holds the
pair's lock, `secure-boot-db.lock` in the project's keys directory, while it
looks for the pair and lays it, and lays each file new, never over one that
is there. Two commands at the same time lay one pair: the second finds the
first's, and reads both files and holds them to each other. A command
stopped between the two files, by a power cut for example, leaves half a
pair, and the next command names the file that is there and the one that
is missing. atomos never completes the pair, never makes a new one over the
half, and deletes nothing. If nothing has been signed with the half yet, as
after a first `atomos init` that did not finish, delete it and run the
command again. Otherwise restore the missing file from your backup.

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
project is refused, and so is `atomos key create secure-boot-db`: each names
the files it found by name and says to move the pair the machines' firmware
trusts up into `atomos.project.keys/` and to remove the other copies. A new
key is never made while a copy lies there. Every machine whose firmware
trusts the old certificate would start nothing signed with a new key.

## The PCR policy keys

In the machine's own directory are its two **PCR policy keys**,
`pcr-policy.key` and `pcr-policy-ready.key`, the machine's own, which [The
keys an image is signed with](trust-and-keys.md#the-keys-an-image-is-signed-with)
describes. The signer beside every build reads both, trusted as every
private key in the directory is (see below).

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
missing key and says how it is made. A build of several machines names
every machine's missing keys at once, before it asks a passphrase or
writes anything, and `atomos validate` says them in each machine's summary
without refusing the configuration ([How a configuration is
checked](how-a-configuration-is-checked.md#what-a-build-on-this-computer-lacks)). A key made where the machine's key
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

## The signer beside the build

The build itself never holds the db key or a PCR policy key. When
`atomos build` starts, it starts a second process of its own program beside
it, the signer. The signer opens the db key in the project's keys directory
and both PCR policy keys in the machine's directory, with the same checks as
before, and keeps them. The build asks it over a connection only the two of
them share:

- For the unified kernel image, the build hands over the image itself, in
  a file in memory that can no longer change. The signer checks that it is
  an image that is not signed yet, computes its Authenticode digest
  itself, builds the signed attributes that name it, signs them and
  returns the signature.
- For a kernel module, the build hands over the module itself in the same
  way. The signer checks that it is an unsigned kernel module and computes
  its digest itself.
- For the PCR policy, the build hands over the image itself in the same
  way, once for each of the two keys. The signer checks that the image
  names the key: the first key in `.pcrpkey`, the second at the end of the
  initramfs. It measures the image as systemd's stub does to find what PCR
  11 then holds, adds the phases the running system measures before
  `ready` for the second key, builds the policy from that and signs it.
  For the second key the build also says whether the machine measures its
  pools before those phases, which it does where it keeps its device vault
  on a pool.
- For an account's SSH key that the configuration asks the build to make,
  the build hands over the key's name and comment. The signer makes the
  key, or reads the one it made before, and returns the public half.

The signer signs nothing it did not build or compute itself, and the build
never receives a private key from it. The build checks every signature
against the certificate or public half the signer named before it lays the
signature into the image.

The build still asks for the passphrase of your administrator key itself,
and opens your administrator key and the project's vault in its own
process, where it derives the project's keys and makes the machine's vault
(see below). Moving that into the signer is not done yet. The signer ends with the
build. A key the signer cannot open stops the build before anything is
built, and the refusal names the file and the command that makes it.

`atomos build --recipes-only` and `atomos test` start a signer beside them
in the same way, but it opens none of the project's keys. It makes keys for
the run in its own process and keeps them in memory. Those keys are not the
project's, and nothing but the run's own firmware and TPM trusts them.
`atomos test` signs the images it makes for a test with them (see [How a
machine is tested](how-a-machine-is-tested.md)).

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
user's `keys`. An SSH user's key is made by the signer beside the build,
which writes it into the machine's keys directory; the build itself sees
only its public half. The build says so in a summary of its own, with every
file written and that this is the only copy of the private half.

A foreign WireGuard device -- a phone, a sensor, a branch office's router
-- is never the build's to make a key for: the project writes its public
half, which the device made itself, or which `atomos vpn add` made in
memory and wrote, showing the device's configuration once and storing its
private half nowhere. `key: generate` for such a device is refused, naming
that command.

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
