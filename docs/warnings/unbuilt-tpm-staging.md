# unbuilt-tpm-staging

**Nothing makes the device's own vault key but atomos Setup, which does not make it yet.** ·
Category: not built yet · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding) where
the TPM opens the vault; said, and holding nothing, where a passphrase or the
hypervisor opens it.

## What it says

The configuration's vault opens at boot -- by the machine's TPM
(`vault: { unlock: tpm }`), by a passphrase typed at its console
(`unlock: passphrase`), or by the passphrase its hypervisor hands it
(`unlock: hypervisor`) -- and on every one of these ways it opens with the
device's own key, which nothing makes yet. What does not work yet, way by
way:

- **`tpm`:** atomos Setup alone makes the device's key and seals it to the
  machine's TPM as it installs it, and does not yet. A machine installed any
  other way finds no seal at its first start and stops at every start.
- **`passphrase`:** atomos Setup alone makes the device's key and wraps it
  under the key the passphrase gives, and does not yet. No installer takes
  the machine.
- **`hypervisor`:** the same for a virtual machine, under the key the
  hypervisor's passphrase gives. No installer takes the machine, the disk
  `atomos installer write` lays for it included.

`atomos test` stands in for Setup on all three ways, so such a machine is
built and tested now.

## Why it is held on the TPM's way alone

The TPM opens only what was sealed to it, and the one thing that seals the
device's key to a machine's TPM is atomos Setup, as it installs the machine:
it seals it once, in its final form, on every ESP of the boot set, and the
machine seals nothing itself -- its keyring opens the seal at every start
([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)
as amended 2026-12-23). A machine installed now would find no seal at its
first start: its vault stays shut, as one the TPM opens is never asked for on
the machine (Q-484), and it stops at every start. So the build holds until
the configuration acknowledges it.

On the passphrase's and the hypervisor's ways the vault opens with the
device's own key too, which the installation makes and keeps on the ESP
wrapped under the image's unlock key
([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)
as amended 2026-12-27, D-20261224-0120), and Setup does not make it yet
either: the image's key reaches Setup only in the installation bundle
(05-setupbundle, roadmap M8.14), and Setup seals or wraps the device's key
only once 06-setupseals builds it (roadmap M8.30). The image's key, which
every device of the image shares, is put on no device in its place (the
coordinator's ruling of 2026-12-27). There the build says the warning and
goes on: no installer takes such a machine, so nothing stops at a start, and
every configuration acknowledging it would only take its acknowledgement
back when 06-setupseals ends the gap (the coordinator's ruling of
2026-12-28). One part, one name, two severities: held where an installed
machine would stop, said where none can be installed.

The warning's name is older than the amendment of 2026-12-23: until then
Setup was to stage a seal that the machine sealed again at its first start.
There is no staging now; the identifier stays as the build names it.

Every installer refuses all three ways before anything is built or written,
in one check that names this warning: `atomos install`,
`atomos install --beside`, `atomos installer write` of a medium and of a
virtual machine's disk, without exception (REQ-VAULT-347), and Setup before
it reads the system it started. The acceptance tests hold
`atomos installer write` to this refusal and lay such a virtual machine's
disk around its test image themselves, as `atomos test` lays every disk, by
the installer's own layout, and boot it with the test's stand-in for Setup.
`atomos test` stands in for Setup with a program of the test's layer,
`atomos-test-setup`, never laid in an image that ships: at a test machine's
first start it makes the device's own key once through the same
installation Setup will use -- sealed, and the machine started again; or,
where a passphrase opens the vault, wrapped under the image's key, with no
start again -- so that the machine is tested as Setup will install it.

## What to do

Where the TPM opens the vault, acknowledge it while Setup does not seal: the
image is built and tested, and installed once Setup seals. Where a
passphrase or the hypervisor opens it, nothing is to be done: the build
goes on, and the image is built and tested. On every way 06-setupseals ends
the warning and the refusals together.
