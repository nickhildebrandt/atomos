# unbuilt-tpm-staging

**Nothing seals the vault to the TPM but atomos Setup, which does not seal yet.** ·
Category: not built yet · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

The configuration's vault is opened by the machine's TPM
(`vault: { unlock: tpm }`).

## Why it is held

The TPM opens only what was sealed to it, and the one thing that seals the
vault's passphrase to a machine's TPM is atomos Setup, as it installs the
machine: it seals it once, in its final form, on every ESP of the boot set,
and the machine seals nothing itself -- its keyring opens the seal at every
start
([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)
as amended 2026-12-23). Setup does not seal yet (roadmap M8.30). A machine
installed now finds no seal at its first start: its vault stays shut, as one
the TPM opens is never asked for on the machine (Q-484), and it stops at
every start.

The warning's name is older than that amendment: until 2026-12-23 Setup
was to stage a seal that the machine sealed again at its first start. There
is no staging now; the identifier stays as the build names it, and what it
says is that nothing seals the vault to the TPM until Setup does.

So, until Setup seals, `atomos install`, `atomos install --beside` and
`atomos installer write` of a medium refuse such a machine before anything is
built or written, and Setup refuses it before it reads the system it
started. A virtual machine's disk is held by this warning alone: the
acceptance tests write each with `atomos installer write` and boot it with the
test's stand-in for Setup. `atomos test` stands in for Setup with a program of
the test's layer, `atomos-test-setup`, never laid in an image that ships: at a
test machine's first start it seals the test's passphrase once through the
same seal function Setup will use, and starts the machine again, so that the
machine is tested as Setup will install it.

## What to do

Acknowledge it while Setup does not seal: the image is built and tested,
and installed once Setup seals. The warning and the refusals go together
when it does.
