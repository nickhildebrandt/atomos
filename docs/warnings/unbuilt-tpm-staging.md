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
machine: it stages the seal on the ESP, and the machine seals it again in
full at its first start
([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)).
Setup does not seal yet (roadmap M8.30). A machine installed now finds no
seal at its first start: its vault stays shut, as one the TPM opens is never
asked for on the machine (Q-484), and it stops at every start.

So, until Setup seals, `atomos install`, `atomos install --beside` and
`atomos installer write` of a medium refuse such a machine before anything is
built or written, and Setup refuses it before it reads the system it
started. A virtual machine's disk is held by this warning alone: the
acceptance tests write each with `atomos installer write` and boot it with the
test's stand-in for Setup. `atomos test` stands in for Setup, so that the
machine is tested as Setup will install it.

## What to do

Acknowledge it while Setup does not seal: the image is built and tested,
and installed once Setup seals. The warning and the refusals go together
when it does.
