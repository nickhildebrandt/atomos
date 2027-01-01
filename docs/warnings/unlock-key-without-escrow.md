# unlock-key-without-escrow

**The machine's unlock key is escrowed nowhere: its TPM alone holds it.** ·
Category: reliability · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding)

## What it says

The machine's TPM opens its vault (`vault: { unlock: tpm }`), and its
project has no recovery key -- no `recovery` block in its project file
(Q-384). It is raised on every such machine, at the machine's entry in the
project's `machines`, and says what the machine loses with its TPM: what
each of its encrypted pools holds, or -- with none -- its vault, until the
machine is installed anew.

## Why it is held

atomos Setup makes each such machine's own unlock key, K, as it installs
it, from the kernel's and the TPM's random bytes, and seals it to the TPM;
the device vault's key and each encrypted pool's key are derived from K,
and so is the early key
([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)
as amended 2026-12-24). Nothing an image carries gives K back: that is what
keeps two installations of one image apart. So Setup escrows K beside the
seal, on every ESP, wrapped to the project's recovery key, whose private
half is on paper -- the one way to K without the TPM. Where the project has
no recovery key, the escrow reaches nobody: a new mainboard, a TPM cleared
by its firmware's menu or a firmware update that resets it, and every
pool's key goes with it, for good, and with them the backups of those
pools, which are sends under the same keys (the manual's backups page,
*Which key opens a backup*). Setup installs the machine all the same and says at
the warning level that the key is escrowed nowhere (REQ-VAULT-285); this
finding says it before anything is built. It is the coordinator's ruling
on devicekey's question Q3 (2026-12-24, roadmap M8.48).

The digest names the project's facts alone -- a TPM opens the vault, the
project has no recovery key, and the project's name -- so one
acknowledgement in the project's file answers every such machine of it, and
one copied with an example's project file into another project answers
nothing there; a machine's own file may acknowledge it for itself.

## What to do

Make the project's recovery key. `atomos init` makes it with the project's
first administrator. In a project without administrators, `atomos admin
init` admits you as its first, who holds `full`; then you, or any
administrator who holds `full`, run

```
atomos key create recovery
```

which makes one, vouched for by whoever runs it, and prints its private
half once, to be kept on paper. Every image of the project then carries its
public half at `/etc/atomos/recovery`, and Setup escrows each machine's
unlock key to it.

Where the project's file acknowledged this finding -- as an example's
does, which has no recovery key -- take the acknowledgement out once the
recovery key is made: nothing raises the finding then, and an
acknowledgement nothing raises is refused
([`acknowledged-but-not-raised`](acknowledged-but-not-raised.md)). Where
it was the only entry of the `acknowledge` block, the whole block goes, as
a block written with nothing in it is refused too.

Where the project gives that protection up -- the machines keep nothing that
is not kept elsewhere, or it has no administrators yet -- acknowledge it
once in the project's file with that reason:

```yaml
acknowledge:
  - warning: unlock-key-without-escrow
    digest: <the digest its refusal says>
    because: the gateway keeps nothing a new installation does not make again
```
