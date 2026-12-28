# unbuilt-receiver

**Versions an administrator pushes do not reach the machine yet.** ·
Category: not built yet · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding).

## What it says

The project admits administrators, who push versions to its machines with
`atomos publish` -- and this machine has no vault, or is a class
(`instances: many`), whose machines share one image and one name.

## Why it is held

`atomos publish` reaches a machine through its receiver, over mutual TLS
([decision 0098](../decisions/0098-versions-pushed-without-a-management-server.md)).
The receiver answers with the key the project made for the machine, which
the administrator's command holds it to: that key is the machine's
identity, and it is the vault's, given to the receiver by the keyring at
boot. A key written into the image itself would be anyone's who holds a
copy of the image.

- A machine with no vault has nothing to give it -- nor has one whose vault
  fails to open -- so no receiver runs, and a version reaches it by stick
  alone.
- A class's machines would answer with the one key the project made for the
  class: a pin taken from one machine would stand for all of them, and one
  machine stolen would let the thief answer as every other. A class runs no
  receiver; its machines take their versions by their installation medium, or
  from a Management Server once there is one (M9.2).

What ends both is the device key: a key each machine's TPM makes for
itself, which no vault holds and no other device shares, certified by the
project's one certificate authority (M18.32, with the key model and M8.4).

## What to do

Give a single machine a vault that opens at boot -- `vault: { unlock:
passphrase }`, or `unlock: hypervisor` on a virtual machine -- and the build
makes the receiver's key in the project's vault. Or say
`updates.reachable_from: []`, which says that versions reach the machine
by stick alone, and acknowledge
[`updates-by-stick-alone`](updates-by-stick-alone.md); or acknowledge this
warning while the device key is not built -- for a class, the only way
until then.
