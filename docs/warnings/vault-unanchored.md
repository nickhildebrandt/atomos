# vault-unanchored

**The project's vault does not keep who its administrators are yet.** ·
Category: security · Acknowledgeable: Not by `acknowledge`: it goes once the
vault is written again.

## What it says

The project's vault was written before vaults kept an anchor -- the first
administrator's key, every admitted administrator's and the recovery key
with its generation, sealed with the vault's key -- and keeps none yet. Said
by every command that reads a machine of the project, `validate`, `build`
and `test`, naming the vault
([residual risk R3](../planning/administrators.md#residual-risk)).

## Why it warns

The project's file is anyone's who can commit to the repository; the vault
is only a holder of its key's. Wherever the vault is opened -- a build, a
test, every command that reads or writes an entry or an administrator --
what the file says of its administrators is held to what the vault keeps,
and a difference is refused, naming it: a recovery block put back from
before a rotation, an entry written into the list by hand, an administrator
the vault does not know. A vault without an anchor holds the file to
nothing, so until it has one none of these is found.

## What to do

Nothing but the next command that writes the vault -- `atomos vault set`,
`atomos admin add`, `atomos admin remove`, `atomos admin renew`, `atomos
admin recovery-key`, a build that keeps a new machine's passphrase -- which
writes the anchor from the project's file as it is then. Look at the
administrators and the `recovery` block in the file before that command, and
put back from the repository's signed history what you do not recognise:
whatever the file says then is what the vault keeps from then on.
