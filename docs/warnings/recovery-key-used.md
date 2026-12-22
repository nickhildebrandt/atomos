# recovery-key-used

**The recovery key was used, and no other administrator has confirmed it.**
· Category: security · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged: each use is confirmed in its own record, by
another administrator admitted independently of it.

## What it says

The project's recovery key admitted an administrator -- named, with their
key's fingerprint and the day -- and the use, recorded and signed by the key
under [`recovery.used`](../schema/README.md#the-projects-recovery-key), is
not confirmed yet: it has no `acknowledged`, as the record spells the
confirmation today. Said by every command that reads a machine of the
project, `validate`, `build` and `test`, at the use's `on`, once for each
use nobody confirmed ([the recovery
key](../planning/administrators.md#the-recovery-key), Q-384). It stops no
command by itself.

## Why it warns

The recovery key stands in for every administrator: whoever holds the paper
admits whom they like, and opens the vault. A use is right where every
administrator was gone, and it is the one thing a stolen paper would be used
for. So no use passes unseen: it is said to everybody who builds the project
until another administrator has looked at it and written down why it was
right.

It is an event of the project's operation, not a state its configuration
describes, so `acknowledge` never answers it -- an acknowledgement by the
finding's identifier would silence the next use as well, unread. Each use is
confirmed in its own record instead, where the confirmation names the one
use it answers and is signed by the administrator who gives it.

## What to do

An administrator who knows the use was right, and was admitted
independently of it -- not the one it admitted, nor by way of them, nor of
another use nobody confirmed -- confirms it, naming whom the use admitted
and why the recovery key was used; for `bert`, admitted after ada's laptop
was wiped:

```
$ atomos admin recovery-key --acknowledge bert --because "ada's laptop was wiped, and nobody else administered it"
```

which writes the confirmation under that use -- `acknowledged`, with their
name, the reason and their signature over both -- and commits it, signed.
One written by hand is refused, as the project is read.

Where the project has one administrator, or every administrator came by the
recovery key -- those from before are gone -- nobody can confirm it, and the
warning says so. Nothing blocks: the use stays said, in every command that
reads the project, until an administrator admitted independently of it
signs a confirmation.

Where nobody knows the use -- the paper was taken -- the administrator
admitted by it is removed (`atomos admin remove`), the key is replaced
(`atomos admin recovery-key --rotate`), and the vault's entries are changed
as `remove` lists them: the recovery key could open every one.
