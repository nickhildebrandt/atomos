# recovery-key-used

**The recovery key was used, and no owner has confirmed it.**
· Category: security · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged: each use is confirmed in its own record, by
one owner -- the one it admitted too.

## What it says

The project's recovery key admitted an administrator -- named, with their
key's fingerprint and the day -- and the use, recorded and signed by the key
under [`recovery.used`](../schema/README.md#the-projects-recovery-key), is
not confirmed yet: it has no `confirmed`. Said by every command that reads a machine of the
project, `validate`, `build` and `test`, at the use's `on`, once for each
use nobody confirmed ([the recovery
key](../planning/administrators.md#the-recovery-key), Q-384). It stops no
command by itself.

## Why it warns

The recovery key stands in for every administrator: whoever holds the paper
admits whom they like, and opens the vault. An admission with it is right
where every administrator was gone, and it is how a stolen paper takes the
project. So no admission passes unseen: it is said to everybody who builds
the project until an owner has looked at it and written down, signed, why
it was right; the confirmation stays in the use's record, beside who gave
it and why, for every other administrator to read. Confirmed, the use is
still said once on each computer, at its next command, as
[`recovery-key-use-confirmed`](recovery-key-use-confirmed.md), with who
confirmed it and why: the one it admitted may confirm it, and nobody closes
the alarm about their own admission unseen.

This warning sees the admissions the paper signs, never a read. Whoever
sees its words opens the vault with them, and with a device's disk or a
copy of its ESP that device's unlock key, and so its vault and pools:
offline, a computation on a copy that writes nothing, which nothing records
and no warning says. A stolen or photographed paper is read before anything
else is done with it, so the paper's custody is the one wall against it.

It is an event of the project's operation, not a state its configuration
describes, so `acknowledge` never answers it -- an acknowledgement by the
finding's identifier would silence the next use as well, unread. Each use is
confirmed in its own record instead, where the confirmation names the one
use it answers and is signed by the administrator who gives it.

## What to do

An administrator who holds `full` and knows the use was right -- any owner,
the one it admitted too: no independence is asked ([decision
0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md)) --
confirms it, naming whom the use admitted and why the recovery key was used;
for `bert`, admitted after ada's laptop was wiped:

```
$ atomos admin confirm bert --because "ada's laptop was wiped, and nobody else administered it"
```

which writes the confirmation under that use -- `confirmed`, with their
name, the reason and their signature over both -- and commits it, signed.
One written by hand is refused, as the project is read.

Where the project has one administrator, or every administrator came by the
recovery key -- those from before are gone -- the one it admitted confirms
it. Nothing blocks: the use stays said, in every command that reads the
project, until an owner signs a confirmation.

Where nobody knows the use -- the paper was taken -- the administrator
admitted by it is removed (`atomos admin remove`), the key is replaced
(`atomos key rotate recovery`), and the vault's entries are changed as
`remove` lists them: the recovery key could open every one. The same is
done where the paper may have been seen and no use is recorded, as a read
shows nowhere.

The devices stay open to the old paper. Each device installed from an image
built while the old key was the project's keeps its unlock key escrowed to
the old key on its ESPs until that device's escrow is renewed, and an older
copy of an ESP keeps it whatever is renewed; the replacement's summary
names the devices, under *Still opens*. With a device's disk or such a
copy, the old paper opens that device's vault and pools. What you can do
today: keep the devices' disks and every copy of their ESPs out of reach,
and install anew, with atomos Setup from an image built after the
replacement, each device whose disk someone else may hold: the installation
gives it a new unlock key, escrowed to the new paper.

<!-- The read and the devices are said as the product does them today
(attack-r61-1): where the answer to attack-r61 D1 or to esc-1 changes what
the paper reaches, or 04-escrowrotation renews the devices' escrows, the
block that does it rewrites these paragraphs. -->
