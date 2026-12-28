# administrator-not-admitted

**An administrator's entry is not admitted and is not in force.** ·
Category: security · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged. It goes when an administrator admits the
entry, or the entry is taken out of the list.

## What it says

An entry of the project's administrator list carries no admission: a
person asked to be an administrator, with `atomos admin init`, or the
entry was written by hand, and no administrator who holds `full` has
signed it. Said by every command that reads a machine of the project,
`validate`, `build` and `test`, at the entry's `name`, naming the person.

A new administrator is in force only once an existing one has signed
(D-20261228-0305-4). Until then the entry holds no right, its key signs
nothing and opens no vault, and it counts as nobody: neither as an owner
for [`sole-owner-at-organisation-scale`](sole-owner-at-organisation-scale.md)
and [`too-many-owners`](too-many-owners.md), nor as a recipient of
anything.

## Why it warns

An entry that is not in force looks like one that is: whoever reads the
project's file sees a name, a mail and a key among the administrators. It
is said, so that the person waiting is admitted or told, and so that an
entry written by hand is never taken for an administrator.

## What to do

An administrator who holds `full` checks the person's key with them -- its
fingerprint over a channel they trust -- and admits them with the rights
their work needs, `atomos admin add <name> --right <right>`, which signs
the entry. An entry nobody is to admit is taken out of the list.
