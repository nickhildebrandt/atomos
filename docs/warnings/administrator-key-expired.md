# administrator-key-expired

**An administrator's key has expired and signs nothing new.** · Category:
security · Kind: [operational](README.md#four-kinds) -- recorded and shown,
never acknowledged. It goes when the key is renewed, or its holder removed.

## What it says

An administrator the project admits -- named, with the day it expired --
holds a key past its day, which still renews itself until the day named: the
thirty days after it expired ([`GRACE`](../planning/administrators.md#renewing-a-key),
Q-389). Said by every command that reads a machine of the project, at the
entry's `expires`. The person at the keyboard is told of their own key by
[`own-administrator-key-expiring`](own-administrator-key-expiring.md) instead.

## Why it warns

The key signs nothing but its own renewal: no commit, admission or publish
of its holder's is accepted until they renew it. And the vault is still
encrypted to it. Once the month is over the key renews nothing either, and
`validate`, `build` and `test` refuse the project at this entry until another
administrator acts: a key nobody can renew any more is a key the vault should
no longer open.

## What to do

The administrator named runs `atomos key rotate administrator` before the
day named. Where they cannot -- they have left, or lost the key -- another
administrator removes them, `atomos admin remove <name>`, and admits the new
key they ask with, `atomos admin add <name>`.
