# vault-entry-unused

**The project's vault holds an entry no machine refers to.** · Category:
security · Kind: [operational](README.md#four-kinds) -- recorded and shown,
never acknowledged. It goes when the entry goes, or a machine refers to it.

## What it says

An entry of the project's vault, `atomos.project.vault`, is named by no
`vault:` reference of any machine of the project, and by nothing the project
derives a reason for -- the internal CA's root for a machine that serves a
site of it, a WireGuard server's key for the machine that runs the access.
The machines' own passphrases, `passphrase_<machine>`, which their builds
keep there, are not counted. Read without a passphrase, as the names are in
the clear; said by every command that reads a machine of the project, naming
the entries.

## Why it warns

Every entry of the vault has a reason ([projects](../planning/projects.md#vaults)),
and an entry without one is a secret kept for nothing: one more to lose, and
one more a stolen copy of the vault holds. And it is a trap: the next field
to refer to an entry by that name gets whatever is in it, which nobody
checked was meant for it.

## What to do

Take it out, `atomos vault remove <project> <entry>`, or refer to it from the
machine it is for.
