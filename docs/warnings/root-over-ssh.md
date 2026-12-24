# root-over-ssh

**Root may log in over SSH, by key.** · Category: security · Kind: [held
until acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding).

## What it says

The `ssh` block names `root` among its users, which lets root in by its keys
(Q-178, Q-250): the one the build makes it -- `keys: [generate]`, the private
half kept in the keys directory beside the configuration, never in the image
-- or a public key of the operator's own, written there as anybody's is, or
both. Said once, naming the line and which of them it is, and held on every
machine whose file writes it, however SSH is reached.

## Why it is held

Root may log in, and by key alone: `PermitRootLogin prohibit-password`, with
`AuthenticationMethods publickey` for every account. That is the owner's rule
(Q-178), and CIS 5.1.20 has root's login off all the same, for two reasons
that hold for a key as for a password. Whoever holds the key holds the whole
machine at once, with nothing between it and everything the machine does.
And what was done is done as root: the journal names no person's account, so
on a machine several people administer nobody can tell afterwards who it was.

## What to do

Give each person an account of their own, in `users` and under `ssh.users`:
they log in as themselves, and what they do is said as theirs. Only the
project's administrators who hold `full` on the machine act as root, through
`run0` and under their own names (Q-364 as changed on 2026-12-23): an atomos
machine has no `sudo`, and no group grants root. atomos's authority behind
`run0` is not built yet (roadmap M4.125); until it is, no person's account
reaches root. Where root itself has to log in -- a tool that knows no other
account, a machine one person keeps alone -- keep its private key where
nobody else can read it, and acknowledge the warning with what it is for.
