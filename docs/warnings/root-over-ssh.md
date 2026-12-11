# root-over-ssh

**Root may log in over SSH, by key.** · Category: security · Acknowledgeable:
Yes, with a reason, and a build error until it is — [settings that weaken the
machine](README.md#settings-that-weaken-the-machine).

## How much it weighs here

Weighed by the factors on its own path (Q-338, M3.30), never by the
machine's level: how SSH is reached -- from the internet two, through WireGuard one, from the machine's own networks none -- and whether the machine keeps data, one. Where they add up to two or more, it is a
build error until it is acknowledged; below, a warning. It says which, by
which factors -- and an acknowledgement the weighing no longer asks for is
said to be no longer needed.

## What it says

The `ssh` block names `root` among its users, which lets root in by its keys
(Q-178, Q-250): the one the build makes it -- `keys: [generate]`, the private
half kept in the keys directory beside the configuration, never in the image
-- or a public key of the operator's own, written there as anybody's is, or
both. Said once, naming the line and which of them it is.

## Why it warns

Root may log in, and by key alone: `PermitRootLogin prohibit-password`, with
`AuthenticationMethods publickey` for every account. That is the owner's rule
(Q-178), and CIS 5.1.20 has root's login off all the same, for two reasons
that hold for a key as for a password. Whoever holds the key holds the whole
machine at once, with nothing between it and everything the machine does.
And what was done is done as root: the journal names no person's account, so
on a machine several people administer nobody can tell afterwards who it was.

## What to do

Give each person an account of their own, in `users`, under `ssh.users`,
and in the group `sudo`: they log in as themselves, and what they do as root
is said as theirs. Where root itself has to log in -- a tool that knows no
other account, a machine one person keeps alone -- keep its private key where
nobody else can read it, and acknowledge the warning with what it is for.
