# ssh-host-names-shared

**Two projects this computer trusts name a machine alike.** · Category:
security · Kind: [operational](README.md#four-kinds) -- recorded and shown,
never acknowledged. It goes when either project is given a domain.

## What it says

`atomos ssh trust` found, in the `known_hosts` it writes, the SSH host
authority of another project trusted for a machine name this project's
authority is trusted for too -- both projects without a domain, so both
trust bare names ([decision 0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md)).
Said once for each name the two share.

## Why it warns

A client takes a host by any authority trusted for the name it asks for.
Two authorities trusted for `gw` each vouch for the other project's `gw`:
whoever holds the host key of one project's `gw`, certified by its own
authority, is taken as the other's -- the very confusion a certificate is to
end. A project with a domain is trusted for the names below it alone, which
no other project's authority is.

## What to do

Give one project -- better, both -- a domain (`domain:` in its project
file), build its machines again, and run `atomos ssh trust` for it again:
its authority is then trusted below the domain alone, and its machines are
reached by their names below it.
