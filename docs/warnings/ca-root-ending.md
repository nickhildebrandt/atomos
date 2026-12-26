# ca-root-ending

**The project's CA root ends within two months, or has ended.** · Category:
security · Kind: [operational](README.md#four-kinds) -- recorded and shown,
never acknowledged. It goes when the root is made anew, and no configuration
decides the day.

## What it says

The internal CA's root the project's machines trust -- its certificate kept
beside the project's keys, `ca-root.crt` -- ends within sixty days, or has
ended: the day it ends and the days left. Said by `atomos validate` and
`atomos build` of every machine that trusts it, from that certificate and
without a passphrase (Q-485: "the CLI warns well before expiry").

## Why it warns

The root's key is kept in the administrators' vault alone, in its
compartment `signing/ca_root`, and on no machine: nothing on a machine can
make another. Each machine that serves its clock over NTS has an issuing
intermediate of its own, which the root issues at the build and which never
outlives the root; the build issues it again in its last sixty days, but
never past the root's end. On the day the root ends, every certificate the
machines issued from it ends with it, and every device that checks the
clock's certificate refuses it. The machine's own watch says the same of its
intermediate every day from thirty days before it ends
([the keyring](../boot/atomos-keyring.md#the-expiry-watch)).

## What to do

An administrator makes the root anew -- `atomos vault rotate ca_root`, which
issues every machine's intermediate again under it -- and builds every
machine of the project, whose images carry the new root and what it issued.
