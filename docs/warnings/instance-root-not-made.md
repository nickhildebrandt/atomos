# instance-root-not-made

**The project's machines are to trust a root that is not made yet.** ·
Category: security · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged. It goes when the root is made.

## What it says

A machine of the project serves its clock over NTS with a certificate of the
internal CA ([`time`](../modules/time.md)), so every machine of the project is
to trust the CA's root -- derived, nobody writes it
([projects](../planning/projects.md#derivation)). The root is read from the
project's keys, `atomos.project.keys/ca-root.crt` beside the project file, or
from the directory `--keys` names, and it is not there. Said by `validate`
before a machine of the project has made it, and by the build of a machine
that does not make it itself -- one with no vault of its own, or of a
project with no vault yet -- naming the clocks the root is for.

## Why it warns

An image built now does not trust the root: a machine of the project that
asks one of its clocks over NTS refuses the certificate as it would a stranger's.
The warning never concerns a machine's journal shipper: the build of a machine
that ships its journal makes the root itself, since its vault opens at boot
([`telemetry`](../modules/telemetry.md)). Nothing is wrong with the configuration;
something is missing beside it, and the image is built without it rather
than not at all, so that a project can be built before its CA is made.

## What to do

Build the machine whose clock is certified by the root: its build makes the
root where the project's vault lacks it ([the CLI](../../manual/src/concepts/what-a-build-delivers.md)),
into the vault and its certificate into `atomos.project.keys/`, and the image
it builds trusts it. A project without a vault makes one first, `atomos vault init`. Then
build the others again: every machine's image trusts it.
