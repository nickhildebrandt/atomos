# acknowledged-but-not-raised

**A finding is acknowledged that nothing raises.** · Category: configuration
sense · Kind: [refused](README.md#four-kinds) -- an error, never
acknowledged.

## What it says

The configuration acknowledges a finding, and nothing raises it -- said as
an error at the acknowledgement's line. For a machine's file, `atomos
validate` and the build say it alike, on one path, for every finding the
configuration raises by itself; the build alone, for what only its tree
shows -- an account's id the image held. For the project's file, `atomos
validate` of the whole project says it, which knows every machine's -- one
machine of the project cannot say what the others raise.

An acknowledgement answers its own identifier and its own subject alone
([acknowledging a finding](README.md#acknowledging-a-finding)). So one that
names a subject nothing raises the finding for is refused as well: an
acknowledgement of `pool-without-integrity` for the pool `data`, on a machine
where only the pool `scratch` raises it, answers nothing.

An acknowledgement of a finding said without holding the build answers
nothing either, and is refused in words of its own:
[`unbuilt-tpm-staging`](unbuilt-tpm-staging.md) holds the build where the
TPM opens the vault, and is said alone, holding nothing, where a passphrase
or the hypervisor opens it (the coordinator's ruling of 2026-12-28).

An acknowledgement of a finding of the hardware is the exception: only a
place that knows the machine's hardware -- the installer, `atomos doctor` --
raises one, and neither `validate` nor a build ever does, so neither can
say that nothing raises it. Each entry of the catalogue says where its
findings are first known, and that alone decides which command refuses an
acknowledgement of it.

## Why it is refused

An acknowledgement that answers nothing is a reason nobody needs any more --
and would silence the finding, unread, the day the configuration raises it
again, for the same subject or under a reason written for another.

## What to do

Take the acknowledgement out of the configuration, or name the subject that
does raise the finding. A finding a machine's own lines raise is acknowledged
in that machine's file, never in the project's.
