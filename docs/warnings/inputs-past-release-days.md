# inputs-past-release-days

**The inputs are older than a release's days.** · Category: security ·
Kind: [operational](README.md#four-kinds) -- said by `atomos validate` and
`atomos publish`, never acknowledged: it is about how old the inputs are
today, not about the configuration.

## What it says

A version is the newest moment of the inputs it is built from ([decision
0078](../decisions/0078-the-tpm-anchored-minimum-version.md), as amended
2026-12-23). `atomos validate` says it where the project's lock list's
inputs -- the date of the Debian release's own index the list pins -- are
more than thirty days before today, the days a release is signed for;
`atomos publish` says it of each version it pushes whose moment is.

## Why it is said

A machine that runs such a version says, from its first start of it, that
it runs an expired release (`update-held-back-expired`; Q-383: signed
releases expire, so that withholding updates cannot hold a device on an old
image unnoticed). Saying it before the build and the push lets it be cured
before a machine reports it. It refuses nothing: the claim
`updates:unheld` fails on no expired release, so that the publication that
cures it is never refused for it (the coordinator's ruling of 2026-12-30).

## What to do

Lock newer inputs (`atomos lock update`), build, and publish the version
built from them.
