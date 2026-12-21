# unbuilt-journal-sealing

**The journal is kept unsealed.** · Category: not built yet · Kind: [held
until acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding).

## What it says

The machine keeps its journal on a pool, and journald does not seal it
([Q-439](../QUESTIONS.md)): the verification key that sealing makes is
escrowed to the project's administrators by `atomos-keyring`, which an
image carries with a vault opened at boot, and this machine's image carries
none -- or the project admits no administrator to escrow it to.

## Why it is held

An unsealed journal proves nothing about itself: a file changed after it
was written reads as well as one that was not. A sealed one fails
`journalctl --verify` with the escrowed key wherever an entry sealed before
was changed ([the journal](../modules/journal.md#sealed)).

## What to do

Give the machine a vault that opens at boot, and the project an
administrator (`atomos admin init`). Or acknowledge it while the keyring
comes only with the vault.
