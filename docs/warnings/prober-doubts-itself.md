# prober-doubts-itself

**The prober's claims about itself did not all hold.** · Category: the test ·
Kind: [operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: it is about one build, not about the configuration.

## What it says

The machine that asks a test image what only a network can answer did not hold
its own claims.

## Why it warns

What it answered about the image under test may be wrong too.

## What to do

Read what it answered, kept in the run's directory, which the warning names:
`prober.answers.log`, its answers on a port of their own
([the test daemon](../boot/testd.md#its-answers-on-a-port-of-their-own)),
beside `prober.serial.log`, its console.
