# vulnerabilities-of-little-weight

**Vulnerabilities the image holds weigh little on this machine.** ·
Category: security · Kind: [information](README.md#four-kinds) -- said as a
note, never acknowledged: Q-479's hint.

## What it says

The software-advisory step found vulnerabilities of the finished image that
it levels hints ([the step](../build/scan.md#the-software-advisory-step)):
it says how many, once for the image, and the report lists each with its
level:

```text
note[vulnerabilities-of-little-weight]: gw: 1 vulnerability weighs little on this machine -- each mended by no released version and weighed below high by the risk analysis, or held unimportant by its distribution for its build: the report lists every one
```

## Why it is a hint

A vulnerability no released version mends leaves nothing to build again;
where the risk analysis weighs it below high on this machine -- its rating,
the machine's exposure and its project's scale (Q-338) -- holding the image
back for it would hold back every image of the same packages for nothing a
person can do. One its distribution holds unimportant for its build is no
problem in practice there, and the step has no false positives (Q-567).
The same vulnerability on a more exposed machine, or of a larger project,
is a warning, its package's ([`vulnerable-package`](vulnerable-package.md)).

## What to do

Nothing, unless the machine is more exposed than its file says. The day a
released version mends one, it is a warning -- but one its distribution
holds unimportant for its build, or of a score of 0.0, which stays a hint.
