# component-unmaintained

**A component of the image is unmaintained, or its maintainers give
notice.** · Category: security · Kind: [information](README.md#four-kinds)
-- said as a note, never acknowledged: Q-479's hint.

## What it says

An advisory database says of a component of the finished image something
that is no vulnerability: RustSec's informational advisory of a crate -- it
is unmaintained, or a notice of its maintainers -- with the version beyond
it, where one is ([decision
0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md)):

```text
note[component-unmaintained]: gw: RUSTSEC-2020-0144 of the crate lzw 0.10.0: RustSec's advisory of the kind `unmaintained`, not of 0.10.1-0 and later
```

The report lists it under `maintenance`, with the rating a mirror of
GitHub's gives it, which rates nothing.

## Why it is a hint

Nobody mends what is found in it next, and nothing is known to be wrong with
it today: it is no vulnerability, and holds nothing back
([the step](../build/scan.md#the-software-advisory-step)). An advisory that
a crate is unsound is a vulnerability, and levelled as one.

## What to do

For a crate of atomos's own programs: nothing -- atomos's own sources are
held to RustSec's database, which refuses an unmaintained crate. For one
the project brings: move to a maintained replacement when there is one.
