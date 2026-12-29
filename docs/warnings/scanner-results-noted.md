# scanner-results-noted

**A scanner of the project's own leaves results open that bear on neither
security nor correctness.** · Category: the scan · Kind:
[information](README.md#four-kinds) -- said as a note, never acknowledged:
it says what the project's scanner found, and holds nothing back.

## What it says

A run of a scanner's SARIF log attached to a copy
([`scanner-results-open`](scanner-results-open.md) says how) leaves results
open, and the rules of all of them are tagged as bearing on something else
-- style, readability, maintainability -- and none on security or
correctness:

```text
note[scanner-results-noted]: shop: CodeQL's run 2 of /usr/local/bin/shop, in reports/shop.sarif: 1 result open: js/unused-local (1)
```

## Why it is said

What bears on neither security nor correctness holds nothing back (decision
0154): it is said, so that the project sees what its own scanner left, and
nobody acknowledges it.

## What to do

Nothing, for the image. Mend it in the sources where the project wants to.
