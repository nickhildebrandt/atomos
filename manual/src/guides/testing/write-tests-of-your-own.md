---
type: how-to
area: testing
---

# Write tests of your own

Add what you know about your own deployment to the machine's `tests` block:
a file your backup writes, a unit of your own that runs, a program of yours
that ends well, a line a service of yours logs. Each test is a claim the
image carries beside the ones atomos derives from the rest of the file, and
`atomos test` asks it as it asks those.

## Before you begin

- A machine's file that builds. What a claim is, and how `atomos test` asks
  it, is explained in [expectations and
  claims](../../concepts/expectations-and-claims.md).
- A test runs on the machine with no shell between: a command is a program
  by its absolute path and its words, as a list.

## Add a test

Each entry is a `name` and one kind, written as the key it is, with what it
is asked of as its value. `holds: false` turns a test round.

```yaml
{{#include ../../../listings/testing/own-tests/wiki.atomos.yaml}}
```

A test's name is its claim's: `tests:nightly-check` in every report the test
is in. A command ends with 0 within its `timeout` to hold, ten seconds
unless written, ten minutes at most.

## Test what a service logs

To test that a service logs something after you have done something --
a refusal, a version kept, a job finished -- write the command that does
it, and beside it the unit that is to log it, `logged_by`, and what the
line holds, `contains`:

```yaml
{{#include ../../../listings/testing/own-tests/gw.atomos.yaml}}
```

The test daemon on the machine takes the journal's cursor before the
command, runs the command, and then reads the unit's lines after that
cursor until one holds `contains` -- all of it within the `timeout`. A line
from before the command does not count, and a line that is late does: a
program writes its line to journald, which reads it from the program's
stream after the program has gone on, so a read right after the command can
come before the line is in the journal.

Do not read the journal in the command itself. A command with `journalctl`
in it is refused, and the refusal names `logged_by` and `contains`: a read of
its own raced journald for the line, and could miss a line in a journal
file rotated while it read. The test daemon reads the journal whole, again
where `journalctl` says it left a file out.

A `logged_by` test cannot be turned round: no wait shows that a line was
not logged, so `holds: false` beside `logged_by` is refused.

## Test from outside, and between machines

A kind asked from outside -- a port, a route, a name, a page, a
certificate -- is asked by the prober, from the network `from` names. A
project's file holds tests between its machines, each saying which machine
it is a test of with `on`. Both are asked by [`atomos
test`](test-an-image.md) like every other claim.

## Verify

`atomos validate` refuses a test it cannot ask -- a command reading the
journal, a `logged_by` with no `contains`, a kind with no network to ask it
from -- and names the field to change. `atomos test` reports each test by
its claim, `tests:` and its name, beside every derived claim. A `logged_by`
test that fails says that the unit's journal printed no line holding
`contains` within the `timeout`, and what the read said.

## Related

- [Expectations and claims](../../concepts/expectations-and-claims.md) --
  what a claim is, and how atomos derives the rest
- [Test an image](test-an-image.md)
- [Journal integrity](../../concepts/journal-integrity.md) -- how a machine
  keeps its journal
