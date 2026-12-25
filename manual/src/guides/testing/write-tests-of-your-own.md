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
test`](test-an-image.md) like every other claim, with one difference: each
of your tests is asked once, and those the prober asks only after both
machines have answered, where atomos's own claims are asked until they
hold.

A request's `body` and the `files` a test places are read from the build
machine, relative to the file that names the test, before anything boots.
Test the project rather than its image: an image tested on its own has no
project to read them from. The test then does not ask a request with a
body, and fails a test that places files.

Once your tests held, `atomos test` disturbs the machine and breaks each
claim, yours among them. A bound of yours that a degraded link cannot meet
by its nature, such as a `latency` below 260 ms, is listed apart rather
than failed, and a page that is to be answered otherwise, such as a state
that is not deleted, cannot be broken and is said so: see [how a machine is
tested](../../concepts/how-a-machine-is-tested.md).

## See what your tests reach

`atomos coverage show` lists the surface each machine declares for its own
software -- each service's ports by every network that reaches it, its unit,
the paths it reads and the datasets that hold them -- and beside each part
the claims atomos derives and the tests of yours that ask it. atomos asks
that a service runs, is confined and is reached only where you declared it;
what it answers is yours to test. For each part no test of yours reaches,
the command prints a test to copy under `tests:`, with every field atomos
knows filled in and the one only you know left as a word in angle brackets:

```text
tests:
  # <page>: the page that shows intranet answers as it should on tcp/80 from servers
  - name: intranet-servers-tcp-80
    http: http://intranet.studio.example.com/<page>
    from: servers
```

Write the path of a page that shows the service works in place of
`<page>`, and add `contains` with what the page holds. `atomos validate`
refuses the test until you do.

A test of yours reaches a part by what it asks: a port from its network, a
page by its URL's port, a name by a resolver's `udp/53`, the time by a
time server's `udp/123`, a unit or a path by its name among the test's
words, or a path at or below the one the service reads. A dataset counts
when it is the deepest that holds such a path, or lies below one.

A TCP port is proposed a page, over HTTPS on port 443 and over HTTP on any
other. On a port other than 80 and 443 that is a guess, and the comment
says so: where the port serves something other than pages, change the kind
to what asks its protocol. Some parts are proposed nothing, and the command says why: a UDP
port other than a resolver's, whose answer no kind asks from a network; a
unit, whose behaviour no kind asks yet; and a dataset that holds a path the
service reads, which the path's test reaches as well.

To count what a run saw as well, write a record with `atomos test --report
coverage=run.json` and read it with `atomos coverage show --record
run.json`: a port that took a connection while one of your tests was asked
counts as reached by that test. [The test record and its
reports](../../concepts/the-test-record.md#what-a-run-saw-of-the-surface)
explains how a run tells which test a connection belongs to. A test that
asks exactly what a derived claim asks is said as a note,
`test-repeats-a-claim`, and counts for nothing: the claim asks it already,
and the test can go.

How much of the surface your tests reach holds nothing back. A service no
test of yours asks anything of does, where the risk analysis rates its
machine elevated -- said `medium` -- high or critical: the internet
reaches it, it serves a network to others, or it keeps data. `atomos
validate` and `atomos build` stop at
[`application-without-tests`](../../reference/warnings.md), once for each
such service, with the tests `atomos coverage show` proposes for it. Copy
one and write its open part, or, where the service is tested elsewhere,
acknowledge the finding with that reason and the service as its
`subject`. On a machine of low risk nothing is said.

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
- [How a machine is tested](../../concepts/how-a-machine-is-tested.md) --
  the world `atomos test` asks your tests in
- [Journal integrity](../../concepts/journal-integrity.md) -- how a machine
  keeps its journal
