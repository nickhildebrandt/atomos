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

## Test what a service does after something is done

To test what a service does after you have done something -- logs a
refusal, keeps a version, comes back after a restart -- write the test as
`steps`: a list, each item one check written as a test is but for its
name, or one act. Here the command does it, and the `journal` step after it
asks that the unit logged the line:

```yaml
{{#include ../../../listings/testing/own-tests/gw.atomos.yaml}}
```

An act is `restart` with a unit, `disturb` with what `atomos test
--leave-out` names -- `dhcp`, `routes`, `dns`, `cables`, `disk`, `delay`, `loss`,
`reboot` and the rest -- or `upgrade` with a machine, which is not built
yet. A command is a check and an act at once.

After each act the machine settles first: every claim atomos derives from
its configuration that held is asked again, round after round, until each
holds again -- five minutes at most, and otherwise the step fails and names
the claims that did not. After `disturb: reboot`, `reset` or, on a member
of a cluster, `alone` the machine's first round of the new boot is waited
for as a boot's is, fifteen minutes, and the five begin where it ends: what
a machine does only a while after it starts, as a test after a restart asks
of it, has time to come up. Then the next step is asked, once, never again.
A `journal` step after an act reads only the unit's lines since the act,
and by the time it is asked the line is in the journal: a program writes
its line to journald, which reads it from the program's stream after the
program has gone on, so the step first asks journald to store every line
written before it (`journalctl --sync`) and then reads.

The first step that does not hold ends the test, and its outcome is the
test's; each step after it is not asked. Each step is reported as a result
of its own, `tests:<name>/<number>`.

Each test with steps is taken in a world of its own: the machine is booted
again for it, as it first came up, so no test sees what another did, and
the order you write them in never matters.

Do not read the journal in a command. A command with `journalctl` in it is
refused, and the refusal names the steps to write instead: a read of its
own raced journald for the line, and could miss a line in a journal file
rotated while it read. The test daemon reads the journal whole, again where
`journalctl` says it left a file out.

A `journal` step with `holds: false` after an act is refused: a check asked
once cannot show that nothing was logged after it. Ask it in a step before
the act instead.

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

Beside each service's surface, `atomos coverage show` says what the
service may do once the machine runs: whom it runs as, what it reads and
writes and where that is kept, the system calls, devices and network it
reaches and each port the firewall opens to it, how much of the machine
it may use and what it may never do, each with its reason. It is the page
the build lays beside the service's unit, at
`/usr/share/doc/atomos/rights/<service>.md`.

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
journal, a step with no kind and no act, a kind with no network to ask it
from -- and names the field to change. `atomos test` reports each test by
its claim, `tests:` and its name, beside every derived claim, and each step
of one by its number after it. A `journal` step that fails says that the
unit's journal printed no line holding `contains` since the act, and what
the read said; an act whose machine did not settle names each claim that
did not hold again.

## Related

- [Expectations and claims](../../concepts/expectations-and-claims.md) --
  what a claim is, and how atomos derives the rest
- [Test an image](test-an-image.md)
- [How a machine is tested](../../concepts/how-a-machine-is-tested.md) --
  the world `atomos test` asks your tests in
- [Journal integrity](../../concepts/journal-integrity.md) -- how a machine
  keeps its journal
