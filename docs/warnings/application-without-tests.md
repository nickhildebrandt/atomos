# application-without-tests

**An application of the project's own has no test of its behaviour.** ·
Category: reliability · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), naming the service as its
`subject`.

## What it says

A service the machine's file declares -- software the project brings
itself, not atomos's -- of which no test of the machine's asks anything, on
a machine the risk analysis rates elevated -- said `medium` -- high or
critical: the internet reaches it, it carries other machines' traffic, or
it keeps data
([decision 0277](../decisions/0277-the-project-s-own-tests-and-one-result-record.md)
§9, the owner's answer F5 (a); roadmap M3.162). It is raised once for each
such service, at its `name`, and lists the parts of its surface -- its
ports by every network its `reachable_from` names, its unit, the paths it
`reads` and the datasets that hold them -- and the tests [`atomos coverage
show`](../../manual/src/guides/testing/write-tests-of-your-own.md#see-what-your-tests-reach) proposes for it, or why it proposes
none:

```text
warning[application-without-tests]: no test of the machine's asks anything of the service readings -- tcp/8080 from plant, the unit readings.service, the path /srv/readings, the dataset tank/measurements at /srv/readings -- beyond what atomos derives, which shows that it runs, is confined and is reached where it is declared and nowhere else, never what it answers; this machine's risk is medium: it keeps the pool tank, and on such a machine an application of the project's own is held to a test of its behaviour (decision 0277 §9): `atomos coverage show -m sensor` proposes the tests to copy into its `tests` -- readings-plant-tcp-8080, its <page> the page that shows readings answers as it should on tcp/8080 from plant, where it serves HTTP; readings-reads, its <file> a file readings reads under /srv/readings
```

A part counts as asked by the same reading `atomos coverage show` makes: a
port by a test that asks it from its network, a page by its URL's port, a
unit or a path by a test that names it among its words, a path at or below
the declared one. A test that asks exactly what a claim atomos derives asks
counts for nothing ([`test-repeats-a-claim`](test-repeats-a-claim.md)); a
`unit` test that the service runs is one. One test that asks any part of
the service is enough: the finding is about an application nobody tests
at all, never a share to reach.

The machine's tests are its own `tests:` and the project's tests `on` it
that the prober or the machine itself asks. A test the project has another
machine ask of it (`by:`) is that machine's, and `atomos coverage show`
does not count it for this machine's surface yet (roadmap M3.277): where
such a test is the one that asks what the service does, acknowledge the
finding naming it.

On a machine of low risk -- the internet reaches nothing of it, it serves
no network, it keeps no pool -- nothing is said, not even a note.

## Why it is held

What atomos ships is tested by atomos; the risk is what people bring
themselves (the owner, 2026-12-22). For a service it declares, atomos
derives and asks that it runs, is confined, and is reached where it is
declared and from nowhere else -- never what it answers, which only its
author knows. An application with no test of its behaviour is updated,
rebuilt and moved with nothing that would notice it stopped doing its job.
Where others depend on the machine, or it keeps data, that is a matter of
reliability and correctness, and every such finding is held until the
configuration acknowledges it ([decision
0154](../decisions/0154-one-taxonomy-of-findings.md)). The share of the
surface the tests reach gates nothing; only an application no test asks
at all is a finding.

## What to do

Copy the test `atomos coverage show` proposes into the machine's `tests:`,
and write the one part only you know -- the page that shows the service
works, the name it answers, the file it reads:

```yaml
tests:
  - name: readings-plant-tcp-8080
    http: http://sensor.example.org:8080/latest
    from: plant
    contains: "temperature"
```

[Write tests of your own](../../manual/src/guides/testing/write-tests-of-your-own.md)
shows every kind. Where the service's behaviour is tested elsewhere -- its
own repository's tests, a monitoring check that pages somebody --
acknowledge the finding in the machine's file with that reason, naming the
service:

```yaml
acknowledge:
  - warning: application-without-tests
    subject: readings
    digest: <the digest its refusal says>
    because: the readings service's own repository tests every endpoint before each release
```

The digest binds the service's surface as it was acknowledged: a part
declared since -- a port, a network that reaches it, a path it reads --
raises the finding again, for a reason given anew.
