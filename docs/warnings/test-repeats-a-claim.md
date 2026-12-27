# test-repeats-a-claim

**A test asks exactly what a claim atomos derives asks.** · Category:
configuration sense · Kind: [information](README.md#four-kinds) -- said as
a note, never acknowledged: a repetition has no bearing on security,
reliability or correctness ([decision 0154](../decisions/0154-one-taxonomy-of-findings.md)).

## What it says

A test of the machine's `tests:` asks the same check, asked the same way,
as a claim atomos derives from the configuration and asks of every image
of it -- a `unit` test of a service's unit, which `services:running` asks;
a `port` test of a service's port from a network its `reachable_from`
names, which `services:reachable` asks:

```text
note[test-repeats-a-claim]: the test "releases-runs" asks exactly what services:running/releases asks, which atomos derives from the configuration and asks of every image of it: each property is tested once (Q-566), so the test may go
```

`atomos validate` and `atomos build` say it among the configuration's
findings, and `atomos reach show` names the claim beside the test and
counts the test for nothing of the surface it reaches.

## Why it is said

Every property is tested once (Q-566): a test that repeats a derived claim
costs its run's time, is broken and asked again after every disturbance
with the claim it repeats, and says nothing the claim does not. What a
service declares -- that it runs, is confined, and is reached where it is
declared and from nowhere else -- atomos asks already; what only its
author knows is what it answers ([the reach of your tests over the
surface](../../manual/src/guides/testing/write-tests-of-your-own.md#see-what-your-tests-reach)).

## What to do

Take the test out, or make it ask what only you know: the page that shows
the service works, with what it holds (`http` and `contains`), the name it
answers, the file it reads. `atomos reach show` proposes
one for each part of the surface no test of yours reaches.
