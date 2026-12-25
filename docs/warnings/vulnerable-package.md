# vulnerable-package

**A package of the image holds known vulnerabilities.** · Category:
security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the machine's file](README.md#acknowledging-a-finding),
naming the package and the version held as its subject.

## What it says

The software-advisory step held the finished image's bill of materials to
the advisory feeds and found vulnerabilities of one of its packages, none
urgent, that it levels a warning ([the
step](../build/scan.md#the-software-advisory-step), [decision
0162](../decisions/0162-one-software-advisory-step.md)). They are one
finding for the package at the version the image holds -- one root cause,
the package not mended, one finding (Q-617) -- and the report lists every
one. One vulnerability is said as it is; several, by how many, how many a
released version mends, and the most severe:

```text
warning[vulnerable-package]: gw: CVE-2026-6 of zfs-linux (OpenZFS 2.4.5), rated medium by its sources: 2.4.6 mends it
```

## Why it is held

A vulnerability that is not urgent is a warning -- held until
acknowledged -- where one of these holds, in this order (Q-479):

- a **released version mends it**, which the image does not hold: a build
  against the archive of today takes it -- the image is weaker than the
  standard;
- the **risk analysis weighs it high or critical on this machine**: its
  rating's severity, raised by how exposed the machine is and held against
  how many depend on its project (Q-338) -- the same unfixed flaw is a hint
  on a household's laptop and a warning on a large organisation's gateway.

The finding's severity is its most severe vulnerability's on the machine,
and orders what to mend first. An urgent vulnerability is a finding of its
own ([`known-vulnerability`](known-vulnerability.md)); every other is a
hint, said once for the image
([`vulnerabilities-of-little-weight`](vulnerabilities-of-little-weight.md)).

## What to do

Mend it: build the image again where released versions mend them, so that
it holds them; take the package out where nothing needs it. Or acknowledge
it in the machine's file, with why the machine is not exposed to them --
the stop prints the item to copy, its digest among it:

```yaml
acknowledge:
  - warning: vulnerable-package
    subject: zfs-linux 2.4.5
    digest: 4e5759a9600e002f75b70393f670e166ebd54b2c68afbc4e5216c9473e9a7cba
    because: the pools of this machine hold nothing anybody else can write
```

The acknowledgement changes nothing of the image: `atomos scan --machine
<name> --bill-of-materials <image>.cdx.json` runs the step again, and
nothing else. It answers the facts of every vulnerability it was given for
-- the version held, what mends each, its urgency -- and lapses the day
they change: a version that mends what had none, another version held, a
vulnerability more weighed a warning. One that answers no finding any more
is refused, where the step assessed every image against today's feeds
([`acknowledged-but-not-raised`](acknowledged-but-not-raised.md)).
