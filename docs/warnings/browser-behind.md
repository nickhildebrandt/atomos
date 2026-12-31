# browser-behind

**The image's browser is behind its maker's newest release.** · Category:
security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the machine's file](README.md#acknowledging-a-finding),
naming the browser's package and the version held as its subject.

## What it says

The software-advisory step held the version of the image's browser to the
releases its maker publishes -- Google's listing of Chromium's releases for
Linux, Stable, the one line Google releases for Linux -- and found it
lacks a release it should hold by now ([the
step](../build/scan.md#how-far-the-browser-is-behind), [decision
0162](../decisions/0162-one-software-advisory-step.md), roadmap M4.257). It
says by how many milestones and days the browser is behind the newest
release, which release it lacks first, and when that one was due:

```text
warning[browser-behind]: kiosk: Chromium 156.0.8078.159 is 3 milestones and 49 days behind the newest of Google's Stable for Linux, 159.0.8154.112 of 2026-12-17: 157.0.8103.38 of 2026-11-03, the first release it lacks, was due by the intake on 2026-11-10
```

That is Debian's Chromium of 2026-12-22, built from Google's Extended
Stable line, on the listing of that day. The days are counted from the
first release the browser lacks to the day the listing was fetched; "at
least" stands before them where the browser is older than every release
the listing holds (the newest 120).

## Why it is held

A browser renders what anybody sends it: each release of Google's is a
release of security fixes, most of them unsaid until it is out, and the
fixes are public in Chromium's sources the day it is. One release lacked
is the whole of it unmended. It is a warning where the first release it
lacks is **past its intake**: every release is taken a week after it is
published, and at once where a vulnerability of the browser's package is
urgent (the one intake rule, `atomos_intake::rule::due`) -- past that day
the image holds what every build of today would mend.

The milestones it lacks are said, and decide nothing of their own: a
newer milestone's first release is held a week by the intake as every
release is, so an image the intake keeps current is never held back for
it, and one a week past it is behind by the rule above (the coordinator's
ruling of 2026-12-28, point 1).

The listing does not say which release mends which vulnerability: an
urgent one of the browser's package, rated so by a source other than its
maker (KEV, NVD, a numbering authority not Google's), makes every release
the browser lacks due at once. It is its own finding as well,
[`known-vulnerability`](known-vulnerability.md); this one is the
browser's distance from its maker.

Its severity is high on the machine, weighed as every finding of the
catalogue is (the matrix of [the catalogue](README.md)), and critical
where a release it lacks is due at once for an urgent vulnerability -- as
every urgent finding weighs -- a warning, never an error, as every urgent
finding is (the same ruling, point 3). Within its week a browser behind is
a hint,
[`browser-release-pending`](browser-release-pending.md).

## What to do

Build the image again, so that it takes the browser's newest release. Or
acknowledge it in the machine's file, with why the machine is not exposed
-- the stop prints the item to copy, its digest among it:

```yaml
acknowledge:
  - warning: browser-behind
    subject: chromium 156.0.8078.159-1~deb13u1
    digest: d9950d3b2781f3371ec24e2e377dcf798ceb5d604ac7fc7940d21c6782158a7f
    because: the kiosk shows the one page of this machine's own server and nothing else
```

The acknowledgement answers the browser's package and version, the
milestone of Google's newest release and the urgent vulnerabilities it is
due for, and lapses the day one of them changes: a newer milestone of
Google's is a browser further behind, and asks again; Google's next
release of the same milestone, about every week, does not (the same
ruling, point 2). `atomos scan --machine <name>
--bill-of-materials <image>.cdx.json` runs the step again, and nothing
else.
