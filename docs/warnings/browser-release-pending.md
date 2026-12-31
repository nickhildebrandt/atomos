# browser-release-pending

**The image's browser lacks a release the intake takes within its
week.** · Category: security · Kind: [information](README.md#four-kinds)
-- said as a note, never acknowledged: Q-479's hint.

## What it says

The software-advisory step held the version of the image's browser to the
releases its maker publishes -- Google's listing of Chromium's releases for
Linux, Stable -- and found a newer release, of its own milestone or a
newer one, that the intake does not take yet ([the
step](../build/scan.md#how-far-the-browser-is-behind), roadmap M4.257):

```text
note[browser-release-pending]: kiosk: Chromium 159.0.8154.107 lacks the newest of Google's Stable for Linux, 159.0.8154.112 of 2026-12-17, out 1 day: the intake takes it on 2026-12-24
```

A newer milestone the browser lacks is named beside the release
(`, a milestone above its own`).

## Why it is a hint

Every release is taken a week after it is published (the one intake rule,
`atomos_intake::rule::due`): a build of today would not hold it either, so
there is nothing to do yet but wait for the day the note names. That
holds of a newer milestone's first release too: the intake holds it a
week as every release (the coordinator's ruling of 2026-12-28, point 1).
A release due at once -- a vulnerability of the browser's package is
urgent, rated so by a source other than its maker -- or a week passed, is
a warning,
[`browser-behind`](browser-behind.md).

## What to do

Nothing now: build the image again on or after the day the note names, so
that it takes the release. A browser at Google's newest release says
nothing at all but the fact in the report, where the step lists every
image's browser.
