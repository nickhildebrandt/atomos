# 0042 — Every warning is an entry of one catalogue

**Date:** 2026-10-19 · **Status:** superseded in part; accepted; its flags,
its categories and what may be acknowledged superseded by
[0154](0154-one-taxonomy-of-findings.md), the catalogue itself standing ·
**Paragraphs:** §6a, §6b, §8 · the owner's rule of 2026-10-18 (CONTRIBUTING
§6a), Q-225 · **Amended by:** [0075](0075-the-vulnerability-scan.md);
[0162](0162-one-software-advisory-step.md) · **Superseded in part by:**
[0154](0154-one-taxonomy-of-findings.md)

> **Partly superseded.** An entry now has one of four kinds -- held until
> acknowledged, operational, information, refused -- in place of the flags
> below, and an acknowledgement nothing raises is refused, not a warning
> ([0154](0154-one-taxonomy-of-findings.md)).

## Context

The owner's rule: **a catalogue of warnings and errors, by category —
security and configuration sense at least — an identifier for every entry,
documented and lookup-able**, and every warning a build raises collected at
its end in one overview. A warning is acknowledged by its identifier and only
with a reason beside it in the configuration; an error never (Q-225).

Until now a warning was a sentence: the configuration's caveats, what is not
built yet, the archive's answer, what the cache could not keep, each made
where it was noticed — some returned to the command, some logged through
`tracing` and printed on the spot. Nothing could name one, look one up, or say
that the operator knows.

## Decision

**One catalogue, in `atomos-config`** (`src/warnings.rs`), the lowest crate
every side that raises a warning depends on. An entry is an identifier —
lower case, words joined by hyphens, never reused — a category, a title, and
whether a configuration may acknowledge it; each is a constant, and a
`Warning` — an entry and what it says this time — cannot be made without one.

- **The categories**: security, configuration sense, not built yet, the build
  (what the build machine could not do: the archive, the cache), and the test.
- **A page per entry**, `docs/warnings/<id>.md`: what it says, why it warns,
  what to do. The `docs` stage refuses an entry without its page, a page
  without its entry, and an entry no code outside the catalogue raises.
- **Said with its identifier**: `warning[<id>]: <text>`, every warning of a
  command together at the end of what it says, and the build's record keeps
  each with its identifier.
- **Raised, never printed**: the engine returns its warnings to the command,
  as it already returned what the cache could not keep, and logs none of them
  — a warning printed where it happens is one the overview does not have. The
  one line that was a warning without being one — the sandbox waiting for the
  shared package cache — is a note.
- **Acknowledged in the configuration** (Q-225): a top-level `acknowledge`
  list of `warning` and `because`, `because` required and a sentence of three
  words at the least. Only an entry marked so may be acknowledged: what the
  configuration decides, never what is about one build's machine — the
  archive, the cache — which a configuration acknowledging it once would
  silence for ever. An acknowledged warning is said as acknowledged, with its
  reason; one acknowledged that nothing raises is a warning of its own.
- **Errors** are not in the catalogue yet: an error stops the command and says
  why, and is never acknowledged. Giving each its identifier and page is the
  second half of the rule, and comes with the command line's work
  ([round 14's W11](../planning/round-14.md#w11--the-command-line)).

## The alternatives

- **Codes like `W0012`**: shorter, and a number says nothing to the person
  who reads it in a configuration's `acknowledge` block a year later.
- **The catalogue in `atomos-output`**, beside the line that says a warning:
  `atomos-config`, which raises most of them, depends on no crate of ours.
- **Acknowledging anything**: a configuration that once acknowledged
  `archive-not-asked` would never again be told that its image lacks a year
  of security updates.

## What checks it

The catalogue's tests, the configuration's coherence tests of every refused
acknowledgement, and the `docs` stage's three-way check of entries, pages and
the code that raises them.
