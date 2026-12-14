# 0082 -- No compatibility before 1.0

**Date:** 2026-12-14 · **Status:** accepted 2026-12-14, by the owner's voice
(Q-452), to be asked again at 1.0 · **Supersedes:** the automatic
translation of former spellings in Q-331 and Q-337 (the rulebook's "Former
spellings"), and the `atomos migrate` of the configuration-language audit's
migration plan · **Amends:** CONTRIBUTING §13a, the
[API standard](../api/standard.md#versioning-and-compatibility)'s
compatibility rules (binding from 1.0), roadmap M5.20 · **Paragraphs:**
§5c, §13a

## Context

atomos is 0.x and runs in no production before 1.0. Still, the build phase
kept paying for compatibility: former spellings of the configuration read,
warned of and translated (Q-331, Q-337), a migration command proposed to
rewrite projects, repairs of state that older images left on machines
proposed by reviewers, and an API diff against the last release. Each is
work for nobody, and each leaves code that a later round has to find and
remove (§5c). The owner stressed it as "very, very, very important": we can
always break everything.

## Decision

**Until 1.0, atomos keeps no compatibility of any kind with anything it was
before.**

- **No migration**: no `atomos migrate`, no step that rewrites a project,
  a vault, a settings file or a pool's state into a newer form.
- **No versioning** of schemas, the configuration language, APIs, formats
  or programs for compatibility's sake (§13a's "our files carry no
  version" stays; the API's compatibility rules bind from 1.0's release).
- **No former spellings**: a renamed or removed field, value or command is
  gone. A key the language does not have is refused at its line with a
  clear error naming it; nothing is translated and nothing warned of as
  former.
- **No repair of state left by older images**: a machine made by an
  earlier 0.x is installed again.
- **Reviews**: a finding of the kind "machines made before this fix are
  never repaired" or "existing projects break" is answered "not before
  1.0", and nothing is built for it.

Existing compatibility code is dead code by this decision and is removed
(§5c): the former-spelling readers and their warning, with the roadmap's
language block (M3.49).

**From 1.0 on** the owner is asked again; CONTRIBUTING §13a's reader's
contract and roadmap M16's migration framework are the starting point.

## Alternatives

- **Translate former spellings until 1.0, then remove them** (the audit's
  plan): every rename pays twice, for a reader nobody needs.
- **Compatibility from the first public release** (0.1 on): the releases
  before 1.0 are for trying atomos out; they carry no promise.

## Consequences

- A rename is one change, in the schema, the docs and the examples, with
  no second path beside it; the language can be redesigned freely (Q-331's
  redesign stays allowed, without translation).
- A user of a 0.x release rewrites their project and reinstalls their
  machines when atomos changes; the release notes say what changed.
- The readers' compatibility, the API diff and M16 start at 1.0 with
  nothing behind them, which keeps them simple.
