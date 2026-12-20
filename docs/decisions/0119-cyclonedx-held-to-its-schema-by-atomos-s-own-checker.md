# 0119 -- CycloneDX held to its schema by atomos's own checker

**Date:** 2026-12-20 · **Status:** accepted (the owner, 2026-12-20: "only
for checking CycloneDX, done"; no Python, not even as a test oracle) ·
**Amends:** [0046](0046-cyclonedx-only.md)'s dependency · **Paragraphs:**
§4, §5, §7

## Context

Every bill of materials a build writes is held to CycloneDX's own JSON
schema ([decision 0046](0046-cyclonedx-only.md), CONTRIBUTING §7). The
`jsonschema` crate did that: a general validator of every draft, which
brought 25 crates of its own to the Linux build (30 in the lock) and 16.7
CPU-seconds of a clean debug build, for one test, with a single maintainer
and 0.64 to 0.66 within weeks (the dependency tables of 2026-12-20).
Debian's `python3-jsonschema` as an oracle was weighed and ruled out by the
owner: no Python, not even in the tests.

## Decision

**`atomos-cyclonedx`, a crate whose only job is checking a CycloneDX
bill of materials.** It is only ever a development dependency.

1. **The schema** moves from `atomos-engine`'s test fixtures into the
   crate's `data/`: the `schema/` directory of CycloneDX's specification at
   the tag `1.7.2`, its four files unchanged, held by a test to the hashes
   in `data/SHA256SUMS`.
2. **The keywords are exactly the ones those four files use**, with JSON
   Schema draft 7's meaning: `$schema`, `$id`, `$ref`, `definitions`,
   `type`, `enum`, `const`, `properties`, `additionalProperties`,
   `required`, `items`, `minItems`, `uniqueItems`, `minLength`,
   `maxLength`, `pattern`, `minimum`, `maximum`, `format`, `allOf`,
   `anyOf`, `oneOf`, `not`, `if`, `then`, `else`, and the annotations
   `$comment`, `title`, `description`, `default`, `examples`, `deprecated`
   and CycloneDX's `meta:enum`. **Any other keyword is refused** where it
   stands, unreferenced definitions included: draft 7 passes over a word it
   does not know, and a newer schema that used one would then be held to
   less than it says. `$ref` replaces its siblings, as draft 7 has it --
   three of CycloneDX's `$ref`s carry a `type` beside them.
3. **Formats assert**, as the test had them asserted: RFC 3339's
   `date-time` (its leap second at 23:59:60 UTC alone) and `date`, RFC
   3986's `uri`, RFC 3987's `iri-reference` and RFC 6531's `idn-email`
   within RFC 5321's lengths.
4. **Patterns are ECMA-262's**, read in Unicode mode, to the letter where
   other dialects differ (`.` takes no line terminator, `\s` holds U+FEFF),
   and matched by a Pike machine over a Thompson automaton: no backtracking,
   time in proportion to the string times the pattern. Syntax the reader
   does not hold -- back-references, lookarounds, lazy quantifiers -- is
   refused by name.
5. **No check runs for ever.** Schemas that apply each other in place
   (`$ref`, the combinations, `if`) round in a circle are refused when the
   schema is read, and so is such a chain longer than 32; a check takes at
   most ten million steps and says so where it would take more (a schema
   can make the work grow with the power of a document's depth). A step is
   a node visited, a comparison of two values, a byte of a string read, or
   a place a pattern's machine reaches, whose places are made once for the
   whole check; `uniqueItems` sorts the items rather than comparing each
   with each, so its work grows as n log n; and inside `anyOf`, `oneOf`,
   `not` and `if` a schema is checked only to its first violation, which is
   not said. A check may take a thousand steps for each value of the
   document, and at least ten million: CycloneDX's schema takes under
   forty for each value (twenty thousand components: 10.3 million steps
   for 280,007 values, 0.28 s built for release), and a check that spends
   its budget whole runs at some forty million steps a second -- a quarter
   of a second at the least budget, about seven seconds for those twenty
   thousand components.
6. **Independence comes from CycloneDX's own verdicts**, not from a second
   implementation: the specification's test resources for 1.7 at the tag
   `1.7.2` -- 61 documents it calls valid and 29 it calls invalid, each
   checked against its Git object when it was taken and pinned by its hash
   in `tests/fixtures/examples/SHA256SUMS` -- are each held to their
   verdict.

## Measured against the crate it replaces

Before `jsonschema` was taken out, both checked the same 18,090 documents:
the 90 examples and 200 mutants of each, one to three random edits apiece
(a member removed, an unexpected one added, a value replaced from a pool of
right and wrong dates, addresses, identifiers, hashes and types). They
agreed on 18,047. Every one of the 43 others is the same defect of
`jsonschema` 0.64.1: its `idn-email` takes any string -- `x`, `a b`,
`../rel` -- so a contact's address that is none passed it, and passes this
checker no more. `jsonschema` took 0.016 s for all of them, this checker
0.18 s (release builds): about 10 microseconds a document, which no test
notices. The run, its input, its raw numbers and its harness are
[measurement 0112](../measurements/0112-the-cyclonedx-checker-against-jsonschema.md).

## Consequences

- `jsonschema` and the 25 crates it alone brought leave the Linux build;
  `regex`, `fancy-regex`, `referencing`, `fluent-uri`, `email_address` and
  the rest with it.
- `atomos-engine`'s test reads the schema through `atomos_cyclonedx::published`
  and holds every bill a build writes to it, a bare one and a broken one.
- A newer CycloneDX replaces the four files, their sums, `VERSION` and the
  examples together; a keyword it adds is refused until the checker holds
  it, which is the point.
- `read_json_schema`, a fuzz target, feeds the reader any schema and holds
  a document to the published schema: neither may panic or run for ever.

## What dropping it would cost

Taking a general validator back: 25 crates for one test, and a checker
that held `idn-email` to nothing.
