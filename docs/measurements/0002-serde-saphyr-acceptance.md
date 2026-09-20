# 0002 — serde-saphyr against the schema 2 design

**Date:** 2026-09-20
**Question:** Master prompt task 4.3 — does `serde-saphyr` read the schema 2
design completely, typed, and with usable error messages including source
locations?
**Answer:** Yes, on all five criteria. `noyalib` is not needed.

---

## Why this had to be measured

`serde_yaml` is archived and `serde_yml` was abandoned, so the obvious choice is
gone and the replacement is load-bearing: §6 makes error messages a product
feature, and the file, line and column have to survive from the parser all the
way to the module that consumes the value. A library that parses into a generic
`Value` and hands back "invalid type" loses exactly that, and it loses it
silently.

## What was measured

`serde-saphyr` 1.3.0 against the **full** target schema from
[`docs/schema/README.md`](../schema/README.md) — 76 lines covering every block:
nested maps, lists of structs, enums, a map of module parameters, and leaves
three levels deep. Not the implemented slice; the whole design, so that a gap
would be found before it was built on.

The types were declared the way the real crate declares them: typed all the way
down with no generic `Value` anywhere, `deny_unknown_fields` on every struct,
and `Spanned<T>` on the leaves whose validation has to name a line.

| Environment | |
| --- | --- |
| `serde-saphyr` | 1.3.0 |
| rustc | 1.98.1 |
| Adoption | 7,111,644 downloads, last released 2026-09-16 |
| C in the dependency graph | none — zero `-sys` crates |

## Results

| # | Criterion | Result |
| --- | --- | --- |
| 1 | Full typed parse of the target schema | **pass** |
| 2 | Unknown field rejected, with a location | **pass** |
| 3 | Wrong type rejected, with a location | **pass** |
| 4 | Unknown enum value rejected, with the alternatives | **pass** |
| 5 | Leaf spans survive deep nesting | **pass** |

### 1. Full typed parse

Parsed into the complete type tree. `name` reported at line 2;
`storage.pools[0].disks` at line 24; `web_apps[0].framework` deserialised into
the enum; `reachable_from` into a list of spanned strings.

### 2, 3, 4. Errors name the place and the alternatives

```
unknown field   -> line 8 column 3:  unknown field `keyboardd`,
                                     expected one of hostname, timezone, keyboard, locale
wrong type      -> line 24 column 14: invalid u32
unknown variant -> line 38 column 11: unknown variant `gateway`,
                                      expected one of participant, provider
```

Each also renders a source snippet with a caret under the offending token. Two
of these do more than report a position: they list what would have been
accepted, which turns "wrong" into "here is the set you meant to pick from".

### 5. Spans survive nesting

`storage.pools[0].subvolumes[1].mount` reported line 30 — four levels down,
through two lists. This is the property §6 depends on and the one most likely to
be missing, because it costs a library nothing to drop.

## A finding from running it

The test produced a schema design error that would otherwise have shipped.
`#[serde(rename_all = "snake_case")]` derives the YAML spelling from the Rust
identifier, which turns `SvelteKit` into **`svelte_kit`** and `NextJs` into
**`next_js`**. Nobody writes those. The framework names are proper nouns with
their own spelling.

Every enum whose values are names rather than words therefore carries explicit
per-variant renames. The rule is now in the schema documentation: **a derived
spelling is only acceptable where the value really is an English word**
(`participant`, `provider`, `installation`), and a name keeps its own spelling.

This is the kind of thing that is cheap to fix now and expensive later: the
schema is a published interface, and `svelte_kit` would have been in every
example file before anyone thought about it.

## Reproducing

Extract the largest YAML block from `docs/schema/README.md`, declare the type
tree described above, and run the five cases. The probe was written for this
measurement and is not part of the repository — it is roughly 180 lines of type
declarations plus five `from_str` calls.

## Conclusion

`serde-saphyr` is accepted. It clears §4 on maintenance and adoption, carries no
C, parses the design in full without a generic value detour, and its errors are
good enough that the §6 contract is mostly a matter of not throwing away what it
already provides.

The fallback named in the master prompt, `noyalib`, is not needed and is not
evaluated.
