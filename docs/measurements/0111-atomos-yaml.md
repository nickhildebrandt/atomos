# 0111 — atomos-yaml against serde-saphyr

**Date:** 2026-12-20
**Question:** Decision 0126 replaces `serde-saphyr` 1.3.0 and
`granit-parser` 1.3.0 with atomos's own reader. Which constructs of YAML
do atomos's files use; does `atomos-yaml` read every configuration of the
repository as `serde-saphyr` did; and is it at least as fast?
**Answer:** **The files use a small part of YAML, `atomos-yaml` reads them
alike, and 4.2 to 4.4 times as fast.** No configuration uses an anchor,
an alias, a tag, a directive, a second document or a folded scalar; every
configuration that both read, both read to the same value; and typed into
JSON values the corpus reads at 122 MB/s against 27-29 MB/s.
`atomos-yaml` refuses what YAML 1.1 reads differently from YAML 1.2, which
`serde-saphyr` took.

---

## Input and hardware

- This host: AMD Ryzen 7 PRO 8700G, 16 threads, Linux
  6.12.121+deb13-amd64, rustc 1.100.1, release profile, a load average of
  about 8 from other work during the runs.
- The corpus: every tracked `*.yaml` and `*.yml` file of the repository
  outside `fuzz/`, and every fenced `yaml` block of its Markdown files --
  the examples, the reference configuration, the documentation's
  listings, the manual's terminology and front matter, the command line's
  test projects.

## Method

1. **Census.** Each file and listing parsed by `granit-parser`'s events;
   counted per construct: anchors, aliases, tags, directives, document
   markers, folded and literal scalars, plain and quoted scalars over
   several lines, flow collections, nesting depth.
2. **Probe of `serde-saphyr`.** Typed reads of `bool`, `u16` and `String`
   fields from YAML 1.1's spellings, and the places its `Spanned` reports.
3. **Differential.** Each document read by `serde-saphyr` and by
   `atomos-yaml` into `serde_json::Value`, the two compared; the readings
   of the former frozen as `crates/atomos-yaml/tests/fixtures/corpus/`,
   which `tests/corpus.rs` holds the reader to.
4. **Speed.** The documents both read, 200 rounds, three runs: each
   reader into `serde_json::Value`, and `atomos_yaml::events::read`
   alone; then the largest configuration 500 times, and a generated list
   of 20,000 tables (`name`, `port`, a list in brackets) three times.

## Results

### What the files use

| Construct | Files and listings |
| --- | --- |
| Anchors, aliases, tags, directives, a second document | none in a configuration; the manual's style guide shows a front matter between `---` lines, and the fuzz corpus holds them all |
| Folded scalars `>` | none |
| A plain scalar over several lines | the fuzz corpus alone |
| Literal blocks `\|` | 21 files (SSH signatures) |
| Lists and tables in brackets | common |
| `on` as a key | 11 |
| Deepest nesting | 6 |

### What `serde-saphyr` 1.3.0 read

| Field | Took |
| --- | --- |
| `bool` | `true`, `false`, and `yes`, `on`, `True` |
| `u16` | `0x10`, `0o17`, `1_000`, `+5`; refused `007` |
| `String` | any plain scalar |

`atomos-yaml` refuses each of YAML 1.1's spellings where a truth value or
a number goes, naming it.

### The differential

| Corpus | Read alike | Refused by both | Read otherwise |
| --- | --- | --- | --- |
| The 137 tracked YAML files outside `fuzz/`, frozen in `crates/atomos-yaml/tests/fixtures/corpus/` | 137 | 0 | 0 |
| The same files and the 141 YAML listings of the Markdown pages, 278 documents | 272 | 6 | 0 |

The six both refuse are five templates, YAML only once rendered (`{{ … }}`
where a value goes), and the manual's style guide's example of a page's
front matter, between its `---` lines.

Counted again on 2026-12-20 on develop `dcac38f1`, after Q-525 (a word
YAML 1.1 or 1.2 types otherwise refused where a value of any kind goes):

| Corpus | Read as any value | Refused by Q-525 | Refused otherwise |
| --- | --- | --- | --- |
| The 141 tracked YAML files outside `fuzz/`, frozen again | 140, each as `serde-saphyr` read it | 1 | 0 |
| Those files and every YAML listing of the Markdown pages, 338 documents | 327 | 1 | 10 |

The one Q-525 refuses is the schema reference's `created: 2026-12-16`, a
date to YAML 1.1: read into the project's own types, where `created` is a
field of text, it reads as before; read as a value of any kind, it is
refused, and the frozen differential lists it as refused by design. The ten
refused otherwise are refused by construct, as before: templates and front
matter.

### Speed

| Input | `serde-saphyr` | `atomos-yaml` | Ratio |
| --- | --- | --- | --- |
| 272 documents, 198,373 bytes, typed into JSON values | 27.4, 29.1, 27.7 MB/s | 121.4, 122.5, 122.3 MB/s | 4.44, 4.21, 4.42 |
| The same, events alone | -- | 217.3, 195.9, 215.6 MB/s | -- |
| The largest configuration, 22,636 bytes | 343 µs | 101 µs | 3.4 |
| 20,000 tables, 1,137,787 bytes | 120.9 ms | 29.2 ms | 4.1 |

## Notes

- The speed comes from reading bytes once by recursive descent, scalars
  borrowed from the text where nothing is escaped, line and column
  counted only for the places a type asks for or a refusal names, and no
  YAML 1.1 resolution.
- The differential's readings are frozen: `serde-saphyr` left both lock
  files with this change, and a configuration changed after it is held to
  `atomos-yaml` alone. The test fails where fewer than nine in ten of the
  frozen files are still as they were, so that it cannot decay unnoticed.
