# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| serde-saphyr | crates.io | 1.3.0 | - | MIT OR Apache-2.0 |
| granit-parser | crates.io | 1.3.0 | - | MIT OR Apache-2.0 |

This crate, atomos's own YAML reader (decision 0126), takes the place of
the two readers atomos read its YAML with until 2026-12-20: **serde-saphyr**
1.3.0 (repository <https://github.com/bourumir-wyngs/serde-saphyr>), which
read a text into typed values through serde, and **granit-parser** 1.3.0
(repository <https://github.com/bourumir-wyngs/granit-parser>), the parser
under it, whose events the configuration editor and the template placed
values by.

What it takes from them is behaviour, read and measured, not code; no line
of either is translated:

- serde-saphyr's readings: every YAML file of the repository, as its text
  is frozen in `tests/fixtures/corpus/readings.json`, is read by this crate
  to the value serde-saphyr 1.3.0 read it to, or refused by design, held by
  the differential test `tests/corpus.rs` against the readings frozen
  beside the texts. Its YAML 1.1
  habits under a 1.2 name -- `yes`, `on` and `True` as true, `0x10` and
  `1_000` as numbers, probed on 2026-12-20 -- are what this crate refuses
  where a truth value or a number goes, not what it follows.
- granit-parser's events: the census of measurement 0111, which chose the
  subset of YAML 1.2 this crate reads, parsed every file and listing of
  the repository by granit-parser's events; the crate's own events, with
  the bytes each covers, take their place for the editor and the template.

The grammar is YAML 1.2.2's, cut to that subset; the parser, its spellings,
its bounds and its messages are atomos's own.

## Licence

This crate is Apache-2.0, as atomos's own crates are. It holds no code of
serde-saphyr's or granit-parser's, so their licences bind none of it; they
are named here for what was learned from them. The frozen readings are the
output of serde-saphyr run over atomos's own files.
