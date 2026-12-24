# The base build's model

What `../make-fixtures.py` reads to freeze `../cold-base.tsv`, the oracle of
`tests/schedule.rs`'s base-build test. It is a study's model, kept here so that
the fixture can be made again and checked without anything outside the
repository:

- `basegraph.py` and `scenarios2.py`: the study basebuildplan's model of the
  base's build (2026-12-24), Python's standard library only, copied as the study
  ran them;
- `measured-v3.tsv`: its measured costs of the recipes, each with its source;
- `recipes.tsv`: debianexit's recipe list as the study read it, with only the
  columns the model reads (`layer`, `strand`, `debian_source`, `status`,
  `version`, `build_system`, `host_tools`, `build_deps`). The fixture made from
  it is the same to the byte as the one made from the whole list.

**Whose oracle.** The model's own simulation (`simulate` in `scenarios2.py`)
gives a running recipe's own token to a more urgent recipe, which no job server
does: a client of make, ninja or cargo keeps the one job it runs without a token
until it ends. `make-fixtures.py`'s `kept` is the same simulation with that one
change. It is this project's correction, not the study's, and the test holds
`atomos-graph` to it within 0.1 %. The study's own figures stay in the fixture
as a looser bound, and basebuildplan's report carries the corrected figures
with the reason (amended 2026-12-24). The test's second, independent check is
a brute-force schedule of small graphs (`tests/schedule.rs`).
