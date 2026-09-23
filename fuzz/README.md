# Fuzz targets

One target per surface that takes input from outside the project. Today that
is one surface: the configuration file.

They are a cargo project of their own rather than workspace members, because
AFL builds its targets with instrumentation the rest of the tree must not
inherit.

## Running

```sh
cargo install cargo-afl                       # once
cargo afl build --manifest-path fuzz/Cargo.toml
cargo afl fuzz -i fuzz/corpus/parse_config -o fuzz/out/parse_config \
    fuzz/target/debug/parse_config
```

`ci/run-all.sh fuzz --tier merge` does a 30-second smoke run of the same thing.
That is not a fuzzing campaign and is not meant to be: it proves the target
still builds and still runs. The long, coverage-guided runs happen on a
schedule, and anything they find becomes a corpus entry and a unit test.

## Reproducing a crash

Every target also compiles without AFL, reading one input from stdin:

```sh
cargo run --manifest-path fuzz/Cargo.toml --bin parse_config < fuzz/out/parse_config/crashes/id:000000,...
```

That is the form to use under a debugger, and it is why the fuzz stage can
check that the targets still compile on a machine that has no fuzzer installed.

## The corpus is committed

A corpus that starts empty on every run never gets deep: AFL spends its first
minutes rediscovering that the file begins with `schema:`. The seeds under
`corpus/` are the shapes worth starting from — a full example, a minimal one,
the empty file, and one file per area that reaches a different part of the
model.

Every seed is run through its target before the smoke run. A seed that already
crashes would make the run fail for a reason that has nothing to do with the
commit under test, and the stage would report the wrong thing.
