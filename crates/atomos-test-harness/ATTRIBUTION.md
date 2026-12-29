# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| libtest-mimic | crates.io | 0.8.2 | 0.8.2 | MIT OR Apache-2.0 |

This crate, the test harness of atomos's targets of `harness = false`, is
adopted code: **libtest-mimic** 0.8.2 by Lukas Kalbertodt (repository
<https://github.com/LukasKalbertodt/libtest-mimic>, commit
`8aca207b0e3c634d083315ee0f802c984bf51df2` as its `.cargo_vcs_info.json`
says, crates.io's `libtest-mimic-0.8.2.crate`, SHA-256
`14e6ba06f0ade6e504aff834d7c34298e5155c6baca353cc6a4aaff2f9fd7f33`), taken
in, restructured and held to atomos's rules, as roadmap M3.224 asked
(the owner's one way to read options, D-20261223-0659-4). libtest-mimic is
named here as the origin only; the code is atomos's own, held to atomos's
whole standard, and compatible with nothing upstream. Upstream is watched:
the CI driver (`cargo xtask adopted`) fails the `deps` stage where an
advisory names the version followed, and a newer libtest-mimic release that
changes a file named below is a dated work item. The crate's origin is
declared in its manifest's `[package.metadata.atomos.origin]`, the upstream
files it follows are hashed in `ci/adopted/libtest-mimic.sha256`, and stage
1's conformance rule C-ORIGIN-1 holds the three equal.

## Licence

libtest-mimic is licensed "MIT/Apache-2.0", either at the recipient's
option. atomos takes it under the **Apache License, Version 2.0**, atomos's
own licence (the text is in `LICENSES/Apache-2.0.txt`). The MIT notice, which
travels with every copy and substantial portion where the code is taken
under it, is this, word for word from `LICENSE-MIT` in that release:

    Copyright (c) 2016 Project Developers

    Permission is hereby granted, free of charge, to any
    person obtaining a copy of this software and associated
    documentation files (the "Software"), to deal in the
    Software without restriction, including without
    limitation the rights to use, copy, modify, merge,
    publish, distribute, sublicense, and/or sell copies of
    the Software, and to permit persons to whom the Software
    is furnished to do so, subject to the following
    conditions:

    The above copyright notice and this permission notice
    shall be included in all copies or substantial portions
    of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
    ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
    TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
    PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
    SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
    CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
    OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
    IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
    DEALINGS IN THE SOFTWARE.

## What is atomos's own

- **The command line by the one reader.** libtest-mimic read its words with
  clap and its default features -- `color` among them, which brought
  anstream's second colour policy into the lock against decision 0156. The
  words are declared once in `atomos-arguments`' model and read by its
  reader, glibc's `getopt_long` exactly (D-20261223-0659-4): libtest's names,
  `--test-threads` read from `RUST_TEST_THREADS` where it is not given, as
  libtest reads it, any number of filters, as libtest takes them, the
  options among the filters whatever `POSIXLY_CORRECT` says, as the model
  declares (`Order::PermuteAlways`, REQ-ARG-7's one exception), and what
  libtest refuses refused with GNU's report and the usage status 2 --
  `--ignored` with `--include-ignored`, a thread count of 0 (which hung
  libtest-mimic's pool, no thread ever taking a test) and a format it does
  not write. `--show-output` is taken, as libtest takes it, for what the
  harness always does; `--color` is refused whatever its value, the
  refusal naming `NO_COLOR`, the one colour policy's word (decision 0156).
- **Colours by the one policy.** `ok`, `FAILED` and `ignored` coloured by
  `atomos-output`'s look, where its one policy says so (`NO_COLOR`,
  `TERM=dumb`, a terminal), never by anstream's; the report written to
  standard output through the process's one display, `atomos_output::Output`,
  made at the harness's entry, which ends the program as every tool ends
  where its reader has gone.
- **libtest's lines.** A test's line is `test NAME ... ok`, said whole
  once the test has ended -- the harness holds no test's output back, as
  libtest's capture does, so a line the test writes comes before its own --
  its name unpadded, as libtest writes it: libtest-mimic padded every name to the
  longest, and the CI's one reader of test logs (`atomos-ci`'s
  `verdict::log`) read the padding as part of the name.
- **The main thread by type.** `Threads::Main` runs every test on the
  thread that runs them, whatever the command line asks, where the target
  needed to set libtest-mimic's `test_threads` field to 1 before each run;
  a worker thread a test took never holds the run up, the channel ending
  with the last worker.
- **Trimmed to what atomos calls** (§5d rule 47): no benchmarks, no kinds,
  no tests ignored at their run, no JSON format, no log file (`--logfile`
  refused) -- nothing of atomos used them -- no `-Z`, `--test` or
  `--bench`, which neither cargo test nor the CI hands a target of this
  harness, and no `-h`, `--help` being the one reader's name for the help.

## Upstream's tests

Each file of libtest-mimic's `tests/` at 0.8.2, with the test of this crate
that ports it or why it does not apply (§5d rule 47, learned from calloop).
Its documentation examples are four, all in `src/lib.rs`: the manifest's
`[[test]]` table and the `main` of a target, which this crate's root
example and `tests/program.rs` show; `Trial::test`'s and `Trial::bench`'s
fragments, the first shown by the root example, the second not taken.

- `tests/all_passing.rs` -> `src/tests.rs`,
  `the_filters_choose_the_tests_as_libtest_s_do` (`filter_one`,
  `filter_two`, `filter_exact`, `filter_two_and_skip`) and
  `a_list_names_the_tests_chosen_and_runs_none` (`list`); its tests ignored
  at their run (`ignorable_test`) not taken, as nothing of atomos makes one.
- `tests/mixed_bag.rs` -> `src/tests.rs`,
  `a_mixed_run_is_said_as_libtest_says_it` (`normal`),
  `the_filters_choose_the_tests_as_libtest_s_do` (`ignored`,
  `include_ignored`, `filter_*`), `a_list_names_the_tests_chosen_and_runs_none`
  (`list`, `list_ignored`) and `a_terse_run_says_a_character_a_test`
  (`terse_output`); its benchmarks, kinds and JSON not taken.
- `tests/panic.rs` -> `src/tests.rs`,
  `a_test_that_panics_fails_and_the_others_run`.
- `tests/threads.rs` -> `src/tests.rs`,
  `the_main_thread_runs_every_test_where_it_must`
  (`check_test_on_main_thread`, `all_tests_run_on_single_thread`),
  `every_test_runs_once_whatever_the_threads` (`all_tests_run_on_two_threads`)
  and `tests_run_at_once_on_the_threads_asked` (`multi_threads_are_used`, a
  rendezvous of two tests in place of its four sleeps of a second, which
  CONTRIBUTING §5d rule 44 refuses).
- `tests/common/mod.rs` -> the helpers of `src/tests.rs`, which read the
  report from the run's own writer where upstream wrote a log file.
- `tests/real/` -- libtest's own runner run on the same tests, for reading
  by hand; no code of the harness, its findings the oracles above.

## Files

- `libtest-mimic:src/args.rs` -> `src/arguments.rs` -- `Arguments` as libtest's options declared in `atomos-arguments`' model and read by its reader; the format a choice of two, the ignored tests one value of three, the thread count `NonZeroUsize` with its variable, the filters a list
- `libtest-mimic:src/lib.rs` -> `src/lib.rs` -- `Trial`, `Failed`, `Conclusion` and `run`; the run's threads a `Threads` the target chooses; `main`, the target's `main` whole, and `Arguments::of_process`, the help, the version and a refusal said
- `libtest-mimic:src/lib.rs` -> `src/arguments.rs` -- `is_filtered_out` as `Arguments::chooses`, a filter's bytes matched against the name
- `libtest-mimic:src/printer.rs` -> `src/report.rs` -- `Printer` as `Report`: libtest's words, names unpadded, colours by `atomos-output`'s look, written to the run's writer
- own -> `src/tests.rs` -- the run's cases, upstream's `tests/` written anew as above
