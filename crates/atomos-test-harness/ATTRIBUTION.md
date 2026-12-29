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
in, restructured and held to atomos's rules, as roadmap M3.224 asks
(the owner's one way to read options, D-20261223-0659-4). libtest-mimic is
named here as the origin only; the code is atomos's own, held to atomos's
whole standard, and compatible with nothing upstream. Upstream is watched:
the CI driver (`cargo xtask __adopted`) fails the `deps` stage where an
advisory names the version followed, and a newer libtest-mimic release that
changes a file named below is a work item. The crate's origin is
declared in its manifest's `[package.metadata.atomos.origin]`, the upstream
files it follows are hashed in `ci/adopted/libtest-mimic.sha256` and its
units listed in `ci/adopted/libtest-mimic.units`, and stage 1's conformance
rule C-ORIGIN-1 holds the three equal.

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

Its author, as its manifest names him: Lukas Kalbertodt. atomos's changes
are licensed Apache-2.0. Every adopted source file says in the first
paragraph of its documentation which files of libtest-mimic it follows and
that atomos changed it.

## What atomos changed

The crate keeps libtest-mimic's model -- a test program's tests handed to
the harness as `Trial`s, run as libtest runs them and said in libtest's
words, a `Conclusion` the program exits by -- and changes what follows.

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
- **What is left out of the files it follows** (`src/lib.rs`, `src/args.rs`):
  `Trial::bench`, `Measurement` and the benchmark mode, a test's kind
  (`Trial::with_kind`), `Trial::ignorable_test` and `Completion`, the JSON
  format and the log file, `Arguments::from_iter` and `from_args`, and
  clap. Nothing of atomos makes a benchmark, a kind or a test ignored at
  its run, no member reads JSON or a log file of a run (the CI's one
  reader of test logs, `atomos-ci`'s `verdict::log`, reads libtest's
  pretty lines), and the command line is read by `atomos-arguments`
  alone (D-20261223-0659-4).

## Changes taken

None.

## Upstream tests

Every `#[test]` of libtest-mimic 0.8.2 -- 39 in 7 files: one in
`src/args.rs`, the others in `tests/` -- is ported to this crate's tests
or named here with why it does not apply (§5d rule 47, learned from
calloop). The ports are unit tests of the crate, `src/tests.rs` and
`src/arguments.rs`'s, since they read a run's report from the run's own
writer, which the crate does not make public; `tests/program.rs` starts a
test program on the harness as cargo and the CI start one. Upstream's
`tests/common/mod.rs` holds the helpers its tests stand on, whose place
`src/tests.rs`'s `asked`, `ran` and `counted` take, reading the report from
the run's own writer where upstream wrote a log file. Its example
programs, `examples/simple.rs` and `examples/tidy.rs`, are no tests: a
target's `main` on the harness is shown by this crate's root example and
`tests/program.rs`.

- `libtest-mimic:src/args.rs` `verify_cli` -> `src/arguments.rs` `the_tree_holds_the_model_s_rules` -- clap's check of its command's definition becomes `atomos-arguments`' check of the model's tree
- `libtest-mimic:tests/all_passing.rs` `normal` -> `src/tests.rs` `a_mixed_run_is_said_as_libtest_says_it` -- its passing tests' lines are held within the mixed run's; its two tests ignored at their run are not taken, as nothing of atomos makes one (`Trial::ignorable_test`)
- `libtest-mimic:tests/all_passing.rs` `filter_one` -> `src/tests.rs` `the_filters_choose_the_tests_as_libtest_s_do` -- its case `foo`
- `libtest-mimic:tests/all_passing.rs` `filter_two` -> `src/tests.rs` `the_filters_choose_the_tests_as_libtest_s_do` -- its case `bar`
- `libtest-mimic:tests/all_passing.rs` `filter_exact` -> `src/tests.rs` `the_filters_choose_the_tests_as_libtest_s_do` -- its case `bar --exact`
- `libtest-mimic:tests/all_passing.rs` `filter_two_and_skip` -> `src/tests.rs` `the_filters_choose_the_tests_as_libtest_s_do` -- its case `--skip barro bar`
- `libtest-mimic:tests/all_passing.rs` `filter_runtime_ignored` -- not ported: chooses a test ignored at its run (`Trial::ignorable_test`), which the crate does not take, as nothing of atomos makes one
- `libtest-mimic:tests/all_passing.rs` `skip_nothing` -> `src/arguments.rs` `a_name_is_chosen_by_the_filters_and_left_by_the_skips` -- its case `--skip other`
- `libtest-mimic:tests/all_passing.rs` `skip_two` -> `src/arguments.rs` `a_name_is_chosen_by_the_filters_and_left_by_the_skips` -- its case `--skip a_te`
- `libtest-mimic:tests/all_passing.rs` `skip_exact` -> `src/arguments.rs` `a_name_is_chosen_by_the_filters_and_left_by_the_skips` -- its case `--exact --skip a_te`
- `libtest-mimic:tests/all_passing.rs` `terse_output` -> `src/tests.rs` `a_terse_run_says_a_character_a_test` -- on the mixed tests, without tests ignored at their run
- `libtest-mimic:tests/mixed_bag.rs` `normal` -> `src/tests.rs` `a_mixed_run_is_said_as_libtest_says_it` -- without its benchmarks and kinds, names unpadded as libtest writes them
- `libtest-mimic:tests/mixed_bag.rs` `test_mode` -- not ported: tests `--test`, which neither cargo test nor the CI hands a target of this harness, so the reader refuses it
- `libtest-mimic:tests/mixed_bag.rs` `bench_mode` -- not ported: tests `--bench` and benchmarks, which the crate does not take, as nothing of atomos makes one
- `libtest-mimic:tests/mixed_bag.rs` `list` -> `src/tests.rs` `a_list_names_the_tests_chosen_and_runs_none` -- its case `--list`, without kinds
- `libtest-mimic:tests/mixed_bag.rs` `list_ignored` -> `src/tests.rs` `a_list_names_the_tests_chosen_and_runs_none` -- its case `--list --ignored`
- `libtest-mimic:tests/mixed_bag.rs` `list_with_filter` -> `src/tests.rs` `a_list_names_the_tests_chosen_and_runs_none` -- its case of a list under a filter
- `libtest-mimic:tests/mixed_bag.rs` `list_with_filter_exact` -- not ported: names a test by its kind, `[apple] fox`, and the crate has no kinds, as nothing of atomos gives one
- `libtest-mimic:tests/mixed_bag.rs` `filter_c` -> `src/tests.rs` `the_filters_choose_the_tests_as_libtest_s_do` -- a part of a name chosen, there `o --skip dog`
- `libtest-mimic:tests/mixed_bag.rs` `filter_o_test` -> `src/tests.rs` `the_filters_choose_the_tests_as_libtest_s_do` -- without `--test`, which the crate does not take
- `libtest-mimic:tests/mixed_bag.rs` `filter_o_test_include_ignored` -> `src/tests.rs` `the_filters_choose_the_tests_as_libtest_s_do` -- its case `--include-ignored`, without `--test`
- `libtest-mimic:tests/mixed_bag.rs` `filter_o_test_ignored` -> `src/tests.rs` `the_filters_choose_the_tests_as_libtest_s_do` -- its case `--ignored`, without `--test`
- `libtest-mimic:tests/mixed_bag.rs` `normal_include_ignored` -> `src/tests.rs` `the_filters_choose_the_tests_as_libtest_s_do` -- its case `--include-ignored`
- `libtest-mimic:tests/mixed_bag.rs` `normal_ignored` -> `src/tests.rs` `the_filters_choose_the_tests_as_libtest_s_do` -- its case `--ignored`
- `libtest-mimic:tests/mixed_bag.rs` `lots_of_flags` -> `src/tests.rs` `the_filters_choose_the_tests_as_libtest_s_do` -- a filter and a skip together, there `o --skip dog`, without `--test`
- `libtest-mimic:tests/mixed_bag.rs` `terse_output` -> `src/tests.rs` `a_terse_run_says_a_character_a_test` -- under `--format terse` and `-q`
- `libtest-mimic:tests/mixed_bag.rs` `json_output` -- not ported: tests the JSON format, which the crate does not write; the CI's one reader of test logs reads libtest's pretty lines, and the reader refuses `--format json`
- `libtest-mimic:tests/json-output.json` -- not ported: the report `json_output` expects, of the JSON format the crate does not write
- `libtest-mimic:tests/panic.rs` `normal` -> `src/tests.rs` `a_test_that_panics_fails_and_the_others_run` -- a panic with a text, with a formatted text and with none
- `libtest-mimic:tests/threads.rs` `check_test_on_main_thread` -> `src/tests.rs` `the_main_thread_runs_every_test_where_it_must` -- by `Threads::Main`, where upstream's target set `test_threads` to 1
- `libtest-mimic:tests/threads.rs` `all_tests_run_on_single_thread` -> `src/tests.rs` `the_main_thread_runs_every_test_where_it_must` -- one thread asked
- `libtest-mimic:tests/threads.rs` `all_tests_run_on_two_threads` -> `src/tests.rs` `every_test_runs_once_whatever_the_threads` -- more tests than threads, the machine's count, and none asked
- `libtest-mimic:tests/threads.rs` `multi_threads_are_used` -> `src/tests.rs` `tests_run_at_once_on_the_threads_asked` -- a rendezvous of two tests in place of its four sleeps of a second, which CONTRIBUTING §5d rule 44 refuses
- `libtest-mimic:tests/real/` -- not ported: its 7 tests run on libtest's own harness, named as the others' are, so that libtest's report can be read by hand beside libtest-mimic's; no code of libtest-mimic is under test, and the lines libtest writes are the oracles of `src/tests.rs`
- `libtest-mimic` documentation examples: 2 -- both in `src/lib.rs`'s module documentation: the manifest's `[[test]]` table (TOML, no doc test) and the `main` of a target (a `no_run` doc test), which this crate's root example, a doc test that runs, and `tests/program.rs` show

## Names

- `libtest-mimic:src/args.rs` `Arguments::filter` -> `src/arguments.rs` `Arguments::filters` -- any number of filters, as libtest takes them
- `libtest-mimic:src/args.rs` `Arguments::skip` -> `src/arguments.rs` `Arguments::skipped`
- `libtest-mimic:src/args.rs` `Arguments::include_ignored` -> `src/arguments.rs` `Arguments::ignored` -- with `--ignored`, one value of three
- `libtest-mimic:src/args.rs` `Arguments::test_threads` -> `src/arguments.rs` `Arguments::threads`
- `libtest-mimic:src/args.rs` `FormatSetting` -> `src/arguments.rs` `Format`
- `libtest-mimic:src/lib.rs` `Arguments::is_filtered_out` -> `src/arguments.rs` `Arguments::chooses` -- said the other way round: whether the name is chosen
- `libtest-mimic:src/lib.rs` `Conclusion::num_filtered_out` -> `src/lib.rs` `Conclusion::filtered_out`
- `libtest-mimic:src/lib.rs` `Conclusion::num_passed` -> `src/lib.rs` `Conclusion::passed`
- `libtest-mimic:src/lib.rs` `Conclusion::num_failed` -> `src/lib.rs` `Conclusion::failed`
- `libtest-mimic:src/lib.rs` `Conclusion::num_ignored` -> `src/lib.rs` `Conclusion::ignored`
- `libtest-mimic:src/printer.rs` `Printer` -> `src/report.rs` `Report`
- `libtest-mimic:src/printer.rs` `Printer::print_title` -> `src/report.rs` `Report::title`
- `libtest-mimic:src/printer.rs` `Printer::print_test` -> `src/report.rs` `Report::started`
- `libtest-mimic:src/printer.rs` `Printer::print_single_outcome` -> `src/report.rs` `Report::ended`
- `libtest-mimic:src/printer.rs` `Printer::print_failures` -> `src/report.rs` `Report::failures`
- `libtest-mimic:src/printer.rs` `Printer::print_summary` -> `src/report.rs` `Report::summary`
- `libtest-mimic:src/printer.rs` `Printer::print_list` -> `src/report.rs` `Report::list`

## Not taken

None.

## Files

- `libtest-mimic:src/args.rs` -> `src/arguments.rs` -- `Arguments` as libtest's options declared in `atomos-arguments`' model and read by its reader in place of clap, the format a choice of two, the ignored tests one value of three, the thread count a `NonZeroUsize` with its variable, the filters a list, and what libtest refuses refused with the usage status 2, a thread count of 0 among it: atomos reads options one way, as glibc's `getopt_long` reads them (D-20261223-0659-4), colours by one policy, `NO_COLOR` (decision 0156), keeps what atomos calls (CONTRIBUTING §5d rule 47), and holds libtest's grammar, under which a thread count of 0, which hung libtest-mimic's pool, is no count; not-forwarded: waits for the owner
- `libtest-mimic:src/lib.rs` -> `src/lib.rs` -- `Trial`, `Failed`, `Conclusion` and `run` kept, the run's threads a `Threads` the target chooses in place of the `test_threads` field set before each run, `main` the target's `main` whole, `Arguments::of_process` saying the help, the version and a refusal, and benchmarks, kinds, tests ignored at their run and the log file left out: a target that needs the main thread says so by type (decision 0104), and nothing of atomos uses what is left out (CONTRIBUTING §5d rule 47)
- `libtest-mimic:src/lib.rs` -> `src/arguments.rs` -- `is_filtered_out` as `Arguments::chooses`, a filter's bytes matched against the name and said the other way round: a filter is the command line's, which `src/arguments.rs` reads, and its bytes are matched as libtest matches them
- `libtest-mimic:src/printer.rs` -> `src/report.rs` -- `Printer` as `Report`, libtest's words with each test's line said whole once the test has ended, names unpadded, colours by `atomos-output`'s look, written to the run's writer: the CI's one reader of test logs (`atomos-ci`'s `verdict::log`) read the padding as part of the name, the harness holds no test's output back, and one colour policy serves every program (decision 0156)
- own -> `src/tests.rs` -- the run's cases, upstream's `tests/` written anew as `## Upstream tests` lists
