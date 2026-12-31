# Specification: jq

The requirements of `jq`, the command-line processor of JSON, adopted from
jaq 3.2.0 (roadmap M24.46; the owner, D-20261223-0305): a filter of the jq
language run on each JSON text read, its outputs written as JSON, its JSON
read and written by atomos-json (D-20261223-0309). Each guarantee jaq's
README gives -- a drop-in replacement for jq, no panic, memory safety, no
input or output a filter starts but reading the inputs -- is a requirement
here, and each of its sentences that states a guarantee, a goal or a
measurement is traced below to the test that holds it or listed as not
held. The reference is jq 1.7.1, Debian's, against which every case and
measurement was run, until jq 1.8's test suite is taken in; where atomos's
`jq` differs from it, the crate's `ATTRIBUTION.md` lists it. A test names the requirement it verifies in the
first line of its doc comment, as `Verifies: REQ-JQ-<n>`. A script that
reads what `jq` writes acts on it, so a misread or miswritten value is a
script acting on the wrong data, visibly in most cases: the integrity level
is major.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-JQ-1 | `jq` shall run its filter -- the first operand, `.` where there is none -- on each JSON text read in turn from the files its operands name, else from standard input, and write each output as JSON and a line feed, as jq 1.7.1 does where the crate's `ATTRIBUTION.md` lists no difference. | M24.46; D-20261223-0305 | in force | functional.correctness | major | test: scenario, partition |
| REQ-JQ-2 | When a run of `jq` ends, `jq` shall exit 0 where it succeeded, 2 where its command line or an input could not be read, its output could not be written or its run could not be started, 3 where its filter does not compile, 5 where the filter raised an error on the last input (an error on an earlier input is said on standard error and the run goes on with the next, as in jq 1.7.1), the status `halt_error` or `halt` names taken modulo 256, and under `--exit-status` 1 where the last output was `false` or `null` and 4 where there was none. | M24.46 | in force | functional.correctness | major | test: decision-table |
| REQ-JQ-3 | `jq` shall read its command line as atomos-arguments reads every program's, its two-word options `--arg`, `--argjson`, `--slurpfile` and `--rawfile` each taking the two whole words after it, and shall bind each such `$name`, `$ARGS` with the operands `--args` and `--jsonargs` take, and `$ENV`, as jq does. | D-20261223-0659-4; M24.46 | in force | functional.correctness | major | test: partition |
| REQ-JQ-4 | `jq` shall write each output in the style its options name -- indented by two spaces, by `--indent` spaces or a tab, or compact; a string as its text with `--raw-output`, `--join-output` or `--raw-output0`; every character beyond ASCII escaped with `--ascii-output`; each object's members sorted with `--sort-keys` -- and coloured by `JQ_COLORS`'s or jq's colours with `--color-output`, or where its output is a terminal and `NO_COLOR` is unset or empty, unless `--monochrome-output` is given. | M24.46 | in force | functional.correctness | major | test: partition, decision-table |
| REQ-JQ-5 | `jq` shall give back every number as it was read unless a filter computes with it -- an integer within 64 bits exactly, a number no such integer and no double holds as its text in jq's form of it, up to 4,096 bytes, compared and sorted by the value it is -- compute with a number that is no integer of 64 bits as the double nearest it, keep each object's members in the order read or made, and write a number JSON cannot hold as jq does: NaN as `null`, an infinity as the largest finite double of its sign. | M24.46; D-20261223-0309 | in force | functional.correctness | major | test: partition, boundary |
| REQ-JQ-6 | `jq` shall answer every command line, filter and input, of any bytes, with its outputs, its messages and an exit status, and shall never panic; only a filter whose own recursion or whose values exhaust the stack or the memory ends the process otherwise, as jaq's and jq's do. | M24.46 | in force | reliability.faultlessness | major | test: property, syntax |
| REQ-JQ-7 | The crate atomos-jq shall hold no `unsafe` code. | M24.46 | in force | security.integrity | major | inspection: `#![forbid(unsafe_code)]` at the library's and the program's roots |
| REQ-JQ-8 | A filter of `jq` shall start no input or output of its own but reading the inputs (`input`, `inputs`) and saying text on standard error (`debug`, `stderr`), the files `--slurpfile`, `--rawfile` and `--from-file` name being read before the filter runs and the input files as the filter reads its inputs. | M24.46 | in force | security.integrity | major | test: partition; inspection: the table of native filters names no other effect |
| REQ-JQ-9 | If an input nests arrays and objects more than 127 deep, then `jq` shall refuse it as an input it cannot read, with the status 2. | M24.46; D-20261223-0309 | in force | reliability.fault-tolerance | major | test: boundary |

## jaq's sentences, one by one

Each sentence of jaq 3.2.0's README (its crate's `README.md`, which
jaq-core 3.1.2's and jaq-std 3.0.4's repeat word for word) that states a
guarantee, a goal or a measurement, with what holds it in atomos. The tests
are in `crates/atomos-jq/src/command/mod.rs` unless another place is named.
What jaq does beyond its README stands on the code taken in and on jaq's
own tests, ported into the crate (`ATTRIBUTION.md`, Tests); jaq's online
manual is no source of this page.

- "A command-line program, `jaq`, that can be used as drop-in replacement
  for `jq`." Held, where `ATTRIBUTION.md` lists no difference, by
  REQ-JQ-1 and REQ-JQ-3: `upstream::the_language_s_paths_answer_as_jq_answers`
  and `upstream::the_library_s_and_the_values_paths_answer_as_jq_answers`
  (jq 1.7.1's answers), the tests of `command_line` and `styles`.
- "Compared to the `jq` API, `jaq-core` can be safely used in
  multi-threaded environments and supports arbitrary data types beyond
  JSON." Not held: atomos-jq offers the command alone (`run`, `compiles`,
  `on_a_thread`), not jaq-core's library, and its values are JSON's.
- "It has a few features not present in `jq`, such as support for the
  data formats YAML, CBOR, TOML, and XML." Not held, on purpose: `jq` reads
  and writes JSON alone, each other format being its own crate's (one
  crate per format).
- "jaq aims to provide a more correct and predictable implementation of
  jq, while preserving compatibility with jq in most cases." Held as
  REQ-JQ-1 states it: the 583 cases of jaq's own tests
  (`upstream::the_language_s_cases_of_jaq_core_hold`,
  `upstream::the_library_s_cases_of_jaq_std_hold`,
  `upstream::the_values_cases_of_jaq_json_hold`), jq 1.7.1's answers above,
  and every difference listed in `ATTRIBUTION.md`.
- "I created jaq originally because I was bothered by the long start-up
  time of jq 1.6, which amounts to about 50ms on my machine." and
  "Although the startup time has been vastly improved in jq 1.7, jaq is
  still faster than jq on many other benchmarks." Not held: a speed is
  judged on the hardware it names, by a budget of `ci/budgets.tsv` and a
  scenario of the bench; `jq` has neither yet, and no test of this crate
  measures time.
- The table "Evaluation results in milliseconds" and "jaq-3.0 is fastest
  on 20 benchmarks, whereas jq-1.8.1 is fastest on 5 benchmarks and
  gojq-0.12.18 is fastest on 6 benchmarks." Not held, for the same reason:
  jaq's `bench.sh` is not taken in.
- "jaq aims to have a simple and small implementation, in order to reduce
  the potential for bugs and to facilitate contributions." Not held: a
  goal no test can hold.
- "jaq should work on any system supported by Rust." Not held: atomos
  builds for its own machines alone.
- "It does not panic (except in cases of resource exhaustion, see
  below)." Held by REQ-JQ-6: `upstream::any_words_and_input_end_with_a_status_and_no_panic`
  (property), the fuzz targets `compile_jq_filter` and `read_json`, and
  `value::number`'s `the_order_of_numbers_about_the_last_exact_integer_is_total`
  (property: the order `sort` uses is total).
- "It does not corrupt memory, i.e. it is memory-safe." Held by REQ-JQ-7:
  `#![forbid(unsafe_code)]` at the library's and the program's roots.
- "It does not allow input data and jq filters to initiate I/O operations
  (except for reading files by jq filters before filter execution)." Held
  by REQ-JQ-8: `effects::debug_and_stderr_say_their_input_on_standard_error_alone`,
  `effects::a_filter_reads_no_module_file`, and
  `command_line::the_two_word_options_bind_their_variables` (the files of
  `--slurpfile` and `--rawfile` read before the filter runs).
- "jaq does not take countermeasures against any kind of resource
  exhaustion." Held otherwise, where atomos is stricter: an input nested
  past 127 is refused (REQ-JQ-9, the README's "Reading input data: `jaq
  -nr 'repeat("[")' | jaq`"), by
  `bounds::an_input_nested_past_the_reader_s_depth_is_refused`; a filter
  nested past 128 is refused (C-DEPTH-1), by
  `bounds::a_filter_nested_to_the_bound_runs_and_one_past_it_is_refused`;
  the run has a stack of its own, 32 MiB, by
  `bounds::a_run_gives_its_thread_s_status_and_a_thread_not_started_is_said`.
  Not held: "Writing output data: `jaq -nc 'nth(1000000; recurse([.]))'`"
  and "Running jq filters: `jaq -n 'def f: 1+f; f'`" end the process by the
  stack's overflow, as in jaq and jq (REQ-JQ-6 names the exception).
- "All issues in the security audits were addressed and several fuzzing
  targets for jaq were added at `jaq-core/fuzz`." Held in part: jaq-core
  3.1.2's code, which carries the audits' fixes, is taken in whole; its
  reader of filters is fuzzed by `compile_jq_filter`. Not held: jaq's
  targets that run a filter are not taken in, so no target of atomos fuzzes
  the interpreter.
- "Before that, jaq's JSON parser hifijson already disposed of a fuzzing
  target." Held otherwise: hifijson is not taken in; atomos-json, which
  reads every input, is fuzzed by `read_json`, its stream of texts and its
  styled writer included.
- "Finally, jaq disposes of a test suite of more than 500 tests." Held:
  all 583 cases of jaq's releases run through the command, by the three
  `upstream::the_..._hold` tests above.
