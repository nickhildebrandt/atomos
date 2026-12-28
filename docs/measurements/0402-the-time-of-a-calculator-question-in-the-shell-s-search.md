# 0402 -- The time of a Calculator question in the shell's search

**Date:** 2026-12-25
**Question:** Does the Calculator's search provider answer within the
tier of answers research central-search §4.2 sets for the shell's search,
30 ms a query, when each question is evaluated by the confined answers
helper (`atomos-calculator-answers`, roadmap M22.52) over its inherited
channel, the Calculator's side waiting from the question sent to the
answer read?
**Answer:** **Yes, by more than two orders of magnitude.** A question of
the running helper took 38 to 53 µs at the median, 60 to 93 µs at the
95th percentile and at most 205 µs over 840 questions in two runs; the
helper's start with its first question took 2.0 and 2.6 ms. A question the
engine refuses for its resources (`2^1000000`) is answered as fast as a
sum: the search's limits (`Limits::search()`) refuse it before any work.
**Consequence:** the helper is kept warm (started with the first question
and kept while the Calculator runs), so a query costs the channel's round
trip and the evaluation; even a cold start fits the tier fifteen times
over, so no further warming is needed. The provider's own wait,
`search_provider::WAIT`, 250 ms, stays far above what a question takes
and far below the shell's deadline of a second (decision 0262 point 6).

## Setup

- **The tree:** the appproviders block on develop 901ef8a542 (its staged
  tree `335108d07e`), the helper and the trial as staged.
- **The host:** build VM `atomos-build19`, AMD EPYC 9V45 (64 vCPUs given),
  252 GiB, Linux 6.12.122+deb13-cloud-amd64; load per core 0.36 to 0.48
  over both runs. The host is named, not described further: the figures
  are four orders of magnitude inside the tier, where a shared host's
  steal does not decide the answer.
- **The trial:** `the_time_of_a_question_measured` in
  `crates/atomos-calculator-answers/tests/confined.rs` (ignored: a
  measurement, not a check). The test binary, linked under the helper's
  name, is started by the Calculator's own `Answerer`
  (`atomos_calculator_model::answers::answerer`), confined as the helper
  confines itself (seccomp list, Landlock with no rule, limits); the
  reference questions -- `2+2`, `1 inch in cm`, `sqrt(2)*sin(30)`, `1/4`
  with the radix `,`, `42`, `2+`, `2^1000000` -- are asked 60 rounds, then
  each 60 times alone.
- **The command line** (each run):

  ```sh
  vm-run.sh <worktree> -- nice -n 19 cargo test --locked --release \
    -p atomos-calculator-answers --test confined -- --ignored \
    the_time_of_a_question_measured
  ```

## Raw numbers

| Run | Start and first question | Questions | p50 | p95 | p99 | Most |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 (20:10) | 2.017 ms | 420 | 38.2 µs | 59.7 µs | 68.9 µs | 149.6 µs |
| 2 (20:11) | 2.581 ms | 420 | 52.5 µs | 93.2 µs | 125.3 µs | 204.8 µs |

Each question alone, 60 times (p50 / most):

| Question | Run 1 | Run 2 |
| --- | --- | --- |
| `2+2` | 37.7 / 40.7 µs | 55.9 / 76.7 µs |
| `1 inch in cm` | 39.9 / 76.2 µs | 61.2 / 80.8 µs |
| `sqrt(2)*sin(30)` | 58.1 / 66.2 µs | 90.0 / 142.0 µs |
| `1/4` (radix `,`) | 37.7 / 63.9 µs | 58.4 / 89.0 µs |
| `42` (echo) | 36.8 / 39.9 µs | 58.5 / 148.9 µs |
| `2+` (invalid) | 32.0 / 46.3 µs | 48.1 / 104.9 µs |
| `2^1000000` (resource limit) | 32.8 / 35.5 µs | 52.1 / 138.8 µs |

## What is not measured

- The D-Bus hop between the shell and the Calculator, and the
  Calculator's main-context dispatch around `gio::spawn_blocking`: the
  shell's own measurement of a provider's answer belongs to its search
  (M22.52's machine claim checks the answers there, not their time).
- A question whose numbers grow the heap past the trace's: its time is
  the engine's under `Limits::search()`, which bound its work at 30 ms
  of the answering thread's own processor time (`answers::BUDGET`, of the
  clock until 2026-12-28); its time on the clock is bounded by the
  provider's wait.
