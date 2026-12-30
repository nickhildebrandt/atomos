# 0554 -- The first answer of the Calculator's answers helper under load

**Date:** 2026-12-30
**Question:** The Calculator's search front starts its answers helper
(`atomos-calculator-answers`) at the first question of a search and waited
250 ms for the answer from the moment the question came, the helper's
start in it (decision 0262 point 6; roadmap M22.52, M22.716). Is it the
start that eats that wait on a loaded machine; how long does a start take
at rest and under load, on the clock and in the helper's own work; and
what does a first question come to once the wait is counted from the
helper's word that it is ready instead?
**Answer:** **The start is a wait for a processor, not work.** The real
helper, as the image lays it, used 1.1 to 7.9 ms of its own processor time
from its start to its first answer in each of the 1,600 starts of eight
runs on two hosts (1.2 to 2.5 ms at the median), at the host's own load
and beside six busy loops a processor alike; on the clock the same starts
took 1.3 to 2.6 ms at the median at the host's own load and up to 1.09 s
beside six busy loops a processor. With the wait counted from the
question, 9 of 200 first questions a fresh answerer asked beside six busy
loops a processor had come back past 250 ms -- in each of the two runs
there, on either host -- and so would have been answered with nothing and
their helper ended; one start in 200 had not answered within the shell's
whole second. With the wait counted from the helper's word that it is
ready, and the Calculator's bounds as the block leaves them (250 ms to an
answer once the helper is ready, an answer shown within 750 ms of the
question: a start waited for 500 ms), the Calculator's side answered 599
of the 600 first questions of three runs, every one at the host's own
load and beside three busy loops a processor; the one not answered,
beside six (load 350 before the run, 424 after, on 64 processors), had
a start of 558 ms to its word, and its helper, kept, answered the next
question. A question of a running helper took 0.09 to 0.14 ms at the
median and at most 217 ms beside six busy loops a processor.
**Consequence:** the front counts a question's wait from the helper's
word that it is ready (`answer::READY`), never from its start, and never
ends a helper for its start: a question it was not ready for while an
answer could still be shown within what the front shows -- the shell's
second less one wait, which is left to the way back -- is not asked
(`Failure::Starting`), nor one that came with it, and the helper starts on
for the next (`answerer::Bounds`). A person who types `2 + 3` asks a
question at each key, so the helper the first key started is ready long
before the last; only an expression put in whole meets a first question,
and on a machine loaded as run H, one such in 200 is answered with
nothing. The 250 ms judge only a ready helper, whose
question is 0.1 to 0.2 ms of work and came back within 217 ms on the
clock at the heaviest load measured here; on a machine loaded past it, a
ready helper's answer can still outlast them, and the helper is then
ended as hung -- the one answer lost, and the next question's start no
longer counted against it.

## Setup

- **The tree:** block calculatoranswer on develop 0c4c1d0d9db, as staged
  on 2026-12-30 (the measurement's own code below; the helper and the
  Calculator's side as the block leaves them).
- **The hosts:** build VMs `atomos-build18` (runs A to E) and
  `atomos-build7` (runs F to H), each AMD EPYC (64 vCPUs given, Azure),
  Linux 6.12.122+deb13-cloud-amd64, shared with other lanes' gates: the
  load average before each run is said beside it below, the busy loops'
  own share counted in it for the runs under load (137 and 48 before the
  first run on each host, none added). The load added is
  `yes > /dev/null`, one, three or six a
  processor, started by the run's own script ten seconds before the
  measurement and ended after it, all under `nice -n 19` as the
  measurement itself (vm-run.sh runs everything so): the helper competes
  with them at equal weight, as a gate's tests compete with each other.
- **The trial:** `the_first_answer_of_a_helper_started_for_it_measured` in
  `crates/atomos-calculator-answers/tests/confined.rs` (ignored: a
  measurement, not a check), built in the release profile. In each of its
  200 rounds:
  - the program itself (`CARGO_BIN_EXE_atomos-calculator-answers`, the
    binary the image lays) is started by `launch::Helper::start` on a
    `SOCK_SEQPACKET` pair of the trial's own, its word that it is ready
    waited for (*started to its word*), `2+3` asked and its answer read
    (*started to its first answer*); then its processor time read by its
    parent (`ClockId::ProcessCpuTime`, *its processor time at its first
    answer*); then `1 inch in cm` asked of it (*its next question*);
  - a fresh `Answerer` of the same program is asked `2+3` within the
    front's bounds -- 250 ms once the helper can answer, an answer shown
    up to 750 ms after the question came (runs F to H, the bounds the
    block leaves; up to 1 s in runs A to E, before a wait was kept back
    for the way to the shell) -- and the time from the question to the
    answer is read (*a fresh answerer's first question*).
  The trial counts the first answers that came past 250 ms from the
  question, which a wait counted from the question would have lost, and
  the fresh answerer's questions that were not answered.
- **The command line**, inside one `vm-run.sh <worktree> -- bash -c ...`
  that starts and ends the busy loops around it:

  ```sh
  ATOMOS_ROUNDS=200 timeout 2400 cargo test --locked --release \
    -p atomos-calculator-answers --test confined -- --ignored \
    the_first_answer_of_a_helper_started_for_it_measured
  ```

## Raw numbers

Eight runs of 200 rounds, three scripts (the logs:
`~/tcc/offload-logs/calculatoranswer-check2.log`, `-check3.log` and
`-check5.log` of the lane). Times as least / p50 / p90 / p99 / the most.

| Run (UTC) | Load added | Load average before | Started to its word | Started to its first answer | Its processor time then |
| --- | --- | --- | --- | --- | --- |
| A 10:15 | none | 137 | 1.6 / 2.1 / 5.4 / 9.6 / 14.2 ms | 1.9 / 2.6 / 7.2 / 12.2 / 14.7 ms | 1.8 / 2.3 / 2.5 / 2.6 / 2.6 ms |
| B 10:15 | 1 a processor | 148 | 1.5 / 7.1 / 26 / 55 / 87 ms | 1.8 / 7.8 / 28 / 57 / 88 ms | 1.6 / 2.3 / 2.6 / 2.9 / 3.3 ms |
| C 10:16 | 3 a processor | 182 | 1.5 / 21 / 94 / 186 / 212 ms | 1.8 / 25 / 102 / 189 / 227 ms | 1.7 / 2.4 / 2.9 / 4.7 / 7.9 ms |
| D 10:26 | 3 a processor | 239 | 1.5 / 13 / 79 / 242 / 639 ms | 1.8 / 15 / 91 / 251 / 646 ms | 1.7 / 2.1 / 2.3 / 2.6 / 2.6 ms |
| E 10:27 | 6 a processor | 345 | 1.5 / 8.0 / 97 / 346 / 860 ms | 1.9 / 10 / 133 / 576 / 1,092 ms | 1.7 / 2.1 / 2.5 / 2.7 / 2.7 ms |
| F 11:05 | none | 48 | 0.95 / 1.1 / 1.4 / 1.6 / 2.7 ms | 1.2 / 1.3 / 1.7 / 2.6 / 6.0 ms | 1.1 / 1.2 / 1.6 / 1.7 / 1.8 ms |
| G 11:05 | 3 a processor | 79 | 1.4 / 11 / 61 / 170 / 208 ms | 1.7 / 14 / 70 / 173 / 221 ms | 1.6 / 2.5 / 2.7 / 2.8 / 2.9 ms |
| H 11:08 | 6 a processor | 350 | 1.4 / 11 / 117 / 426 / 558 ms | 1.7 / 13 / 138 / 453 / 563 ms | 1.6 / 2.4 / 2.7 / 2.8 / 3.7 ms |

| Run | Its next question | A fresh answerer's first question | Past 250 ms from the question (by hand / fresh answerer) | Past 1 s | Not answered within the front's bounds |
| --- | --- | --- | --- | --- | --- |
| A | 0.10 / 0.14 / 0.20 / 4.9 / 5.3 ms | 1.9 / 2.6 / 6.0 / 12 / 15 ms | 0 / -- | 0 | 0 of 200 |
| B | 0.10 / 0.13 / 0.24 / 6.2 / 6.6 ms | 1.8 / 9.8 / 26 / 68 / 72 ms | 0 / -- | 0 | 0 of 200 |
| C | 0.11 / 0.15 / 7.6 / 71 / 125 ms | 2.0 / 25 / 109 / 232 / 269 ms | 0 / at least 1 | 0 | 0 of 200 |
| D | 0.11 / 0.14 / 4.8 / 34 / 57 ms | 1.9 / 17 / 81 / 184 / 195 ms | 2 / 0 | 0 | 0 of 200 |
| E | 0.11 / 0.14 / 6.7 / 42 / 217 ms | 1.9 / 11 / 137 / 302 / 313 ms | 5 / 9 | 1 / 0 | 0 of 200 |
| F | 0.08 / 0.09 / 0.09 / 0.14 / 0.26 ms | 1.2 / 1.3 / 1.7 / 1.9 / 1.9 ms | 0 / 0 | 0 / 0 | 0 of 200 |
| G | 0.09 / 0.14 / 5.7 / 39 / 67 ms | 1.8 / 8.5 / 62 / 178 / 243 ms | 0 / 0 | 0 / 0 | 0 of 200 |
| H | 0.11 / 0.14 / 12 / 91 / 164 ms | 1.8 / 16 / 148 / 410 / 507 ms | 4 / 9 | 0 / 0 | 1 of 200 (`Starting`) |

Runs A to C counted only the starts by hand past 250 ms; the fresh
answerer's count was added for D and E. Run C's fresh answerer answered
one question at 269 ms, past the 250 ms a wait from the question allowed.
Runs A to E gave the fresh answerer an answer shown within 1 s, F to H
within 750 ms; the slowest answered question of H came at 507 ms, within
both. The load average after run H was 424.

**A first look, on the code before the block** (2026-12-30 09:52 UTC,
`atomos-build17`, its own load average 91 to 131, a scratch trial of the
same rounds, not kept): beside three busy loops a processor the start to
the first answer took 2.1 / 15 / 117 / 466 / 593 ms, the helper's
processor time then 1.9 / 2.4 / 2.6 / 2.8 / 2.8 ms, and 6 of 200 first
answers came past 250 ms from the question; the `Answerer` of that code,
given 30 s instead of the front's 250 ms so that every question was
answered, took up to 499 ms.

## What is not measured

- The window test's helper, the GTK-linked test binary under the helper's
  name: chancereds4 traced it SIGKILLed 164 to 339 ms after its `execve`
  beside three busy loops a processor (roadmap M22.716). Its start is the
  dynamic loader's work over GTK's libraries, which the image's helper
  does not link; the trial measures the image's helper.
- The Calculator's own start where the bus starts it for a search, which
  the shell's second counts too, and the D-Bus hop between the shell and
  the front: the front counts a question from when it came to it.
- A start that takes longer than what is shown for every question: run
  E's slowest start took 1.09 s, so a question that started a helper
  there would have been answered with nothing, the helper kept, and the
  next one answered by it -- as run H's one question was.
