# 0524 -- The one store of deadlines: an indexed heap against the reactor's timing wheel

**Date:** 2026-12-29
**Question:** atomos-event-loop kept its timers in a binary heap whose
cancellation and re-arming were a pass over every timer (archreview-r88:
3,262 ns a periodic timer's firing beside 10,000 timers, calloop 86 ns),
and atomos-reactor kept each thread's connection deadlines in a
hierarchical timing wheel of millisecond ticks of its own. The
coordinator's ruling: one store, the heap or the wheel, chosen by
measurement at few and at many thousand timers, the other deleted. What do
insertion, cancellation, re-arming and firing cost each, and which keeps
the loop's contract -- a timer fired at its exact deadline, never early,
exactly once, in the order of deadline and then insertion (decision 0149)?
**Answer:** **An indexed heap of four children a node, exact to the
nanosecond, is the one store.** At 10,000 entries held it inserts in 11.6
ns, cancels in 16.8, re-arms in 28.6 and fires in 133 (run 2, the
quietest), where the heap as it was cancelled in 29,425 ns and re-armed in
19,611; a periodic timer's firing through the loop beside 10,000 others
takes 136 ns against archreview-r88's 3,262 (run 5; calloop's was 86 in
that review, on another VM and load, and is not measured here). The
reactor's wheel is faster still at a thousand entries and more -- 2.7 ns a
cancellation, 8.0 a re-arming and 18.8 a firing at 10,000 -- but it cannot
keep the
loop's contract: its millisecond tick hands a deadline out up to a
millisecond late and those of one millisecond together, and with 10
entries it woke 2.4 times for every entry it handed out, at slot
boundaries where nothing was due; each such wake is a dispatch of the
loop, a microsecond and three system calls (measurement 0137). A wheel
made exact needs more of every operation than the wheel measured here,
whose numbers are therefore its floor; the heap's distance to that floor
is 6 to 115 ns an operation at 10,000 entries, a tenth of one dispatch
at the most.
**Consequence:** `atomos_event_loop::Deadlines` (decision 0149 as amended
2026-12-29) holds the loop's timers and each reactor thread's connection
deadlines; `crates/atomos-reactor/src/wheel.rs` is deleted. Four
children a node rather than two: re-arming and cancelling -- what the
reactor does at every phase of a connection -- faster in every run and at
every size (by 4 to 45 %), inserting faster in all but run 5 at 100,000,
firing faster in the quietest run and slower in the loaded ones (by 14
to 31 % below 100,000 in run 5); its positions in one slab with the values faster than in
a slab of their own (run 3). A heap whose cancelled entries stay until
they reach its top -- no positions to keep -- fired faster at 1,000 and
10,000 entries but holds up to twice its entries and rebuilds itself
whole, a pass over every entry, when they outnumber the live ones; at
100,000 it fired slowest of all, with the widest spread.

## Hardware

Azure build VMs of the project, Debian 13, 64 threads each, shared with
the other lanes' builds -- no quiet machine was to be had on 2026-12-29 --
so every run states its load, the one-minute load average at its start
and end as `/proc/loadavg` gave it:

| Run | VM | One-minute load at the command's start, at its end (64 threads) | Rounds |
| --- | --- | --- | --- |
| 1 | atomos-build5 | 94.6, 138.4 | 11 |
| 2 | atomos-build7 | 35.0, 35.2 | 11 |
| 3 | atomos-build3 | 71.1, 28.5 | 21 |
| 4 | atomos-build10 | 226.6, 149.0 | 21 |
| 5 | atomos-build21 | 80.0, 70.2 | 21 |

Run 5's VM: AMD EPYC 9V45 (`lscpu`), L2 32 MiB (32 instances), L3 128 MiB
(4 instances), Linux 6.12.122+deb13-cloud-amd64, rustc 1.101.0. The others'
processors were not read. Every run built the workspace's release profile
(`opt-level = 3`, fat LTO, one codegen unit, `overflow-checks = true`) with
`.cargo/config.toml`'s `target-cpu=x86-64-v3`, as `cargo test --release`
does.

## Method

Each candidate runs the same rounds, the order of the candidates turned
by one each round, deadlines drawn by xorshift64 from a seed of the round
and size, uniform over the next minute (the reactor's longest phase), each
operation's batch timed by `Instant` and divided by its operations, at
least 100,000 operations of a kind a round. At a size `n` held:

- **insert:** `n` more inserted (`n` to `2n` held);
- **cancel:** those `n` cancelled in an order drawn (`2n` to `n`);
- **re-arm:** `n` entries drawn, each cancelled and inserted again at a
  deadline drawn -- a connection's deadline moved at its phase;
- **fire:** `n` more inserted untimed, then the time moved from the next
  time of work to the next until `n` were handed out (`2n` to `n`): for a
  heap its earliest deadline, taken out until nothing more is due; for the
  wheel `Wheel::next`, which may be a slot's boundary where nothing is
  due, and `advance`. "Wakes a fire" counts those times over the entries
  handed out.

The candidates: the store (`Deadlines`, four children a node, positions
and values in one slab); the same with two children; the same with four
children and the positions in a slab of their own (run 3 alone); a lazy
heap (the standard `BinaryHeap` of deadline, insertion and place, a
cancelled entry left until it reaches the top or the dead outnumber the
live by 64, then the heap rebuilt by `retain`); the reactor's wheel as it
was (`crates/atomos-reactor/src/wheel.rs` at develop 0028ffb7161, its
millisecond tick a deadline's nanoseconds rounded up); and the loop's heap
as it was (`TimerWheel` of `src/timer.rs` at 0028ffb7161, its token a
number), whose cancellation and re-arming at 10,000 ran fewer
operations, 20,000 a round, and which was not run at 100,000.

The comparison program was a test target of the worktree,
`crates/atomos-event-loop/tests/deadlines_comparison.rs`, never staged:
the wheel is deleted with this block. Its text is under [The comparison
program](#the-comparison-program) below; to run it again, lay it there,
and the wheel beside it as `tests/deadlines_comparison/wheel.rs` (`git
show 0028ffb7161:crates/atomos-reactor/src/wheel.rs`), and run the command
below with `--test deadlines_comparison`. Every run's log was kept
(`run1-kept.log` to `run5-kept.log`); they are not in the repository, as
each names the measuring account, and their SHA-256 are
`1ca75c1c79369e4bc12dc40ad54f48d6aa911d4481420dfb7134ac3663b4a580`,
`313aaeb561ca919dd04328a32c5d170985e0d4703f42cb7188b1d746155f18dc`,
`5dd9e14559a3b773c1473f2f2b9152994c231962f62b313e0e26f266ee8ffa2e`,
`909298fd4eb5a080f44fba8b3ff97633c4cf2ad77f735e923ed2835ff471d37c` and
`de6e6ac78f6cabfe75124478be2718e7c931b1736b0b2e2717af46c6c48d0c1f`. What
stays in the repository is the store's own measurement,
`crates/atomos-event-loop/tests/deadlines.rs`, the same four operations at
the same four sizes, and a periodic timer's firing through the loop --
archreview-r88's workload: `n` timers, each asked to fire again at once,
dispatched without a wait until at least 50,000 firings:

```text
cargo test --locked --release -p atomos-event-loop --test deadlines -- \
  --ignored --nocapture --test-threads 1
```

It ran on the build machine from the root of a checkout of the block's
tree.

Each figure below is the median of the rounds, the spread (the median
absolute deviation scaled by 1.4826, `atomos_statistics::Sample::spread`)
in parentheses, in nanoseconds an operation.

## Results

### Run 2 (the quietest: 35 on 64 threads at start and end), 11 rounds

The store's algorithm and layout, as a copy in the comparison program
(four children, one slab), beside the others:

| Held | Candidate | Insert | Cancel | Re-arm | Fire | Wakes a fire |
| --- | --- | --- | --- | --- | --- | --- |
| 10 | 4-ary indexed (the store) | 11.7 (0.8) | 13.2 (2.0) | 24.6 (0.9) | 35.3 (1.9) | 1.0 |
| 10 | 2-ary indexed | 15.3 (0.9) | 16.5 (2.1) | 30.9 (1.7) | 36.2 (0.7) | 1.0 |
| 10 | lazy heap | 17.6 (1.2) | 10.3 (2.0) | 30.0 (0.8) | 24.1 (2.2) | 1.0 |
| 10 | reactor's wheel | 11.4 (0.3) | 8.6 (0.2) | 18.5 (0.4) | 30.2 (0.9) | 2.4 |
| 10 | heap as it was | 12.1 (1.2) | 43.8 (4.0) | 37.3 (0.7) | 26.8 (2.9) | 1.0 |
| 1,000 | 4-ary indexed (the store) | 11.4 (0.4) | 14.5 (0.5) | 24.3 (0.3) | 101.6 (1.0) | 1.0 |
| 1,000 | 2-ary indexed | 16.1 (0.2) | 22.2 (0.3) | 34.7 (0.4) | 106.1 (1.5) | 1.0 |
| 1,000 | lazy heap | 14.8 (0.5) | 16.2 (0.6) | 30.6 (0.7) | 54.2 (0.8) | 1.0 |
| 1,000 | reactor's wheel | 4.9 (0.1) | 3.2 (0.1) | 7.7 (0.3) | 17.9 (0.7) | 1.3 |
| 1,000 | heap as it was | 13.2 (0.4) | 2,991 (117) | 1,996 (30) | 60.5 (0.6) | 1.0 |
| 10,000 | 4-ary indexed (the store) | 11.6 (0.2) | 16.8 (0.6) | 28.6 (0.7) | 133.4 (1.4) | 1.0 |
| 10,000 | 2-ary indexed | 16.8 (0.4) | 28.6 (2.3) | 42.5 (1.4) | 141.4 (1.3) | 1.0 |
| 10,000 | lazy heap | 14.9 (0.1) | 16.1 (0.6) | 32.0 (0.7) | 80.4 (2.6) | 1.0 |
| 10,000 | reactor's wheel | 6.0 (0.1) | 2.7 (0.1) | 8.0 (0.2) | 18.8 (0.2) | 0.8 |
| 10,000 | heap as it was | 13.5 (0.3) | 29,425 (417) | 19,611 (225) | 86.9 (2.5) | 1.0 |
| 100,000 | 4-ary indexed (the store) | 17.3 (5.1) | 28.2 (8.6) | 81.9 (35.0) | 187.8 (22.2) | 1.0 |
| 100,000 | 2-ary indexed | 39.1 (3.0) | 51.0 (21.6) | 88.5 (29.8) | 203.4 (31.0) | 1.0 |
| 100,000 | lazy heap | 23.5 (8.8) | 10.7 (7.0) | 55.5 (15.9) | 296.0 (120.7) | 1.0 |
| 100,000 | reactor's wheel | 33.7 (18.6) | 5.7 (1.3) | 30.9 (8.7) | 30.8 (1.9) | 0.3 |

### Run 5 (the store as it lands; 80 and 70 on 64 threads), 21 rounds

| Held | Candidate | Insert | Cancel | Re-arm | Fire | Wakes a fire |
| --- | --- | --- | --- | --- | --- | --- |
| 10 | the store | 14.2 (2.6) | 17.2 (3.6) | 32.0 (1.9) | 49.3 (1.7) | 1.0 |
| 10 | 2-ary indexed | 18.5 (2.1) | 20.0 (2.5) | 35.5 (3.4) | 37.7 (6.3) | 1.0 |
| 10 | lazy heap | 19.5 (1.3) | 13.0 (3.6) | 36.2 (1.9) | 29.5 (3.3) | 1.0 |
| 10 | reactor's wheel | 14.3 (0.5) | 10.1 (0.5) | 22.2 (0.8) | 38.5 (1.4) | 2.4 |
| 10 | heap as it was | 14.0 (1.5) | 51.2 (4.1) | 45.8 (2.4) | 29.8 (4.9) | 1.0 |
| 1,000 | the store | 14.0 (1.1) | 20.0 (1.0) | 31.2 (5.2) | 131.5 (15.7) | 1.0 |
| 1,000 | 2-ary indexed | 19.1 (1.7) | 25.0 (2.0) | 40.9 (2.6) | 113.9 (8.7) | 1.0 |
| 1,000 | lazy heap | 16.9 (1.5) | 18.5 (1.9) | 36.9 (2.0) | 67.2 (3.0) | 1.0 |
| 1,000 | reactor's wheel | 6.6 (1.0) | 4.5 (0.5) | 10.9 (2.0) | 24.6 (2.5) | 1.3 |
| 1,000 | heap as it was | 14.9 (0.8) | 3,502 (179) | 2,364 (135) | 72.4 (5.4) | 1.0 |
| 10,000 | the store | 14.7 (1.4) | 27.8 (4.3) | 54.8 (9.4) | 179.8 (8.2) | 1.0 |
| 10,000 | 2-ary indexed | 20.1 (1.8) | 33.9 (3.2) | 57.3 (10.9) | 158.2 (15.4) | 1.0 |
| 10,000 | lazy heap | 17.8 (1.4) | 20.6 (1.2) | 44.5 (2.7) | 109.2 (5.0) | 1.0 |
| 10,000 | reactor's wheel | 8.4 (1.5) | 4.4 (0.6) | 16.8 (3.0) | 28.0 (2.3) | 0.8 |
| 10,000 | heap as it was | 15.1 (1.7) | 34,712 (1,987) | 23,236 (1,181) | 113.9 (17.4) | 1.0 |
| 100,000 | the store | 71.0 (37.3) | 125.2 (43.1) | 296.8 (93.0) | 392.4 (104.1) | 1.0 |
| 100,000 | 2-ary indexed | 32.1 (16.0) | 173.4 (41.8) | 309.4 (76.3) | 450.3 (52.4) | 1.0 |
| 100,000 | lazy heap | 33.0 (9.9) | 31.7 (11.5) | 126.5 (44.9) | 1,031 (253) | 1.0 |
| 100,000 | reactor's wheel | 47.5 (29.1) | 26.0 (8.2) | 105.2 (30.0) | 200.5 (99.0) | 0.3 |

The store's own measurement (`tests/deadlines.rs`) in the same run, 21
rounds: at 10 held 11.7 (1.2), 14.9 (1.7), 25.0 (1.5), 36.3 (1.2); at
1,000 10.8 (0.4), 14.6 (0.7), 24.6 (1.1), 108.0 (4.6); at 10,000 11.9
(2.1), 19.8 (2.7), 35.4 (3.1), 146.7 (10.8); at 100,000 36.5 (5.1), 70.7
(21.3), 181.7 (74.5), 273.6 (52.6) -- insert, cancel, re-arm, fire. A
periodic timer's firing through the loop: 80.5 (3.9) beside 100 timers,
93.7 (3.5) beside 1,000 and 136.4 (5.9) beside 10,000; archreview-r88
measured the loop's heap as it was at 68, 218 and 3,262 ns, and calloop at
85, 66 and 86 (its strand Q2, load 45 to 49).

### Runs 1, 3 and 4

Run 1 had the binary form of the store in the place of the four children,
and no lazy heap; run 3 set the four children's positions in a slab of
their own against one slab -- 12.7 against 11.4 inserting, 33.0 against
28.0 re-arming and 138 against 132 firing at 10,000, 35.8 against 14.2
inserting at 100,000 -- which is why the store keeps one; run 4, at 227 and 149 on 64 threads, ranked the candidates as run 5 does at every size. Their logs are
kept beside the others.

## What the numbers say

- **The heap as it was** is out at once: a cancellation or a re-arming at
  1,000 held takes 2 to 3.5 µs, at 10,000 20 to 35 µs, linear as its
  `retain` is. Made indexed, the heap cancels at 10,000 a thousand times
  faster.
- **The wheel** is the fastest at a thousand entries and more -- at
  10,000 by 1.4 to 7 times (insertion the least, firing the most); at
  100,000 the store inserted faster in run 2 (17.3 against 33.7) -- and at
  10 it was faster too, but woke 2.4 times for every entry it handed out,
  each wake a dispatch of the loop. Its tick is the reactor's millisecond: a deadline rounded up to
  it is handed out up to a millisecond late, those of one tick together,
  and the entries of one level-0 slot in the reverse of their insertion.
  The loop promises a timer at its exact deadline, 6 to 7 µs late through
  its timer descriptor (measurement 0137), and of equal deadlines the
  earlier insertion first (REQ-SERVING-9): the wheel as it was cannot be
  the loop's store. Made exact, it needs nanosecond ticks -- six levels of
  64 slots reach 68 s of them, so a minute's deadline lies three levels
  higher than now and is laid again three times more on its way down --,
  its earliest deadline found exactly (a slot's boundary is no deadline),
  and its slots' order kept: more work in every operation the wheel
  measured here, whose numbers are its floor. The store's distance to that
  floor at 10,000 held is 6 ns inserting, 14 cancelling, 21 re-arming and
  115 firing (run 2): beside a dispatch of 1 µs (measurement 0137), and a
  served request of several, the exact store costs at most a tenth of the
  one and a few hundredths of the other.
- **Four children** rather than two halve the heap's height: fewer
  entries moved, each a write of its place's position, for as many
  comparisons going down. Re-arming and cancelling were faster in both
  runs at every size (run 2: 7 to 45 %; run 5: 4 to 28 %); inserting too,
  but for run 5 at 100,000 (71.0 against 32.1, a spread of 37.3). Firing
  went the other way in the loaded run 5 (49.3 against 37.7 at 10, 131.5
  against 113.9 at 1,000, 179.8 against 158.2 at 10,000, beyond the
  spreads) and the store's way in the quiet run 2 (101.6 against 106.1,
  133.4 against 141.4, 187.8 against 203.4). The store keeps four for the
  operations a server makes at every request; the firing figures of the
  two ask for a run on a quiet machine.
- **The lazy heap** fires faster below 100,000 (80 against 133 at 10,000),
  as nothing tells a cancelled entry's position, but keeps up to twice its
  entries and rebuilds the whole heap when the cancelled outnumber the
  live -- a pass over every entry in the middle of a thread's turn, whose
  length was not measured apart -- and at 100,000 fired slowest with the
  widest spread (296 (121)
  in run 2, 1,031 (253) in run 5). A store whose every operation is
  logarithmic, with no such pause, is the one kept.

## Conclusion

One store, `atomos_event_loop::Deadlines<T>`: an indexed heap of four
children a node, its deadlines exact `Instant`s, handed out in the order
of deadline and insertion, reading no clock -- its holder says what now is.
The loop's timers are kept in it, and each reactor thread's connection
deadlines; the reactor's wheel is deleted. Its contract -- every entry
handed out once, at its deadline, in that order, a cancelled one never --
is held by its property test against a sorted set over any sequence of
insertions, cancellations and advances (the wheel's, moved over), and by
the fuzz target `drive_event_loop` on a clock the case moves. Repeating
it: the command above, on a quieter machine than these, is still owed.

## The comparison program

As run 5 ran it (runs 2 to 4 differ only in the candidates listed, run 1
also in the store's arity):

```rust
// SPDX-License-Identifier: Apache-2.0

//! COMPARISON FORM (temporary, never staged): the loop's heap as it was,
//! the indexed heap `Deadlines`, and the reactor's wheel, side by side.

#[path = "deadlines_comparison/wheel.rs"]
#[allow(dead_code, reason = "the comparison's copy")]
mod wheel;

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::hint::black_box;
use std::time::{Duration, Instant};

use atomos_event_loop::{DeadlineKey, Deadlines};
use atomos_statistics::Sample;

/// The heap of the loop as it was (timer.rs before this block), its token a
/// number.
mod linear {
    use super::{BinaryHeap, Instant, Ordering};

    #[derive(Debug)]
    struct Timeout {
        deadline: Instant,
        token: usize,
        counter: u64,
    }
    impl PartialEq for Timeout {
        fn eq(&self, other: &Self) -> bool {
            self.cmp(other) == Ordering::Equal
        }
    }
    impl Eq for Timeout {}
    impl PartialOrd for Timeout {
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for Timeout {
        fn cmp(&self, other: &Self) -> Ordering {
            (self.deadline, self.counter)
                .cmp(&(other.deadline, other.counter))
                .reverse()
        }
    }
    #[derive(Debug, Default)]
    pub struct TimerWheel {
        heap: BinaryHeap<Timeout>,
        counter: u64,
    }
    impl TimerWheel {
        pub fn insert(&mut self, deadline: Instant, token: usize) -> u64 {
            let counter = self.counter;
            self.counter += 1;
            self.heap.push(Timeout {
                deadline,
                token,
                counter,
            });
            counter
        }
        pub fn cancel(&mut self, counter: u64) {
            self.heap.retain(|timeout| timeout.counter != counter);
        }
        pub fn next_expired(&mut self, now: Instant) -> Option<usize> {
            self.heap.peek().filter(|timeout| timeout.deadline <= now)?;
            self.heap.pop().map(|timeout| timeout.token)
        }
        pub fn next_deadline(&self) -> Option<Instant> {
            self.heap.peek().map(|timeout| timeout.deadline)
        }
    }
}


/// The indexed heap of `ARITY` children a node.
mod dary {
    use std::time::Instant;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Key {
        place: usize,
        insertion: u64,
    }
    struct Entry<T> {
        insertion: u64,
        position: usize,
        value: Option<T>,
    }
    #[derive(Clone, Copy)]
    struct Node {
        deadline: Instant,
        insertion: u64,
        place: usize,
    }
    impl Node {
        fn before(&self, other: &Self) -> bool {
            (self.deadline, self.insertion) < (other.deadline, other.insertion)
        }
    }
    pub struct Deadlines<T, const ARITY: usize> {
        heap: Vec<Node>,
        entries: Vec<Entry<T>>,
        vacant: Vec<usize>,
        insertions: u64,
    }
    impl<T, const ARITY: usize> Deadlines<T, ARITY> {
        pub fn new() -> Self {
            Self { heap: Vec::new(), entries: Vec::new(), vacant: Vec::new(), insertions: 0 }
        }
        pub fn insert(&mut self, deadline: Instant, value: T) -> Key {
            let insertion = self.insertions;
            self.insertions += 1;
            let position = self.heap.len();
            let entry = Entry { insertion, position, value: Some(value) };
            let place = if let Some(place) = self.vacant.pop() {
                self.entries[place] = entry;
                place
            } else {
                self.entries.push(entry);
                self.entries.len() - 1
            };
            self.heap.push(Node { deadline, insertion, place });
            self.rise(position);
            Key { place, insertion }
        }
        pub fn cancel(&mut self, key: Key) -> Option<T> {
            let entry = self.entries.get_mut(key.place).filter(|e| e.insertion == key.insertion)?;
            let value = entry.value.take()?;
            let position = entry.position;
            self.vacant.push(key.place);
            self.remove(position);
            Some(value)
        }
        pub fn next_deadline(&self) -> Option<Instant> {
            self.heap.first().map(|node| node.deadline)
        }
        pub fn take_due(&mut self, now: Instant) -> Option<(Instant, T)> {
            let first = *self.heap.first().filter(|node| node.deadline <= now)?;
            self.remove(0);
            self.vacant.push(first.place);
            let value = self.entries[first.place].value.take()?;
            Some((first.deadline, value))
        }
        fn remove(&mut self, position: usize) {
            if let Some(last) = self.heap.pop() && position < self.heap.len() {
                self.set(position, last);
                if position > 0 && last.before(&self.heap[(position - 1) / ARITY]) {
                    self.rise(position);
                } else {
                    self.sink(position);
                }
            }
        }
        fn rise(&mut self, mut position: usize) {
            let node = self.heap[position];
            while position > 0 {
                let parent = (position - 1) / ARITY;
                if !node.before(&self.heap[parent]) {
                    break;
                }
                self.set(position, self.heap[parent]);
                position = parent;
            }
            self.set(position, node);
        }
        fn sink(&mut self, mut position: usize) {
            let node = self.heap[position];
            let len = self.heap.len();
            loop {
                let first = ARITY * position + 1;
                if first >= len {
                    break;
                }
                let mut child = first;
                for other in first + 1..(first + ARITY).min(len) {
                    if self.heap[other].before(&self.heap[child]) {
                        child = other;
                    }
                }
                if !self.heap[child].before(&node) {
                    break;
                }
                self.set(position, self.heap[child]);
                position = child;
            }
            self.set(position, node);
        }
        fn set(&mut self, position: usize, node: Node) {
            self.heap[position] = node;
            self.entries[node.place].position = position;
        }
    }
}

/// A heap whose cancelled entries stay in it until they reach its top or
/// outnumber the live ones.
mod lazy {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;
    use std::time::Instant;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Key {
        place: usize,
        insertion: u64,
    }
    struct Entry<T> {
        insertion: u64,
        value: Option<T>,
    }
    pub struct Deadlines<T> {
        heap: BinaryHeap<Reverse<(Instant, u64, usize)>>,
        entries: Vec<Entry<T>>,
        vacant: Vec<usize>,
        insertions: u64,
        live: usize,
    }
    impl<T> Deadlines<T> {
        pub fn new() -> Self {
            Self { heap: BinaryHeap::new(), entries: Vec::new(), vacant: Vec::new(), insertions: 0, live: 0 }
        }
        pub fn insert(&mut self, deadline: Instant, value: T) -> Key {
            let insertion = self.insertions;
            self.insertions += 1;
            let entry = Entry { insertion, value: Some(value) };
            let place = if let Some(place) = self.vacant.pop() {
                self.entries[place] = entry;
                place
            } else {
                self.entries.push(entry);
                self.entries.len() - 1
            };
            self.heap.push(Reverse((deadline, insertion, place)));
            self.live += 1;
            Key { place, insertion }
        }
        pub fn cancel(&mut self, key: Key) -> Option<T> {
            let entry = self.entries.get_mut(key.place).filter(|e| e.insertion == key.insertion)?;
            let value = entry.value.take()?;
            self.vacant.push(key.place);
            self.live -= 1;
            if self.heap.len() > 2 * self.live + 64 {
                let entries = &self.entries;
                self.heap.retain(|Reverse((_, insertion, place))| {
                    entries[*place].insertion == *insertion && entries[*place].value.is_some()
                });
            }
            self.clear_top();
            Some(value)
        }
        fn clear_top(&mut self) {
            while let Some(Reverse((_, insertion, place))) = self.heap.peek() {
                let entry = &self.entries[*place];
                if entry.insertion == *insertion && entry.value.is_some() {
                    break;
                }
                self.heap.pop();
            }
        }
        pub fn next_deadline(&self) -> Option<Instant> {
            self.heap.peek().map(|Reverse((deadline, _, _))| *deadline)
        }
        pub fn take_due(&mut self, now: Instant) -> Option<(Instant, T)> {
            let &Reverse((deadline, _, place)) = self.heap.peek().filter(|Reverse((d, _, _))| *d <= now)?;
            self.heap.pop();
            self.vacant.push(place);
            self.live -= 1;
            let value = self.entries[place].value.take();
            self.clear_top();
            Some((deadline, value?))
        }
    }
}

macro_rules! heap_store {
    ($name:ident, $store:ty, $key:ty, $label:expr) => {
        struct $name {
            origin: Instant,
            store: $store,
        }
        impl Store for $name {
            type Key = $key;
            type At = Instant;
            fn name() -> &'static str {
                $label
            }
            fn new(origin: Instant) -> Self {
                Self { origin, store: <$store>::new() }
            }
            fn at(&self, nanoseconds: u64) -> Instant {
                self.origin + Duration::from_nanos(nanoseconds)
            }
            fn insert(&mut self, at: Instant, value: usize) -> Self::Key {
                self.store.insert(at, value)
            }
            fn cancel(&mut self, key: Self::Key) {
                black_box(self.store.cancel(key));
            }
            fn wake(&mut self, due: &mut usize) -> Option<u64> {
                let now = self.store.next_deadline()?;
                while let Some((_, value)) = self.store.take_due(now) {
                    black_box(value);
                    *due += 1;
                }
                Some(u64::try_from(now.duration_since(self.origin).as_nanos()).expect("in range"))
            }
        }
    };
}

heap_store!(Binary, dary::Deadlines<usize, 2>, dary::Key, "2-ary indexed");
heap_store!(Lazy, lazy::Deadlines<usize>, lazy::Key, "lazy heap");

/// How far ahead a deadline is drawn: the reactor's longest phase.
const HORIZON: u64 = 60_000_000_000;

/// Operations a sample takes at least, by repetition.
const OPERATIONS: usize = 100_000;

/// Rounds, each candidate once a round.
const ROUNDS: usize = 21;

/// xorshift64 (Marsaglia, 2003).
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// A store measured.
trait Store {
    type Key: Copy;
    type At: Copy;
    fn name() -> &'static str;
    fn new(origin: Instant) -> Self;
    /// `nanoseconds` from the origin in the store's own form.
    fn at(&self, nanoseconds: u64) -> Self::At;
    fn insert(&mut self, at: Self::At, value: usize) -> Self::Key;
    fn cancel(&mut self, key: Self::Key);
    /// One wake: the next time of work, everything due by it handed out;
    /// the wake's time in nanoseconds from the origin.
    fn wake(&mut self, due: &mut usize) -> Option<u64>;
    /// Whether cancelling is linear in the entries held.
    fn linear() -> bool {
        false
    }
}

struct Indexed {
    origin: Instant,
    store: Deadlines<usize>,
}

impl Store for Indexed {
    type Key = DeadlineKey;
    type At = Instant;
    fn name() -> &'static str {
        "store (4-ary)"
    }
    fn new(origin: Instant) -> Self {
        Self {
            origin,
            store: Deadlines::new(),
        }
    }
    fn at(&self, nanoseconds: u64) -> Instant {
        self.origin + Duration::from_nanos(nanoseconds)
    }
    fn insert(&mut self, at: Instant, value: usize) -> DeadlineKey {
        self.store.insert(at, value)
    }
    fn cancel(&mut self, key: DeadlineKey) {
        black_box(self.store.cancel(key));
    }
    fn wake(&mut self, due: &mut usize) -> Option<u64> {
        let now = self.store.next_deadline()?;
        while let Some((_, value)) = self.store.take_due(now) {
            black_box(value);
            *due += 1;
        }
        Some(u64::try_from(now.duration_since(self.origin).as_nanos()).expect("in range"))
    }
}

struct Linear {
    origin: Instant,
    store: linear::TimerWheel,
}

impl Store for Linear {
    type Key = u64;
    type At = Instant;
    fn name() -> &'static str {
        "heap as it was"
    }
    fn new(origin: Instant) -> Self {
        Self {
            origin,
            store: linear::TimerWheel::default(),
        }
    }
    fn at(&self, nanoseconds: u64) -> Instant {
        self.origin + Duration::from_nanos(nanoseconds)
    }
    fn insert(&mut self, at: Instant, value: usize) -> u64 {
        self.store.insert(at, value)
    }
    fn cancel(&mut self, key: u64) {
        self.store.cancel(key);
    }
    fn wake(&mut self, due: &mut usize) -> Option<u64> {
        let now = self.store.next_deadline()?;
        while let Some(value) = self.store.next_expired(now) {
            black_box(value);
            *due += 1;
        }
        Some(u64::try_from(now.duration_since(self.origin).as_nanos()).expect("in range"))
    }
    fn linear() -> bool {
        true
    }
}

struct Wheel {
    wheel: wheel::Wheel<usize>,
}

impl Store for Wheel {
    type Key = wheel::Key;
    type At = u64;
    fn name() -> &'static str {
        "reactor's wheel"
    }
    fn new(_origin: Instant) -> Self {
        Self {
            wheel: wheel::Wheel::new(),
        }
    }
    fn at(&self, nanoseconds: u64) -> u64 {
        nanoseconds.div_ceil(1_000_000)
    }
    fn insert(&mut self, at: u64, value: usize) -> wheel::Key {
        self.wheel.insert(at, value)
    }
    fn cancel(&mut self, key: wheel::Key) {
        black_box(self.wheel.cancel(key));
    }
    fn wake(&mut self, due: &mut usize) -> Option<u64> {
        let now = self.wheel.next()?;
        self.wheel.advance(now, |_, value| {
            black_box(value);
            *due += 1;
        });
        Some(now * 1_000_000)
    }
}

/// One candidate's nanoseconds an operation at one size, and its wakes a
/// fire.
#[derive(Debug, Default, Clone, Copy)]
struct Costs {
    insert: f64,
    cancel: f64,
    rearm: f64,
    fire: f64,
    wakes: f64,
}

fn per(took: Duration, operations: usize) -> f64 {
    #[expect(clippy::cast_precision_loss, reason = "a measurement's counts")]
    let per = took.as_nanos() as f64 / operations as f64;
    per
}

/// One round of `S` at `size` entries held.
fn measure<S: Store>(size: usize, seed: u64) -> Costs {
    let origin = Instant::now();
    let mut draw = Draw(seed | 1);
    let mut store = S::new(origin);
    let mut now: u64 = 0;
    let fill = |store: &mut S, draw: &mut Draw, now: u64, count: usize| -> Vec<S::Key> {
        (0..count)
            .map(|value| {
                let at = store.at(now + draw.below(HORIZON));
                store.insert(at, value)
            })
            .collect()
    };
    let mut held = fill(&mut store, &mut draw, now, size);
    // The linear heap's cancel at 10,000 held is 10^4 times its insert:
    // fewer operations, as many rounds.
    let operations = if S::linear() && size >= 10_000 {
        size * 2
    } else {
        OPERATIONS.max(size)
    };
    let repetitions = operations.div_ceil(size);
    let mut costs = Costs::default();
    // Insert and cancel: `size` more inserted, then those cancelled in an
    // order drawn.
    let (mut inserting, mut cancelling) = (Duration::ZERO, Duration::ZERO);
    for _ in 0..repetitions {
        let ats: Vec<S::At> = (0..size)
            .map(|_| store.at(now + draw.below(HORIZON)))
            .collect();
        let started = Instant::now();
        let mut keys: Vec<S::Key> = ats
            .iter()
            .enumerate()
            .map(|(value, &at)| store.insert(at, value))
            .collect();
        inserting += started.elapsed();
        for index in (1..keys.len()).rev() {
            let other = usize::try_from(draw.below(index as u64 + 1)).expect("an index");
            keys.swap(index, other);
        }
        let started = Instant::now();
        for &key in &keys {
            store.cancel(key);
        }
        cancelling += started.elapsed();
    }
    costs.insert = per(inserting, repetitions * size);
    costs.cancel = per(cancelling, repetitions * size);
    // Re-arm: `size` entries held, each drawn cancelled and inserted again
    // at a deadline drawn.
    let mut rearming = Duration::ZERO;
    for _ in 0..repetitions {
        let picks: Vec<(usize, S::At)> = (0..size)
            .map(|_| {
                (
                    usize::try_from(draw.below(size as u64)).expect("an index"),
                    store.at(now + draw.below(HORIZON)),
                )
            })
            .collect();
        let started = Instant::now();
        for &(index, at) in &picks {
            store.cancel(held[index]);
            held[index] = store.insert(at, index);
        }
        rearming += started.elapsed();
    }
    costs.rearm = per(rearming, repetitions * size);
    // Fire: `size` more inserted, then the time moved wake by wake until
    // `size` were handed out.
    let (mut firing, mut fired, mut wakes) = (Duration::ZERO, 0, 0_usize);
    for _ in 0..repetitions {
        fill(&mut store, &mut draw, now, size);
        let mut due = 0;
        let started = Instant::now();
        while due < size {
            let Some(at) = store.wake(&mut due) else { break };
            now = at;
            wakes += 1;
        }
        firing += started.elapsed();
        fired += due;
    }
    costs.fire = per(firing, fired);
    #[expect(clippy::cast_precision_loss, reason = "a measurement's counts")]
    {
        costs.wakes = wakes as f64 / fired as f64;
    }
    black_box(held);
    costs
}

fn said(values: &[f64]) -> String {
    let sample = Sample::new(values).expect("finite");
    format!(
        "{:>9.1} ({:>6.1}; {:>8.1}..{:>8.1})",
        sample.median(),
        sample.spread(),
        sample.least(),
        sample.most()
    )
}

#[test]
#[ignore = "a measurement"]
fn the_stores_are_measured_side_by_side() {
    let sizes = [10_usize, 1_000, 10_000, 100_000];
    let candidates: [(&str, fn(usize, u64) -> Costs); 5] = [
        (Indexed::name(), measure::<Indexed>),
        (Binary::name(), measure::<Binary>),
        (Lazy::name(), measure::<Lazy>),
        (Wheel::name(), measure::<Wheel>),
        (Linear::name(), measure::<Linear>),
    ];
    let count = candidates.len();
    // [size][candidate][round]
    let mut all = vec![vec![Vec::<Costs>::new(); count]; sizes.len()];
    for round in 0..ROUNDS {
        for (index, &size) in sizes.iter().enumerate() {
            let seed = 0x9E37_79B9_7F4A_7C15 ^ ((round as u64) << 32) ^ size as u64;
            for turn in 0..count {
                let candidate = (turn + round) % count;
                if candidate == count - 1 && size > 10_000 {
                    continue;
                }
                all[index][candidate].push(candidates[candidate].1(size, seed));
            }
        }
        eprintln!("round {round} done");
    }
    println!("ns an operation: median (spread; least..most) of {ROUNDS} rounds");
    for (index, &size) in sizes.iter().enumerate() {
        for (candidate, (name, _)) in candidates.iter().enumerate() {
            let rounds = &all[index][candidate];
            if rounds.is_empty() {
                continue;
            }
            let of = |field: fn(&Costs) -> f64| said(&rounds.iter().map(field).collect::<Vec<_>>());
            println!(
                "MEASURED size {size:>6} {name:<16} insert {} cancel {} re-arm {} fire {} wakes/fire {}",
                of(|costs| costs.insert),
                of(|costs| costs.cancel),
                of(|costs| costs.rearm),
                of(|costs| costs.fire),
                of(|costs| costs.wakes),
            );
        }
    }
}
```
