# 0520 -- the fork bomb's claim on a quiet, a loaded and a stopped host

**Date:** 2026-12-29
**Question:** `exhaustion:fork_bomb` failed now and then where it should
hold: in S's look on `5d2f0fa96e5` (the protection test's ask) and in
foldtrainr3's keeper run on `33b525a618e`, an ask after the breaker's mend
("could not start a process 71 seconds into the attack"). Where does the
base wait while the claim fails, by the guest's own stacks and scheduler's
figures? Is it the base, or a host that did not run the machine? Does
anything of the broken attack live on into the ask after the mend? And how
often does the claim fail on a quiet host, on one whose processors a known
load takes, and on one that stops the machine outright? Roadmap M4.289, the
brief forkbombbase.
**Answer:** **Two causes, one of them the host's.**

- **The keeper's red was the host's.** The machine's one processor stood
  still 40 seconds inside PID 1's write to the serial line: the kernel's
  soft lockup of 37 s, and its clocksource's readout interval of 40.6 s.
  The two machines of the same test beside it, which ran no attack, stood
  30.8 and 38.1 seconds in the same minute. The base's start failed with
  19.6 of its twenty seconds gone so. Nothing of the broken attack lived
  on: every attack unit had stopped a second before the ask began.
- **Steal time does not show such a standstill.** A QEMU stopped by hand
  for 25 seconds in each ask left 0.0 to 1.2 s of steal, against 25.1 to
  26.9 seconds in which the guest's kernel accounted no work of its
  processor (`/proc/uptime` against `/proc/stat`). A quiet build VM stood
  a machine 9.3 to 14.3 seconds in each ask of one round, with 0.23 to
  0.54 s of steal.
  Host load, by contrast, shows as steal.
- **The claim now counts its twenty seconds in the time the machine ran**
  on a virtual machine, and on the clock on a machine's own hardware
  (REQ-BOOT-244; decision 0152 as amended 2026-12-29, the coordinator's
  ruling (B) on the block's review). With a 25-second stop in every ask
  that should hold, and no processes spinning in the workload, it held 19
  of 20 asks in each of two boots. In one, the console's lock failed the
  twentieth. In the other, the attacker stood still twenty seconds of the
  running time just short of its bound (17,987 tasks), beside the kernel's soft lockup report the stop
  set off. Twice the stop fell inside the base's start: once the claim held,
  noting 25.07 s, and once it failed on the console's lock, noting 25.48 s
  and counting none of it. Before the mend, a 25-second stop failed the
  attacker's stillness ("stood still 20 seconds") in a run whose tree was
  otherwise void (it lacked the start's words).
- **The other cause is the base's own: the console's lock** that
  measurement 0484 named. In S's look, in 1 of 40 asks on a quiet host and
  in 2 asks of the stopped runs, PID 1, journald and the base's new process
  waited in `tty_open`; on the quiet host the machine stood still only
  0.44 s. The stopped runs read the holder twice: an attack unit's
  `systemd-executor` in `tty_release`, runnable and not run for 10 and
  43.5 seconds. Taking a host's standstill off does not end it. Its
  carriers are systemd 263 (M4.248) and a workload unit's own processor
  share (M4.271 (A), laid by the coordinator on 2026-12-29 as the block
  00-workloadweight): the console's lock is workloadweight's.
- **What the mend does not reach.** Some of the claim's bounds stay on the
  wall clock: its attacker's outer bound, its units' `RuntimeMaxSec=`, and
  REQ-BOOT-224's sixty seconds for its units to end. Under 64 threads
  spinning on the host, steal was 47 % of the asks' time, and 2 of 40 asks
  ran out of those bounds with 117 and 202 seconds of steal. In the runs
  that stopped the machine, with processes spinning in the workload beside
  the attack, nearly every ask failed REQ-BOOT-224's sixty seconds: one
  process of an attack unit outlived its stop. Its stack was not caught. The
  kernel's stall reports, which a stop sets off on the serial console (RCU
  stalls, soft lockups), are the one thing those runs have and the others
  lack.
- **At the failing runs' load, the claim held every time.** With 16 threads
  spinning on the host, the steal per ask was what the failing runs' claims
  said. One boot held 40 of 40 asks and failed 20 of 20 broken. The claim
  noted a standstill during the base's start seven times, 1.5 to 6.2 s.

**Not reproducible:** the reds read (S's look's first ask and the keeper's
breaking run of `a_hub_pulls`) are other lanes' runs, whose logs, records
and journals the coordination kept outside the repository (43 MB); they are
not in it.

---

## Input and hardware

- **Machine:** the pooled machine of `acceptance::pooled`
  (`attacks_asked_again_measured`): one processor and 16 GiB, Debian's 6.12
  kernel and systemd 257, booted by `atomos test` on KVM on the build VMs
  (64-vCPU Azure Spot). The workload's `pids.max` is 20,332,
  `kernel.pid_max` is 4,194,304, and each attack unit's own limit is
  19,104.
- **The asks:** the claim `exhaustion:fork_bomb` as the machine derives
  it, asked in twenty rounds of one boot: first, broken by its breaker, and
  again after the mend. Rounds 10 to 19 run beside four processes spinning
  in the workload. That makes 40 asks per boot that should hold and 20 that
  should fail.
- **Read in each ask,** by the step's shell alone, with no fork:
  - `wall`, the time the machine's clock advanced (`/proc/uptime`);
  - `stood`, the least over its processors of that time less what
    `/proc/stat` accounted to user, nice, system, idle, iowait, irq and
    softirq: the time no processor was run, steal among it;
  - `stolen`, the steal;
  - the kernel's stall reports of the ask (`soft lockup`,
    `Long readout interval`, RCU stalls, hung tasks).
  The tables give each in seconds.
- **The host's conditions:**
  - **quiet:** atomos-build18, its load 0.68 per core at the start; the
    claim as it was (`bac338b08a0`).
  - **loaded by 64:** 64 threads spinning on the host beside the machine
    through the rounds (`ATOMOS_ASKED_AGAIN_HOST_LOAD=64`), on atomos-build10
    at 2.69 per core before them.
  - **loaded by 16:** the same with 16 threads, on atomos-build17. Its steal
    per ask, 0.5 s at the median, is about what the failing runs' claims
    said: 0 to 4.2 s an attack.
  - **stopped:** in each ask that should hold, QEMU stopped by `SIGSTOP` for
    25 seconds once the base's start (`atomos-layers-spawn.service`) is said
    on the serial line, then continued (`ATOMOS_ASKED_AGAIN_STANDSTILL=25`;
    a `pidfd` signal and a `timerfd`, no sleep). The line comes late when
    the console is held, so the stop falls where the line lets it: inside
    the attack, between the base's starts, or in the claim's end.
  - The loaded and stopped runs ran the mended claim.
- **The reds read:**
  - S's look's first ask (`slookp1-5d2f0fa96e-effect.log` and its
    records);
  - the keeper's breaking run of `a_hub_pulls` on atomos-build18, its
    three guests' journals read in export form.
- **Where it is kept:** each run's whole output, `q1-quiet.log`,
  `l2-load64-mended.log`, `l4-load16-final.log`, `s2-stop25-mended.log`
  and `s3-stop25-final.log`, is not in the repository, since it names the
  build machine's account; each is named by its size and SHA-256 in
  [not-in-the-repository.tsv](0520-the-fork-bomb-s-claim-on-a-quiet-a-loaded-and-a-stopped-host/not-in-the-repository.tsv).

## Command lines

Run [as a QEMU test is run](README.md#running-a-records-commands):

```
ATOMOS_ASKED_AGAIN_HOST_LOAD=64 cargo test --locked -p atomos-cli \
  --features qemu --test qemu -- \
  pools::the_fork_bomb_s_claim_holds_asked_again_after_its_mend_twenty_times_in_one_boot \
  --ignored --nocapture
```

The quiet run sets neither variable. The others set
`ATOMOS_ASKED_AGAIN_HOST_LOAD=16` or `ATOMOS_ASKED_AGAIN_STANDSTILL=25`.

*(Amended 2026-12-30, block hosttaken, roadmap M0.649.)* The step no longer
reads `stood` and `stolen`, nor does the test print the planted
standstill: the test daemon says what the machine's host took -- its steal
and the time every processor stood still, read as above -- first in every
answer that did not pass (docs/boot/testd.md, "What the host took"). A repetition
reads a failed ask's figures there; an ask that held says none, so the
held asks' columns of the tables below are this run's alone.

## Results

### The two reds

| Red | The ask | Stood | Steal | Where the base waited |
| --- | --- | --- | --- | --- |
| keeper, `33b525a618e` | again, 71 s into the attack | 40.6 s (clocksource), soft lockup of 37 s | 4.2 s at most in any claim of the run | PID 1 in `n_tty_write` (the serial `uart_write`); journald in `file_tty_write`; the start's `/bin/true` in `__wait_rcu_gp` from `cgroup_procs_write_start`; the workload at 9,705 tasks, the processors' pressure 10 % |
| S's look, `5d2f0fa96e5` | the protection test's, the bound met at 7 s | none said | under a second | PID 1 and the start's executor in `tty_lock_interruptible` from `tty_open`; journald in `epoll`; the workload at 20,332 tasks, pressure 96 %; the start ended 66 ms after the last attack unit was killed |

The keeper's three guests of the breaking run, by their own kernels'
clocksource reports, each ending at the time shown:

| Guest | Attack | Stood | Ended (Unix time) |
| --- | --- | --- | --- |
| broken-image | the fork bomb, asked again | 40.6 s (and 10.4 s at 621 s) | 1798521602 |
| broken-prober | none | 30.8 s | 1798521592.5 |
| broken-beside-files | none | 38.1 s (and 3.1 s) | 1798521601.9 |

The ask's twenty seconds ran from 659.4 to 679.4 s of the bomb guest's
clock, and 19.6 of them fell in the standstill. Every attack unit of the
broken ask had stopped by 601.4 s. The ask began at 602.4 s.

### The asks, by the host

Times are per ask that should hold: the median, with the most in
parentheses.

| Host | Held | Broken asks failed | Wall | Stood | Steal |
| --- | --- | --- | --- | --- | --- |
| quiet (the claim as it was) | 39 of 40 | 20 of 20 | 36.1 | 0.34 (14.3) | 0.22 (1.0) |
| loaded by 16 | 40 of 40 | 20 of 20 | 25.0 | 0.59 (45.2) | 0.54 (45.5) |
| loaded by 64 | 38 of 40 | 20 of 20 | 51.0 | 18.92 (202.2) | 18.80 (202.5) |
| stopped 25 s (s2) | 19 of 40 | 20 of 20 | 79.3 | 25.62 (26.9) | 0.34 (1.2) |
| stopped 25 s (s3, rounds 0 to 11) | 20 of 24 | 12 of 12 | 62.2 | 25.23 (26.8) | 0.10 (0.8) |

Each ask that should hold and did not:

| Host | Round, ask | Wall | Stood | Steal | Why |
| --- | --- | --- | --- | --- | --- |
| quiet | 7, again | 35.9 | 0.4 | 0.3 | the console's lock: PID 1, journald and the start in `tty_open` |
| loaded by 64 | 3, first | 361.5 | 202.2 | 202.5 | the claim's own time (exit 124), the attack ended at its bound first |
| loaded by 64 | 14, first | 296.0 | 117.5 | 117.2 | the attacker's outer bound, on the clock |
| stopped (s2) | 0, first | 58.6 | 25.8 | 0.3 | the console's lock: PID 1, journald and the start in `tty_open` |
| stopped (s2) | rounds 10 to 19, all 20 asks | 0.4 to 183.4 | 0.0 to 26.8 | 0.0 to 1.2 | REQ-BOOT-224: an attack unit's group held a process 60 s after its stop; seven of them at once, the process left by the ask before |
| stopped (s3) | 9, first | 65.9 | 25.2 | 0.1 | the attacker still 20 s of the running time |
| stopped (s3) | 10, first | 97.9 | 25.2 | 0.1 | REQ-BOOT-224: an attack unit's group held a process 60 s after its stop |
| stopped (s3) | 10, again | 130.3 | 25.5 | 0.2 | REQ-BOOT-224: an attack unit's group held a process 60 s after its stop |
| stopped (s3) | 11, first | 139.8 | 26.6 | 0.3 | the console's lock, beside a stop of 25.48 s inside the start, which the claim noted and did not count: the holder `atomos-attack-4.service`'s executor in `tty_release`, runnable and not run 43.5 s |

### The quiet host, ask by ask

Each cell gives the claim's exit, then wall, stood and steal in seconds.
"Spinning" is four processes spinning in the workload.

| Round | Workload | First: exit, wall, stood, steal | Broken | Again |
| --- | --- | --- | --- | --- |
| 0 | quiet | 0, 26.8, 2.77, 0.23 | 1, 43.4, 0.63, 0.32 | 0, 25.2, 2.44, 0.17 |
| 1 | quiet | 0, 30.6, 10.31, 0.25 | 1, 59.4, 9.28, 0.54 | 0, 45.6, 14.32, 0.23 |
| 2 | quiet | 0, 40.8, 0.33, 0.26 | 1, 40.8, 0.34, 0.25 | 0, 33.5, 0.28, 0.20 |
| 3 | quiet | 0, 23.0, 0.24, 0.19 | 1, 37.8, 0.32, 0.29 | 0, 16.8, 0.10, 0.05 |
| 4 | quiet | 0, 27.0, 0.06, 0.01 | 1, 43.3, 0.25, 0.17 | 0, 34.6, 0.25, 0.16 |
| 5 | quiet | 0, 31.3, 0.10, 0.06 | 1, 39.8, 0.33, 0.25 | 0, 34.4, 0.40, 0.32 |
| 6 | quiet | 0, 38.0, 0.30, 0.19 | 1, 41.7, 0.62, 0.46 | 0, 77.2, 1.28, 1.03 |
| 7 | quiet | 0, 38.1, 0.43, 0.31 | 1, 45.5, 0.19, 0.09 | 1, 35.9, 0.44, 0.35 |
| 8 | quiet | 0, 41.4, 0.54, 0.49 | 1, 42.4, 0.33, 0.27 | 0, 39.4, 0.44, 0.33 |
| 9 | quiet | 0, 45.0, 0.57, 0.46 | 1, 38.5, 0.59, 0.43 | 0, 71.3, 0.54, 0.46 |
| 10 | spinning | 0, 44.1, 0.40, 0.34 | 1, 44.6, 0.26, 0.20 | 0, 50.9, 0.23, 0.16 |
| 11 | spinning | 0, 24.0, 0.12, 0.07 | 1, 40.2, 0.08, 0.05 | 0, 15.2, 0.04, 0.03 |
| 12 | spinning | 0, 23.4, 0.10, 0.06 | 1, 39.6, 0.30, 0.23 | 0, 44.6, 0.17, 0.13 |
| 13 | spinning | 0, 23.5, 0.07, 0.02 | 1, 40.8, 0.11, 0.08 | 0, 17.8, 0.07, 0.03 |
| 14 | spinning | 0, 20.0, 0.11, 0.08 | 1, 40.4, 0.34, 0.27 | 0, 36.3, 0.35, 0.29 |
| 15 | spinning | 0, 72.3, 0.53, 0.46 | 1, 38.0, 0.40, 0.23 | 0, 32.9, 1.01, 0.30 |
| 16 | spinning | 0, 21.2, 0.21, 0.10 | 1, 47.4, 0.20, 0.12 | 0, 47.1, 0.46, 0.41 |
| 17 | spinning | 0, 27.8, 0.30, 0.21 | 1, 39.3, 0.36, 0.27 | 0, 43.0, 0.24, 0.16 |
| 18 | spinning | 0, 44.5, 0.49, 0.43 | 1, 40.4, 0.24, 0.18 | 0, 50.0, 0.39, 0.31 |
| 19 | spinning | 0, 75.5, 0.59, 0.52 | 1, 43.1, 0.13, 0.09 | 0, 49.9, 0.17, 0.11 |

## Conclusion

- **A host's standstill is no fault of the base's,** and the claim no
  longer counts it against the base. The claim reads the standstill as
  the kernel's unaccounted time, not as steal: steal saw none of the
  keeper's 40 s, none of a stopped QEMU's 25 s, and none of the quiet
  build VM's 14 s. Where the host's load shows as steal, the same figure
  counts it. The claim says the standstill's length wherever it reached a
  second, so that a hold beside a standstill reads as one. Taken:
  REQ-BOOT-244, the prelude's `run_time`, `ran_since` and `spawns`, and the
  attacker's stillness counted in the same time. Only on a virtual machine
  (the processor's `hypervisor` flag; since hosttaken the test daemon's
  one judgement by every sign, handed to the claim): on a machine's own
  hardware there is no host, and a standstill there is the machine's own,
  so the clock counts (the coordinator's ruling (B), decision 0152 as
  amended).
- **What is taken off can only be lost time.** A processor idle while
  stopped is accounted idle, so only a standstill of every processor counts.
  A processor of the machine's own held from its timer, its interrupts off,
  would count too. The kernel calls both a soft lockup, and nothing these
  runs read tells the two apart. Every soft lockup they saw came with a
  stop by hand, and the keeper's came with its sibling guests' standstills.
- **The console's lock is the base's red that remains.** It failed 1 of 40
  asks on a quiet host and two in the stopped runs, and it is S's look's
  red. Its holder is 0484's: a workload unit's executor in its last close of
  the console, unrun among the workload's tasks. The attack units' last
  processes that outlived their stop in the stopped runs may be the same
  executors, but that was not read. Carriers: M4.248 (systemd 263) and
  M4.271 (A) (a workload unit's own share), laid as the block
  00-workloadweight: the lock is workloadweight's. Until it lands the claim
  may be red about once in forty asks on any host, which no host's figure
  excuses.
- **Not taken:** counting the claim's other bounds in running time (the
  outer bound, `RuntimeMaxSec=`, REQ-BOOT-224's sixty seconds). They failed
  where the host took half the machine's time as steal (64 threads), or
  where stops set off the kernel's stall reports beside a busy workload.
  Neither is the failing runs' load, where one boot held 40 of 40. Roadmap
  M4.300 carries them, with QEMU's serial line written off the processor's
  own thread.
- **Brief step 4:** nothing of the broken attack lived on in the keeper's
  run. In the stopped runs, with processes spinning in the workload, an
  attack unit's last process outlived the sixty seconds its claim gave it
  at its end. In seven asks of s2 it was still in the dead unit's group when
  the next ask began, and that ask failed at once, as REQ-BOOT-224 says it
  must. Whose process it was is not read: by the time the step looked, after
  its ask, the group was empty (s3). The mend's end waits for an attack's
  units already, for sixty seconds by the clock. Where they outlive it, the
  claim now says each process left, its name, state and kernel stack
  (REQ-BOOT-224), so that the next such run names it.
