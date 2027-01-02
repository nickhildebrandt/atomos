# 0522 -- The four slow tests' time again: the floor's count and the clock's first reading

**Date:** 2026-12-29
**Question:** Four effect tests landed above their time on `atomos-build24`
(decision D-20261226-1633, the coordinator's list `time-debts.tsv`):
`answered::the_names_a_router_answers_of_its_neighbour_fail_from_its_network_while_broken`
(level 929.6 s), `a_desk_trusts_the_instance_s_root_until_its_member_and_link_are_set_aside`
(397.9 s), `a_link_follows_the_dialling_end_to_its_next_way_out_and_back`
(303.8 s) and `every_page_of_the_manual_with_steps_for_stage_3_is_followed_as_written`
(409.3 s). Measurement 0434 placed most of their growth in the attacks
and left 88, 35, 21 and 15 s of it unplaced, and the clock's 2 to 10 s
to be set again after its keeper's restart (62 s on the manual's test)
unexplained. Where does each test's time go on today's develop, why does
the clock take so long to be set again, and which of it is the
product's to mend -- without a claim left out, a bound loosened or a
level raised?
**Answer:** Two waits of the product's own lay at every start: the
TPM's minimum counted day by day at a machine's first start, fourteen
commands a day where two do (16 to 24 s a start, behind the kernel's
resource manager), and the hypervisor's clock taken only at its eighth
reading, seven seconds after every start of the clock's keeper, by a
placeholder second of round trip -- the manual's and the answers test's
machines, whose servers do not answer, paid it at 11 and 16 starts a
run. Both are mended (the floor counted in one session; the hypervisor's
clock taken at its first reading once the clock is set and where no
server is written). Where they lay on a test's way, the test took less:
the answers test 1,298 s to 1,172 s on average, the manual 587 s to 550 s; the
desk and the link, whose way is the prober's start and rounds, moved
within their spread. No test is under its old level on the VMs measured,
whose times are not `atomos-build24`'s; what remains is the prober's
rounds and break rounds and the attacks (below).

---

## Input

- **QA's effect runs of 2026-12-29**, their records copied from the
  build VMs that ran them (each test's timeline, every program's
  timeline, every console of its machines, as `atomos-testkit`'s
  evidence keeps them): the S line's look `5d2f0fa96e`, part 1 of 4, on
  `atomos-build22` (QA's unit `atomos-qa-8-gate-20261229T023129-563688`:
  the answers test 1,151.5 s, the desk 562.7 s, the link 365.0 s) and
  develop's look after the P line, `bac338b08a`, part 2 of 2, on
  `atomos-build23` (`atomos-qa-9-gate-20261229T044827-2946133`: the desk
  621.9 s, the manual 597.2 s).
- **Every effect log of the four tests from 2026-12-28 on** (25 logs):
  the answers test 1,122 to 1,283 s, the desk 507 to 623 s, the link 342
  to 484 s, the manual 502 to 662 s.
- **The before and after runs,** 2026-12-29: the release profile, one
  test alone on one build VM, three runs each, before on develop
  `0028ffb716` and after on it with this change staged, on the same VM
  for both -- the answers test on `atomos-build19`, the desk on `-18`,
  the link on `-11`, the manual on `-2`; the test's own time (`finished
  in`) and its record, by
  [runs3.sh](0522-the-four-slow-tests-time-again/runs3.sh) (below). Each
  run's machine and time in
  [runs.log](0522-the-four-slow-tests-time-again/runs.log), its record as
  `before-<test>-<n>` and `after-<test>-<n>`, the first form's as
  `form1-<test>-<n>`.
- **The readers,** in [the record's
  lab](0522-the-four-slow-tests-time-again/), as they ran: `phases.py` (a
  record's phases from its programs' timelines), `costs.py` (each claim's
  time over every console of a record: held, by its `took=`, and broken,
  the seconds before its broken line; what it printed over QA's records,
  [costs-qa.out](0522-the-four-slow-tests-time-again/costs-qa.out)),
  `claims2.py` (a console's claims by size, and every gap of 2 s or more)
  and `rounds.py` (a machine's rounds of claims, the attacks apart, and the
  claims every round asked).
- **The hardware:** Azure `Standard_D64ads_v7` VMs, 64 vCPU of an AMD EPYC
  9V45, 251 GiB, QEMU 10.0.13 with KVM, `swtpm` 0.7.1 (`build-vms.md`);
  every tested machine one processor.

**Not reproducible:** the runs' records -- each test's timeline, every
program's timeline and every console of its machines -- are not in the
repository: QA's two (`qa-slook-build22`, 2.7 MB, and
`qa-devafter-build23`, 1.7 MB) and those of the before, after and first
form's runs (up to 4 MB each) are too large to keep beside the record,
and each is of its VM's load that day. The 25 effect logs of the four
tests are the pipeline's logs of other lanes' runs, kept outside the
repository. The record keeps their numbers; its lab holds the readers
and the script that makes such records again.

## Results

### Where each test's time goes today

Each claim's time summed over every console of the four records of
`atomos-build22` and `-23` (`costs.py`), largest first; "broken" is the
time a broken ask took before its verdict:

| Claim | All four tests | Held | Broken | Asks held |
| --- | ---: | ---: | ---: | ---: |
| `updates:clock_wait_unprivileged` | 153.2 | 106.0 | 47.2 | 17 |
| `exhaustion:fork_bomb` | 137.3 | 63.0 | 74.3 | 9 |
| `ingress:verdicts` | 117.9 | 99.9 | 18.0 | 11 |
| `firewall:answers/<network>` (the prober's) | 111.4 | 111.4 | -- | 8 |
| `exhaustion:memory_files` | 107.1 | 72.6 | 34.5 | 9 |
| `updates:floor` | 103.2 | 101.7 | 1.5 | 17 |
| `hardening:modules/needs_met` | 100.9 | 81.4 | 19.5 | 22 |
| `exhaustion:thread_bomb` | 95.0 | 17.5 | 77.5 | 9 |
| `exhaustion:file_descriptors` | 88.5 | 52.3 | 36.2 | 9 |
| `hardening:stops_reach_their_services` | 70.9 | 55.0 | 15.9 | 22 |
| `ingress:late_port/<network>` | 67.6 | 4.6 | 63.0 | 4 |

Beside the claims, two waits no claim shows:

- **The floor's count at a machine's first start.** Every first start of
  a machine that takes updates counts its TPM's minimum from the epoch,
  2026-01-01, to its version's day: 361 or 362 counts on 2026-12-28 and
  -29. Where the test stands in for atomos Setup (`atomos-test-setup nv`,
  before `sysinit.target`), that took 17.3 to 18.3 s of each start of the
  answers test's, the desk's and the link's ten machines, the boot held
  behind it; where it does not -- the manual's image, and the desk's on
  develop -- `atomos-update-raise.service` counted at the first start, in
  38.8 to 44.5 s, which `updates:floor` waited for (its 22 to 52 s).
- **The clock set again after its keeper's restart:** below.

### Why the clock takes seven seconds to be set again

`updates:clock_wait_unprivileged` stops the clock's keeper
(`atomos-time.service`), marks the kernel's clock unsynchronised,
restarts the floor's raise to see its wait, and starts the keeper again,
waiting for the clock to be set. On the manual's machine, a virtual
machine whose only source is the hypervisor's clock (decision 0207), the
keeper started at 63.6 s and said the clock synchronised at 70.6 s
(`atomos-time[3429]: keeping the clock from 0 server(s) ... and the
hypervisor's clock`; the steerer's `the clock is now synchronised` 7.0 s
later). Seven seconds is the hypervisor's clock's eighth reading, read a
second apart (`HYPERVISOR_EVERY`): the filter of a source still starting
up gives the selection half its longest round trip as its standard
deviation (decision 0153, item 6's third), and the hypervisor's clock, a source
read directly with no round trip, had a placeholder second there
(`atomos-ntp`'s `FixedMeasurementNoise::max_roundtrip`). A quarter of that
second alone fills the selection's interval of a quarter of a second, so
the clock was taken only once its filter left its start, at the eighth
reading. Its readings are off by a microsecond (`HYPERVISOR_ACCURACY`,
decision 0207: the guest's error in reading the host's clock).

The wait is the product's, and it is paid at every start of the keeper on
a virtual machine:

- each held `updates:clock_wait_unprivileged` where the clock was set as
  it began: 9.4 s on the answers test's router, 10.3 to 10.7 s on each of
  the manual's, 2.7 to 3.1 s where a server answers too (the link's and
  the desks', whose first answer counts at once);
- the broken asks that restart the keeper: `updates:clock_wait_unprivileged`
  (20.3 s), `time:synchronised` (8.9 s) and
  `hardening:running/atomos-time-wait.service` (7.1 s);
- a router's NTS server answers with the alarm (LI 3) until its clock is
  set again: the answers test's prober read the alarm eight times, 10 s,
  after `time:nts_served` was mended;
- every boot, whose clock is set at the eighth reading of the device.

### What does not take more time: the rounds after the attacks

Measurement 0434 guessed that a machine whose memory an attack filled
answers its next claims more slowly. The claims every round asked, their
`took=` summed (`rounds.py`): on the manual's machine 25.1 and 25.0 s in
the two rounds after the attack round of its boot, 16.2 and 15.5 s on
its reset and its reboot, and all of the difference is
`updates:clock_wait_unprivileged` (10.7 s against 1.4 s: on a fresh boot
the clock is not set yet as the claim begins, and it waits for nothing).
On the link's router the round after the attacks took 36.9 s against
52.1 s before them, every claim alike faster the second time. The
attacks slow nothing after them.

### The four leaves measurement 0434 left

0434's leaves -- 88.2, 35.4, 20.9 and 14.7 s -- are land3's whole time
less its old level, the attacks held and the attacks broken. The old
form's test kit kept no record (0434, "What grew, by phase"), so no
phase of the old form can be held against today's. What the records of
the new form show, claim by claim, is above; of it, what came with the
layers (`138a60913f`) beside the attacks is their other claims --
`layers:floor`, `layers:workload_bounded`, `layers:manager_share` and
the vault's falling back -- 1.9 to 3.3 s a test in timedebts1's records
of `fbcd013c92`, held and broken. Placed by those records, the leaves are
the parts every form had and that grow with the machine's load: the
floor's count (40 s a first start there, 17 to 45 s now), the clock's
seven seconds a keeper's start, and the boot.

## What was mended

1. **The floor's count, in one session** (`atomos-cryptography`'s
   `Tpm::nv_counted`, `atomos_tpm::nv::raised`). A day was counted as
   `nv::raised` asked it, by its code: the counter read -- its public
   area twice (`TPM2_NV_ReadPublic`), the parent's (`TPM2_ReadPublic`),
   the index's again, a session salted by the parent's key started,
   `TPM2_NV_Read`, the session flushed -- and counted, the same seven
   with `TPM2_NV_Increment`: fourteen commands a day, two of them salted
   sessions' starts. Now the
   counter is held to its Name once and counted on in one session: read,
   and while it holds less, counted and read again -- two commands a day.
   Each count still follows a read of the count before it, so nothing is
   counted past the day asked; a TPM that limits its rate of NV writes
   still ends the act, which Setup waits out and asks again from where it
   stands (`a_raise_counts_every_day_in_one_session_and_stops_at_the_day_asked`,
   `setup_waits_out_a_tpm_that_limits_its_nv_writes_by_the_time_it_names`).
2. **The hypervisor's clock taken at its first reading wherever nothing
   waits for it** (`atomos-ntp`'s `KalmanClockController::taken`,
   decision 0153 as amended 2026-12-29): once the clock is set -- a
   keeper started again in the boot, after which nothing is stepped --
   and where no server is written. Until the clock is set where servers
   are written, it still waits its eight readings, so that the servers'
   first answers take the boot's one step. While a slew runs, an
   estimate a starting filter is part of changes no frequency, which it
   would undo at each reading: such a filter follows no change of it.
   Its filter starts with the
   round trip it runs with, four times its accuracy, where a placeholder
   second stood. The Kalman filter still starts at the eighth sample;
   the quorum of operators and the steerer's bounds are unchanged. The
   controller's tests: an unset clock with servers written is stepped at
   the eighth reading and not at the seventh
   (`an_unset_clock_waits_for_the_hypervisor_s_eighth_reading_where_servers_are_written`);
   with no server written it is stepped at the first, and a clock set
   before is slewed from the first
   (`the_hypervisor_s_clock_is_taken_at_its_first_reading_where_nothing_waits_for_it`),
   and the slew so begun changes the frequency once in seven readings
   (`a_slew_begun_by_the_hypervisor_s_first_reading_is_left_to_run_while_its_filter_starts`);
   the synchroniser marks a guest with no server synchronised at its
   first reading, once stepped
   (`the_hypervisor_s_clock_alone_steps_the_clock_and_synchronises_it`,
   and the property over any offset up to five seconds either way).

   A first form took the hypervisor's clock at its first reading at
   every boot as well. It made the link's test slower: the router's clock
   was stepped to its host's time three seconds into the boot, before
   its servers -- the prober's, some 60 ms from the host -- answered, and
   from then on could only be slewed towards them, at 500 parts per
   million at most; the prober's first round, which asks the router's
   NTS server, waited 91 s where it had waited 16 s (`form1-link-2`
   against `before-link-2`), and the link took 442 to 459 s where it had
   taken 364 to 429 s. The boot's step was the servers' again in the
   form kept.
3. **The prober's flood waits for its client's lease alone**
   (`atomos-testd`'s `flood_withstood`). After leasing its client it
   waited twelve seconds more (`KNOWN_WITHIN`, "two of `atomos-ingress`'s
   rounds, and two seconds", set on 2026-12-15) for the ingress program to
   know the client -- a pause standing for an event, as measurement 0170
   found. Since 2026-12-17 the program's writer of the clients' table is
   woken by inotify on Kea's state directory, and Kea writes a lease
   before it answers: the acknowledgement the client waits for is the
   event, and the client asks again only a second into the flood. With
   the wait went the client's leasing beside the round's names, which
   was there to wait once a round; each flood leases its client itself.
   Measured by one run of the answers test on the same VM
   (`afterflood-answered-1`): its four flood asks took 19.2 s each where
   they took 25.1 s, the round's one pause beside the names gone too.
   That run's whole time,
   1,425 s, says nothing of the flood: `exhaustion:fork_bomb` alone took
   201 s of it, held and broken, against 129 s before, on a VM that had
   just built the block afresh -- a claim no mend here touches. The flood's test asserts the one wait left, the
   flood's first second.

## Before and after

The test's time, in seconds, three runs on one VM; the mean, the least
and the most:

| Test | Old level | Before | After |
| --- | ---: | ---: | ---: |
| answers | 929.6 | 1,297.5 (1,173.2 to 1,361.8) | 1,172.0 (1,073.2 to 1,248.0) |
| desk | 397.9 | 541.8 (481.2 to 591.7) | 532.5 (487.7 to 563.5) |
| link | 303.8 | 394.6 (363.7 to 429.2) | 417.5 (391.9 to 433.9) |
| manual | 409.3 | 586.6 (571.9 to 605.4) | 550.1 (472.8 to 593.3) |

The answers test was run four times after: its second run, 1,193.6 s,
failed `exhaustion:fork_bomb`'s mend in its break round ("the base could
not start a process 25 seconds into the attack while a fork bomb ran
above it", the VM's processors' pressure at 99 %), a claim neither mend
touches, and is not counted. These runs are of the two waits' mends; the
flood's (3, above) came after them and is measured apart.

The two waits mended, summed over every console of a run (`compare.py`;
the first run before against the first after, alike in the others):

| Test | The stand-in's count | The raise | The keeper's start to synchronised |
| --- | ---: | ---: | ---: |
| answers | 80.4 s to 29.5 s | 90.1 s to 19.6 s | 107.9 s to 0.7 s |
| desk | 74.9 s to 28.5 s | 25.8 s to 35.8 s | 30.7 s to 16.4 s |
| link | 37.9 s to 16.0 s | 9.8 s to 16.5 s | 8.2 s to 6.0 s |
| manual | 40.3 s to 14.5 s | 76.5 s to 20.5 s | 77.1 s to 0.3 s |

What the waits gave back reached the test's time only where they lay on
its way. On the manual's machine and the answers test's routers, whose
clocks have no server that answers, they did. On the desk's and the
link's they mostly did not: their machines now boot some 17 s sooner,
before the prober's world they ask the time of stands -- so a boot's
clock waits its eight readings for servers not up yet (6.4 to 6.5 s on
the desk's router), and the raise waits for the clock (8.1 to 8.6 s);
the prober's start and its rounds (25 to 40 s, and 70 to 140 s) are
the way those tests take. Their spread on one VM, 33 to 56 s, is larger
than what is left to gain there. The link's claims took 22 s more a run
after than before, in the claims that follow the machine's load
(`exhaustion:fork_bomb`, `hardening:modules/needs_met`,
`hardening:stops_reach_their_services`), none of them the time's.

No test is under its old level on these VMs; nor was any before, by 20
to 48 %. The old levels are `atomos-build24`'s, which only an effect run
on it judges.

### What remains

By the records of both sets: the prober's start (25 to 40 s a start)
and its rounds, in which `firewall:answers/<network>` takes 15 to 16 s
an ask (nmap's scan); the break round
the prober asks (the answers test's 290 s), whose carrier is
02-brokenasksend, not on develop; the attacks, held and broken
(`exhaustion:*`, some 70 s a round held); `ingress:verdicts` (some 9 s an
ask, its budgets' intervals); `hardening:modules/needs_met` (3.6 s an
ask, `modinfo` over compressed modules); and `ingress:late_port`'s
broken ask, which waits out its 60 s patience for a unit that never
starts: 62 to 64 s of each run of the answers test (roadmap M0.642).

The broken asks that start the clock's keeper again,
`time:synchronised` and `hardening:running/atomos-time-wait.service`,
took 9.3 and 6.3 s a run of the answers test before and 9.5 and 6.5 s of
the manual's; the restart is what breaks and mends them, and with the
clock taken at its first reading once set they take 0 to 2.2 s
(`after-manual-1`): nothing is left to mend in them.

## Reading against the decisions

- **D-20261226-1633 and rule 45:** no level raised, no bound loosened, no
  claim left out; every test is judged at its old level.
- **Decision 0153, item 4:** amended 2026-12-29 (its last paragraph):
  the hypervisor's clock is taken from its first reading once the clock
  is set and where no server is written; at a boot with servers written
  they keep the step, which the first form had taken from them.
- **Decision 0207:** its hypervisor's error of microseconds is what the
  start now takes; its step at the first reading the filter trusts, and
  the mark of synchronised after it, stand.
- **Decision 0078:** amended 2026-12-29, its cost line: two commands a
  day in one session, where its amendment of 12-26 counted fifteen. The
  minimum, its count and the refusal of an older version are unchanged.
- **Decision 0094 (the minimum's count at the installation):** unchanged;
  the count is the same, made with fewer commands.
- **Decision 0152 (the attack round at every start):** kept; nothing of it
  was changed.

## Reproducing

The readers and the runs' script are in [the record's
lab](0522-the-four-slow-tests-time-again/), the readers as they ran and
`runs3.sh` the lab's as it ran with the paths made the repository's:
`python3 -I docs/measurements/0522-the-four-slow-tests-time-again/costs.py
<record>...`, and so `phases.py <record>...`, `claims2.py <console>`,
`rounds.py <console> [--diff <round> <round>]` and `compare.py
<record>...`, over a run's records (`<record>` one test's record, a
`<console>` one of its `consoles/`); the runs by `bash
docs/measurements/0522-the-four-slow-tests-time-again/runs3.sh <label>
<test> 3` from the root of a checkout on a build machine, one test alone,
release builds, run [as a QEMU test is
run](README.md#running-a-records-commands).
