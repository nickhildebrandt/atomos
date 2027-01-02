# 0434 -- Where the four time debts of land3 went

**Date:** 2026-12-26
**Question:** land3 (`fbcd013c92`) landed with four effect tests red by
their time alone on `atomos-build24` (decision D-20261226-1633, the
coordinator's list `time-debts.tsv`): `answered::the_names_a_router_answers_of_its_neighbour_fail_from_its_network_while_broken`
1,285.4 s against its level of 929.6 s,
`a_desk_trusts_the_instance_s_root_until_its_member_and_link_are_set_aside`
572.1 s against 397.9 s, `a_link_follows_the_dialling_end_to_its_next_way_out_and_back`
383.3 s against 303.8 s, and `every_page_of_the_manual_with_steps_for_stage_3_is_followed_as_written`
583.7 s against 409.3 s. What grew -- the code, the machine, or both --
where in each test does the time go now, and what brings each back below
its level without a claim left out, a bound loosened or a level raised?
**Answer:** **The code, not the machine.** All four grew at the first
run of the line that brought the layers and their exhaustion attacks
(`foldtrain3`, 2026-12-25; on develop as `138a60913f` at 16:22),
by 30 to 66 % on the same machines that had run them short until then,
while develop's own runs on those machines beside them stayed short; after
that step the machines' medians lie within 4 to 12 % of each other, while
one machine's own runs spread by up to 39 %. build24 held land3 to the old
form's levels because no three of the new form's runs in a row there
agreed within the judge's band, not because it is slower. The attacks held
and broken are 74 to 92 % of each test's growth. Of each test's time today
three parts are carried elsewhere: the prober's start (the packed
hand-over, `26f2c05076`, for a next train); **the floor's first raise, some
40 s of every first start of a machine with updates, 15 TPM commands and
four programs started for each day since 2026-01-01** (an estimated 2 to
4 s in one process: roadmap M18.4's NV slice, the brief `01-tpmnv`, running
since 2026-12-26's evening; decision 0078's "within seconds for decades"
does not hold, amended); and the broken attacks' asks (the brief
`02-brokenasksend`, queued). With the three, the desk test comes below its
level, the link test 8 s above it, the manual 41 s and the answers test
191 s: the attack rounds they ask -- at every start of the run, which the
coordinator kept as a check on 2026-12-26 -- and growth this record does
not place, which the block `00-timedebts2` takes apart. A debt is paid
only by a test under its old level. The one mend tried here -- an
attack's units let go together
-- left the fork bomb unbounded for 47 s and failed the claim after it; it
was taken back.

---

## Input

**Not reproducible:** the 69 landings' effect logs the first input names
are the pipeline's logs of other lanes' runs, kept by the coordination
outside the repository, and are not brought here; what the reader
printed of them is in the record's lab. land3's own records of QA's run
are not in the repository either, nor the reruns' records and logs named
below.

- **The landings' effect logs,** every `*effect*.log` of the landing runs
  that gives the stage's QEMU tests with their times, from 2026-12-24
  15:10 (the first landing run after the desk test joined the four) to
  land3's (2026-12-26 13:00): 69 logs. Six are
  left out, by name and with their figures in what the reader printed: two
  whose tests were cut short (one of the four under 100 s), the run its log
  names cut (`hermeticdns2-effect-cut`, 550 to 609 s each), and the three
  runs of the `answerchannel` lane, which carried content of its own (its
  answers test 559 to 1,415 s, its desk test 741 to 976 s). The reader
  [machines.py](0434-where-the-four-time-debts-of-land3-went/machines.py)
  and what it printed
  ([machines.out](0434-where-the-four-time-debts-of-land3-went/machines.out))
  are in the record's lab, as they ran, the folder of the effect logs given
  as `EFFECT_LOGS`.
- **land3's own records:** the effect run of `fbcd013c92` on
  `atomos-build24` (QA's unit `atomos-qa-10-gate-20261226T115626-1071009`,
  202 tests, up to 21 at a time), each test's record as
  `atomos-testkit`'s evidence keeps it: its timeline, every program's
  timeline, and every console of its machines, where `atomos-testd` says
  each claim it answers with its `took=` in milliseconds and each broken
  ask at the kernel's time.
- **The same tree again,** `fbcd013c92`, the four tests at once, four times
  on `atomos-build14`, from a checkout of it, run [as a QEMU test is
  run](README.md#running-a-records-commands) but in the test profile
  (below), the records copied home
  (`timedebts1-measure/before-<n>-build14/`, 1.2 to 1.4 MB each, not in the
  repository):

  ```
  cargo test --locked -p atomos-cli --features qemu --test qemu -- --exact \
    answered::the_names_a_router_answers_of_its_neighbour_fail_from_its_network_while_broken \
    a_desk_trusts_the_instance_s_root_until_its_member_and_link_are_set_aside \
    a_link_follows_the_dialling_end_to_its_next_way_out_and_back \
    every_page_of_the_manual_with_steps_for_stage_3_is_followed_as_written \
    --test-threads=4
  ```

  These reruns do not follow the method the brief asked for (one test alone
  on a machine, release builds): they ran four tests at once, in the test
  profile (unoptimised, with debug information; land3's effect stage ran
  release builds), on a Spot VM other lanes were loading, and the same tree
  spread by 32 % between them. They prove no difference between trees or
  machines; they show where a test's time goes, phase by phase, and the
  effect logs carry every comparison.
- **The tree before the step,** develop at `9a4eb681d9` (2026-12-25 15:48,
  the last before the layers landed), the same four tests by the same
  command from a worktree of it on `atomos-build14`, started together with
  before-4 of `fbcd013c92`; its test kit keeps no records, so its log alone
  (`timedebts1-older-2.log`, 17087 bytes, SHA-256
  `e2b6354b22c6bc7cad0bc011942d03d398925f9ef88f0c0857aa2be5b1655878`, not in
  the repository) says what it took. A run before it, of `f461673cae`
  (16:22, the layers landed, taken for the tree before the step by mistake),
  failed the answers and the link test on the fork bomb's claim of then,
  since mended (`ec7c3cdfcb`), and is not used (`timedebts1-older-1.log`).
- **Three probes of the floor's raise** on build VMs, outside a tested
  machine ([e1.sh](0434-where-the-four-time-debts-of-land3-went/e1.sh),
  [e2.sh](0434-where-the-four-time-debts-of-land3-went/e2.sh),
  [e3.sh](0434-where-the-four-time-debts-of-land3-went/e3.sh), the lab's as
  they ran, and
  [e3.log](0434-where-the-four-time-debts-of-land3-went/e3.log); the logs of
  e1 and e2, 7274 and 6695 bytes, SHA-256
  `8e265b76c9fc8dfa4f4b56c76ead9fbe3054d66c4eea2d1dd72b8de070b122ba` and
  `71d351ac6c7a2eaecfe28403e7b61ecdd7453b8686b1c282f31da13332c4caa5`, are
  not in the repository), run from the root of a checkout of the block as
  `bash docs/measurements/0434-where-the-four-time-debts-of-land3-went/e1.sh`,
  and so `e2.sh` and `e3.sh`.
- **The hardware:** Azure `Standard_D64ads_v7` VMs, 64 vCPU of an AMD EPYC
  9V45, 251 GiB, the tests' files on four local NVMe disks in RAID 0, Debian
  13's kernel 6.12.122 (cloud), QEMU 10.0.13 with KVM, `swtpm` 0.7.1
  (`build-vms.md`); `atomos-build24` pay-as-you-go and QA's, `atomos-build14`
  a Spot VM that other lanes share. Every tested machine has one processor,
  the routers of these tests 16 GiB, the desks 1 GiB.

## Results

### The code grew, on every machine alike

The median of each test's time, its range in brackets, by machine and
form: the old form on develop's lines up to 2026-12-25 14:00, the new form
on the lines carrying the layers from `foldtrain3`'s first run on, and
develop's own runs beside the new form:

| Form | Machine | Runs | answered | desk | link | manual |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| old | build17 | 14 | 927 [873-963] | 398 [380-424] | 301 [291-315] | 410 [388-419] |
| old | build23 | 4 | 887 [860-983] | 398 [396-424] | 301 [296-306] | 395 [390-404] |
| old | build7 | 4 | 881 [822-930] | 378 [367-452] | 287 [270-302] | 403 [395-418] |
| old | build9 | 1 | 874 | 456 | 292 | 393 |
| new | build17 | 10 | 1,292 [1,144-1,387] | 625 [575-674] | 392 [365-486] | 641 [580-714] |
| new | build22 | 6 | 1,305 [1,224-1,447] | 659 [580-685] | 384 [361-464] | 654 [618-700] |
| new | build23 | 4 | 1,276 [1,230-1,301] | 609 [575-680] | 427 [382-485] | 636 [627-659] |
| new | build24 | 5 | 1,323 [1,156-1,468] | 609 [572-702] | 383 [334-435] | 614 [578-727] |
| new | build9 | 13 | 1,269 [1,184-1,444] | 605 [548-671] | 403 [355-492] | 651 [603-701] |
| develop beside the new | build17 | 1 | 932 | 374 | 300 | 393 |
| develop beside the new | build9 | 1 | 892 | 399 | 288 | 390 |

On the three machines that ran both forms the new one took 30 to 66 % more
(build17: +39, +57, +30, +56 %; build23: +44, +53, +42, +61 %; build9: +45,
+33, +38, +66 %, the four tests in the table's order), and develop's runs on
build17 and build9 in the same hours stayed at the old times: what grew is
the code. The new form's medians lie within 4.3 % (answered), 8.9 %
(desk), 11.5 % (link) and 6.5 % (manual) of each other across five
machines, while one
machine's own runs of it spread by up to 39 % (build9's link test, 355 to
492 s).

### Why build24 held land3 to the old form's levels

The time judge (`atomos-ci`'s `judge`) holds a test to the median of its
passing runs in the history of the user that ran it, on that machine,
since its level last moved; it moves the level only where three runs in a
row each lie more than three spreads above it and within three spreads of
each other. land3's verdicts give build24's spread: 0.0386 in the
logarithm for all four (`+8.4 spreads` at 1,285.4 s against 929.6 s), so
three runs must agree within 12 %. The new form's runs on build24 in the
logs above, in order, are 1,468.4, 1,155.8, 1,326.6, 1,323.0 and 1,285.4 s
(answered), 608.6, 618.7, 701.7, 588.3 and 572.1 s (desk), 358.1, 435.1,
333.6, 409.8 and 383.3 s (link), 698.9, 614.0, 726.9, 577.8 and 583.7 s
(manual), all of them QA's runs (`atomos-qa-10-gate-*`) and so of one
history. No three in a row of the desk's and the manual's agree within
12 %; the link's 333.6 s was judged 2.8 spreads above its level of then
(301.6 s), not more than three; and land2's run of the answers test failed,
which judges no time and leaves it out of the three, so that
land3's three were 1,155.8, 1,326.6 and 1,285.4 s, 14.8 % apart. The level
is the old form's because the new form's runs spread more widely than the
judge's band, not because build24 runs slower: on build17, which ran the
new form ten times in the logs above,
`foldtraini`'s run of 2026-12-26 15:15 was held to levels already moved to
1,300.0, 641.6, 391.5 and 699.5 s. No judge needs to hold a test to its
machine more than it does.

### What grew, by phase

The levels build24 held land3 to are the old form's times; the record of
the old form holds no consoles (its test kit kept none), so what grew is
read as land3's whole time less its level, against the phases that came
with the layers -- the attacks held and the attacks broken, both new with
`138a60913f`'s exhaustion catalogue; the prober's start, the floor's raise
and the clock's wait were claims and steps of the old form too:

| Test | Level | land3 | Grew | Attacks held | Attacks broken | Not placed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| answered | 929.6 | 1,285.4 | +355.8 | 108.6 | 159.0 | 88.2 |
| desk | 397.9 | 572.1 | +174.2 | 29.6 | 109.2 | 35.4 |
| link | 303.8 | 383.3 | +79.5 | 58.6 | -- | 20.9 |
| manual | 409.3 | 583.7 | +174.4 | 55.3 | 104.4 | 14.7 |

The attacks are 74 % (link) to 92 % (manual) of the growth. What is not
placed is what the old form's phases may have grown by beside them -- a machine
whose memory an attack has filled and whose caches it has emptied answers
its next claims more slowly -- and was not taken apart here; the block
`00-timedebts2` takes it apart. The old form's tree, `9a4eb681d9`, started
on build14 together with `fbcd013c92` (before-4), ran its four tests in
1,143.7 s, the answers test ending last, where `fbcd013c92`'s took
1,562.9 s; eight tests on one loaded VM in the test profile, whose own
spread is 32 %, prove no difference, and its test kit keeps no record to
split.

### Where each test's time goes now

The parts each test's record holds, on the consoles of the machine under
test and in `atomos test`'s own timeline: the prober's start (the phase
"Start the prober"), the claim `updates:floor` waiting for the floor's
first raise, the attack rounds held (`exhaustion:*` and
`layers:lower_layers_serve`, summed by `took=`), the broken attacks' asks
of the breaking run (the seconds before each `TESTD broken failed
exhaustion:*`), and `updates:clock_wait_unprivileged`, which waits for the
clock's keeper to set the clock again after it stopped it. The machines
beside the tested one (gateways, neighbours) are not counted.

| Test | Run | Whole | Prober starts | Floor's first raise | Attacks held | Attacks broken | Clock again |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| answered | land3, build24 | 1,284.8 | 92.0 (2) | 47.5 (2) | 108.6 | 159.0 | 18.8 |
| answered | before-1, build14 | 1,312.6 | 116.0 (2) | 66.7 (2) | 108.5 | 179.2 | 20.9 |
| answered | before-2, build14 | 1,571.8 | 124.2 (2) | 60.9 (2) | 179.5 | 209.1 | 20.0 |
| answered | before-3, build14 | 1,485.0 | 124.6 (2) | 74.4 (2) | 144.1 | 194.8 | 21.4 |
| answered | before-4, build14 | 1,562.3 | 166.4 (2) | 88.9 (2) | 148.6 | 220.6 | 19.4 |
| desk | land3, build24 | 571.6 | 99.8 (2) | 68.1 (2) | 29.6 | 109.2 | 5.6 |
| desk | before-1, build14 | 639.0 | 109.2 (2) | 64.7 (2) | 29.6 | 123.2 | 5.3 |
| desk | before-2, build14 | 746.4 | 118.8 (2) | 79.0 (2) | 36.8 | 112.9 | 4.6 |
| desk | before-3, build14 | 716.6 | 129.4 (2) | 81.3 (2) | 51.8 | 112.6 | 5.8 |
| desk | before-4, build14 | 770.8 | 119.4 (2) | 72.0 (2) | 39.6 | 115.5 | 5.5 |
| link | land3, build24 | 383.0 | 57.2 (1) | 37.9 (1) | 58.6 | -- | 4.5 |
| link | before-1, build14 | 442.4 | 72.3 (1) | 35.5 (1) | 49.2 | -- | 4.3 |
| link | before-2, build14 | 532.4 (red) | 79.7 (1) | 76.1 (2) | 143.0 | -- | 5.7 |
| link | before-3, build14 | 560.0 | 85.2 (1) | 45.6 (1) | 62.0 | -- | 4.7 |
| link | before-4, build14 | 585.1 | 67.2 (1) | 49.4 (1) | 84.0 | -- | 4.8 |
| manual | land3, build24 | 583.2 | -- | 69.8 (2) | 55.3 | 104.4 | 62.1 |
| manual | before-1, build14 | 603.4 | -- | 69.1 (2) | 75.6 | 109.6 | 61.4 |
| manual | before-2, build14 | 686.0 | -- | 91.0 (2) | 72.5 | 111.9 | 61.3 |
| manual | before-3, build14 | 709.4 | -- | 81.7 (2) | 77.7 | 124.1 | 60.3 |
| manual | before-4, build14 | 708.1 | -- | 106.0 (2) | 68.4 | 115.0 | 58.4 |

before-1 began on build14 at a load of 0.16 a core, before-2 at 2.12 and
before-3 at 1.43 (other lanes' work), before-4 together with the old
form's tree: the same tree ran up to 32 % longer under load (the link
test's 585.1 s against 442.4 s). The reruns are test-profile builds and
land3's release builds, so the prober's start, a program of the host, is
slower in every rerun; build14 against build24 is read from the effect
logs above, release builds all. In before-2 the link
test failed its fork bomb's claim -- "the base could not start a process 25
seconds into the attack while a fork bomb ran above it" -- the base's
programs waiting on the C library's mapping lock the bomb's tasks queue on,
which `breakwaits` found and mends (its report, section 6). It is a red of
the base `fbcd013c92`, not of this record's.

### The floor's first raise is its programs and its commands

A machine's first start raises its TPM's counter of the minimum version
(decision 0078) from the epoch's day, 2026-01-01, to the day of the version
that runs: 359 increments on 2026-12-26, one more each day after. The
raise's unit counts them as generated shell does (`atomos-image`'s
`counter_raise_commands`): each day `tpm2_nvread`, `od` and `tr` read the
counter, and `tpm2_nvincrement` counts it once. In land3's effect 131 first
starts raised it, each in 34.9 to 70.6 s, 40.4 s the median, of which 8.0
to 14.0 s was the processor's (systemd's "Consumed ... CPU time" of the
unit) -- 5,381 of the stage's test-seconds -- and `updates:floor` waits
for it. Measured on build VMs with `swtpm` 0.7.1 and `tpm2-tools` 5.7:

| Counted | 359 days | A day |
| --- | ---: | ---: |
| as the unit counts, `swtpm`'s state on the NVMe (`atomos-build19`, `e2.sh`) | 14.1 s | 39.4 ms |
| `tpm2_nvincrement` alone (`atomos-build10`, `e1.sh`) | -- | 15.8 to 22.8 ms |
| `tpm2_nvread` alone (`atomos-build10`, `e1.sh`) | -- | 10.9 to 24.4 ms |
| `TPM2_NV_Increment` sent on one connection, each answer read before the next (`atomos-build19`, `e2.sh`) | 0.034 s | 0.09 ms |

The TPM's own work, its state written and its answer read are a tenth of a
millisecond a day; `swtpm`'s own calls on its state files (`strace` in
`e1.sh`: 426 of them, 25 ms in all on the NVMe) are well under that. What a
day costs is what the programs do around the one increment. Counted at their TCTI (`e3.sh`,
`atomos-build21`), `tpm2_nvread` sends nine TPM commands
(`TPM2_GetCapability` twice, `TPM2_StartAuthSession`, `TPM2_NV_ReadPublic`
four times, `TPM2_NV_Read`, `TPM2_FlushContext`) and `tpm2_nvincrement` six
(`TPM2_GetCapability`, `TPM2_StartAuthSession`, `TPM2_NV_ReadPublic` twice,
`TPM2_NV_Increment`, `TPM2_FlushContext`): 15 commands a day where one
counts it, besides four programs started.

On the tested machine a day takes 97 to 197 ms, of which 22 to 39 ms is the
processor's; the rest is waiting, which this record did not take apart --
on the guest's TPM driver and QEMU's `tpm-crb`, which hand each command to
`swtpm` and back, or on the host. **An estimate, not a measurement:**
where that waiting falls by the command, a raise counted by one process
through one TPM context -- one `TPM2_NV_Increment` a day, as `e2.sh` sends
it -- waits one fifteenth of it and starts no program, 1.8 to 3.8 s a first
start against 34.9 to 70.6 s. That is what M18.4's NV slice builds into
`atomos-tpm` for the floor, the proven record, the clock and the brake's
anchor (the brief `01-tpmnv`, running since 2026-12-26's evening and
moving the floor's raise into one process of `atomos-update`); its sessions may cost more commands than
`e2.sh`'s password session. Nothing is counted twice: an increment's answer
is read before the next is sent, as the unit reads the counter before each
today.

### The attack round at every start of the run

Each attack held, summed by `took=` for each start of the machine under
test in land3's records (a new start where the kernel's time begins
again):

| Test | First start | Later starts of the run |
| --- | ---: | --- |
| answered | 58.7 | 49.9 (the breaking run's boot) |
| desk | 14.4 | 15.2 (the breaking run's boot) |
| link | 58.6 | -- |
| manual | 15.5 | 12.8 and 12.8 (its reset and its reboot), 14.3 (the breaking run's boot) |

`atomos test` hands every start of the machine it tests the credential
`atomos.attacks=asked` (`atomos-cli`'s `testing/booting.rs`), the breaking
run's start among them, and a reset or a reboot keeps the machine's
credentials, so its daemon asks the whole round at each: decision 0152's
round "where a start asks for it", and a check that the bounds hold again
after a restart. Asked once a test, the answers test would wait 50 s less,
the desk 15 s, the manual 40 s -- and check less: effecttimes' report
counted it among the savings that drop a check, and the coordinator kept
the attacks on every restart (2026-12-26, 11:00). They stay in what
follows.

### An attack's units let go together: refuted

The fork bomb's claim (`exhaustion:fork_bomb`, four units in the workload)
took 12.0, 18.3 and 21.5 s on the routers of 16 GiB of these four tests in
land3's effect (up to 43.0 s on other tests' routers there) and 1.4 to
2.0 s on the desks of 1 GiB; on the link test's gateway its third
unit was started 15.7 s after its second, while the first two bombed. Held
at a named pipe until every unit had started and then let go together
(`gate-refuted.patch` in `timedebts1-measure/`), the four bombs on the link
test's gateway met no bound for 46.7 s (the first fork the pids controller
refused at 186.5 s of the boot, the units started at 139.8 s;
`atomos-build10`, the four tests at once), and the claim's cleanup of four
full bombs outlasted its asks of systemd, so that the next claim found
`atomos-attack-1.service` still loaded and failed: the answers and the link
test red. One run on another machine does not say why the bombs ramped
more slowly; that the next claim failed is enough to take the change back.
It warns of one thing a larger bomb would meet as well: the cleanup's five
seconds for systemd's stop.

## What brings each back

The seconds each carrier would take off land3's run, and where the test
would then stand against build24's level. The prober's start is
effecttimes' measurement (about 21 s a start with the packed hand-over,
three runs each on `atomos-build21`); the floor's is the estimate above,
3 s left of each first raise; the broken asks' is the bound the brief
`02-brokenasksend` sets (from land2's consoles: the asks of the attacks
that can show an earlier proof, less their held time).

| Test | Level | Now | Packed hand-over (next train) | Raise in one process (est.; running) | Broken asks end at their proof (queued) | Then | Against the level |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| answered | 929.6 | 1,284.8 | -50 | -41 | at most -73 | about 1,121 | +191 |
| desk | 397.9 | 571.6 | -58 | -62 | at most -69 | about 383 | -15 |
| link | 303.8 | 383.0 | -36 | -35 | -- | about 312 | +8 |
| manual | 409.3 | 583.2 | -- | -64 | at most -69 | about 450 | +41 |

- **The packed hand-over** (`26f2c05076`, `breakwaits`, committed on
  2026-12-26 08:45; the coordinator puts it into a next train).
- **The raise in one process:** M18.4's NV slice (`01-tpmnv`), running
  since 2026-12-26's evening.
- **Broken asks end at their first proof** (`02-brokenasksend`, queued
  behind `breakwaits` and `foldtrain4`).
- **Left above the level:** the answers test's 191 s are about its attack
  rounds (108.6 s on its two starts) and the 88 s of its growth not placed
  (see "What grew, by phase"); the manual's 41 s are less than its rounds
  (55.3 s on four starts), the link's 8 s less than its one (58.6 s). The
  rounds are checks decision 0152 asks for and the coordinator kept. The
  clock set again after each start (`updates:clock_wait_unprivileged`:
  9.4 s a start on the answers test's router, 10.3 s on each of the
  manual's six, 1.9 to 2.9 s on the link's router and the desks) was a
  claim of the old form as well and was not taken apart here. The block
  `00-timedebts2` takes apart the growth not placed and the clock's wait
  and mends the product where the cause is atomos's; the debts stay open
  until each test is under its old level -- a level the judge moves does
  not pay one.

## Reading against the decisions

- **Decision 0078** ("The encoding: a day, from 2026-01-01") reckons an
  increment through
  `tpm2-tools` at 9 ms on `swtpm` and says "a day's count stays within
  seconds for decades". On the tested machines it takes 35 to 71 s at 359
  days, and grows by 0.1 to 0.2 s a day: the decision counted one program's
  start a day, where the unit starts four and sends 15 commands. Its day's
  granularity stands; its cost line does not, and is amended (2026-12-26)
  to say so; its "every command that reaches the TPM is `tpm2-tools`" is
  what R-52's `atomos-tpm` replaces.
- **Decision 0152** (the attack round, amended 2026-12-25): its round is
  asked "where a start asks for it", and `atomos test` asks it at every
  start of its run, the breaking run's included; its sentence "after the
  other claims and before the breaking run" names the first start's order
  and could say so.
- **Decision 0153** (atomos-time): nothing here says why the clock takes 2
  to 10 s to be set again after its keeper's restart.

## Reproducing

The readers and probes are in [the record's
lab](0434-where-the-four-time-debts-of-land3-went/), as they ran, with
the paths made the repository's: `machines.py` over the effect logs (as
of land3's), `split.py` over a test's record (`python3 -I split.py
<record>/<test> ...`), `gaps.py` and `claims.py` over a console, and the
three TPM probes, each run on a build VM from a checkout of the block as
`bash -c "$(cat e<n>.sh)"`.
