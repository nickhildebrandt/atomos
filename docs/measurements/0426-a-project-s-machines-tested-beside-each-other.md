# 0426 -- A project's machines tested beside each other

**Date:** 2026-12-26 and 27
**Question:** The project test of two machines,
`atomos_test_boots_a_project_s_machines_beside_each_other`, took 1,166 to
1,244 s on a build machine (measurement 0342). It runs in every effect run,
three times a landing. Its two machines, a router and a desk, were tested
one after the other; each test boots its machine with the other beside it
and the prober. They are now tested beside each other, as many at once as
the host's free memory and idle processors carry (rule 3.3, roadmap
M0.146). How long does the test take, and where does its time go, before
and after?
**Answer:** **About a quarter shorter on the mean, where the host has
room.** Three runs each, before and after in turn, on one build machine
that other work kept 55 to 96 % busy:
- Before: 1,198.6, 2,321.6 and 1,858.8 s, a mean of **1,793.0 s**.
- After: 1,199.2, 1,489.6 and 1,417.2 s, a mean of **1,368.7 s**
  (-424.3 s, -24 %).
- In two of the three after runs the sizing found the room and tested both
  machines at once. Both passed: 1,489.6 and 1,417.2 s, against 1,858.8 s
  for the one before run that passed, on a quieter host (-405 s, -22 %).
- In after run 1, the plan found 3 of the 64 processors idle and tested
  them one after the other. That run took what before run 1 took, 1,199 s.

Every red here is the router's `exhaustion:fork_bomb` claim, which allows
its fork bomb 10 s, on the base and on this change alike. It failed in
before run 1 and after run 1 in the first round, so the router's
disturbances did not run and both took 1,199 s. It failed four times in
before run 2's disturbances, each asked again (section 5).

---

## 1. Input and hardware

- **Host:** `atomos-build3`, a Standard_D64ads_v7 Azure Spot VM: 64
  processors (AMD EPYC 9V45), 251 GiB, Debian 13, kernel 6.12.122, QEMU
  10.0.13. Every run was pinned to it (`VM_HOST=atomos-build3`). The host
  is the pool's, and other lanes' builds and gates ran on it throughout.
  No host could be held for these runs alone: at 00:50, the 15 pool VMs
  this lane may use stood at a 1-minute load of 74 to 343, 1.2 to 5.4 a
  processor.
- **Host record:** beside each run, every 15 s, the host's
  `/proc/loadavg`, the first line of `/proc/stat`, `MemAvailable`, and the
  first lines of `/proc/pressure/cpu` and `/proc/pressure/memory`. From
  these come the load and the busy share in section 3: the share of the
  run's time that the processors spent neither idle nor waiting for I/O.
- **The test:** `atomos_test_boots_a_project_s_machines_beside_each_other`
  in `crates/atomos-cli/tests/qemu.rs`, at `ATOMOS_TIER=commit`, as the
  effect stage runs it. It boots these machines, each with its TPM:
  - the router at 16 GiB, the floor its claims need;
  - the desk at 1,280 MiB;
  - the prober at 1,536 MiB.

  Each machine's test boots its image, the other machine and the prober:
  19,200 MiB and 6 processors a test.
- **Before:** the base `54d95e168f` (tree `63fa2b8df7`). The run took the
  block's tree by its files, not its index. So for each before run, the
  files were reverted to the base until the copy had reached the host, and
  restored after it. Each time, the host held none of the change's new
  files, and the restored tree matched the change byte for byte.
- **After:** that base with this change.
  - Runs 2 and 3: trees `391b2e220f` and `e634e8f7ce`, which differ only
    in `docs/cli.md`.
  - Run 1: tree `4b44c743c1`. It is older by two edits, neither of which
    this test reaches. One is the plan's `--parallel` bound, which a number
    not below the width did not say as the person's. The other is the plan
    asserted before the verdict.

## 2. Method

On atomos-build3, [as a QEMU test is run](README.md#running-a-records-commands):

```text
ATOMOS_TIER=commit cargo test --locked \
  -p atomos-cli --features qemu --test qemu -- \
  atomos_test_boots_a_project_s_machines_beside_each_other --exact --nocapture
```

The runs alternated: before 1, after 1, before 2, after 2, before 3, after 3.
That way a drift in the host's load reaches both sides alike.

Each run's record gives the routes: the timeline that every `atomos`
command writes, kept in the test's record as `programs/*.json`. They give
the time of each machine's build, each test, each disturbance and the whole
`atomos test` command, and whether the two tests overlapped.

A test that fails prints what `atomos test` said, which holds the plan. A
test that passes asserts the plan before its verdict:
- it was said before the first boot;
- it is either "all at once", or one at a time with what two at once could
  need above what was free or idle.

QEMU's own memory, read on the host while the machines ran in the earlier
runs (section 6), was 33 to 42 MiB resident beyond each guest's memory, and
7 to 8 MiB for each `swtpm`. That gives the 64 MiB that the sizing adds for
every machine a test boots (`HYPERVISOR`).

## 3. Results

Seconds. "First test" is when the first test began, after the builds;
"verdict" is the test's own. "Busy" is the host's busy share over the run.

| Run | Started | `atomos test` | First test | Router's test | Desk's test | At once | Host load (1 min), mean / max | Busy | Verdict |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | ---: | --- |
| Before 1 | 23:00 | 1,198.6 | 165.6 | 397.7 | 614.9 | no | 170 / 320 | 95 % | failed: fork_bomb in the first round |
| After 1 | 23:28 | 1,199.2 | 188.7 | 400.5 | 588.8 | no: 3 of 64 idle | 152 / 271 | 96 % | failed: fork_bomb in the first round |
| Before 2 | 23:55 | 2,321.6 | 125.6 | 1,685.6 | 488.9 | no | 152 / 528 | 78 % | failed: fork_bomb four times in the disturbances |
| After 2 | 00:41 | **1,489.6** | 71.7 | 1,399.5 | 568.9 | yes | 93 / 215 | 74 % | passed |
| Before 3 | 01:12 | **1,858.8** | 84.1 | 1,297.5 | 461.3 | no | 68 / 178 | 55 % | passed |
| After 3 | 01:49 | **1,417.2** | 93.6 | 1,306.9 | 552.4 | yes | 103 / 250 | 74 % | passed |

| | Before | After | Change |
| --- | ---: | ---: | ---: |
| Mean, all three runs | 1,793.0 | 1,368.7 | -424.3 (-24 %) |
| Mean, runs 2 and 3 (every disturbance run) | 2,090.2 | 1,453.4 | -636.8 (-30 %) |
| Passed runs | 1,858.8 (one) | 1,453.4 (two) | -405.4 (-22 %) |

After run 1's plan, as the test printed it:

```text
note: The machines' tests run one at a time, the longest first: router, then desk-whose-name-is-as-long-as-a-label-of-the-dns-may-ever-be-xx -- 2 at once could need 6 processors, and 3 of the 64 are idle
```

Every run's machines held every claim but the fork bomb and its
consequences.

## 4. Where the time goes

The command builds the machines one after another: router, desk and
prober, 72 to 189 s until the first test. Then it tests them.

The router's test is the long one:
- the prober started, 49 to 109 s;
- its answers from inside;
- five disturbances, each asking every claim again, 1,025 to 1,359 s where
  all ran.

The desk's test is 461 to 615 s.

Before, the command was the builds, plus the router's test, plus the
desk's. In after runs 2 and 3 it was the builds and the router's test, with
the desk's run inside it. The desk's test, a quarter of the command, is no
longer added. What is not saved:

- **The router's test beside the desk's.** The router's test alone took
  1,297.5 s on a host 55 % busy (before run 3). Beside the desk's on a host
  74 % busy it took 1,399.5 and 1,306.9 s. Six QEMUs share the host's
  processors with each other and with everything else on it.
- **The prober's build for each test.** Each test builds its prober from
  the shared cache, one after the other: 8.7 and 10.5 s in after run 3.
  The second test starts about 11 s after the first.
- **The builds,** one after another as before.

## 5. The fork bomb

`exhaustion:fork_bomb` gives its bomb 10 s to meet one of the workload
slice's bounds. It failed in the base's runs and in this change's alike:
- once in the first round of before run 1 and of after run 1, tested one
  after the other in both;
- four times in before run 2's disturbances, while the frames were delayed
  and lost and after the reboot. Each was asked again with its 60 s limit,
  and the router's test took 1,685.6 s.

The runs at once, after runs 2 and 3, held it every time. As in the
earlier runs (section 6), its time to a bound follows the host's load, and
it is a claim with a time limit at the edge of what a busy host gives it.

## 6. The earlier runs: processors counted as there

Before this measurement, the sizing counted the processors this process
may run on (`available_parallelism`) as if they were idle. On the same
host, three runs each, not alternating. Each after run tested both machines
at once.

| Run | `atomos test` | Host | Verdict |
| --- | ---: | --- | --- |
| Before 1 | 1,687.7 | quiet: a load of 0.02 a processor at the start, 1.73 at the end | passed |
| Before 2 | 2,219.3 (the test's) | a load of 1.71 a processor at the start, 0.93 at the end | failed: fork_bomb |
| Before 3 | 2,128.8 | load 101 / 198, mean / max | passed |
| Earlier after | 1,379.9 | quiet: a load of 0.75 a processor at the start, 0.79 at the end | passed |
| After 1 | 756.4 | load 224 / 478, 100 % busy | failed: fork_bomb in the first round |
| After 2 | 2,151.4 | load 176 / 437, 90 % busy | failed: fork_bomb twice, then 6 claims after the cables |
| After 3 | 1,687.7 | load 128 / 564, 74 % busy | failed: fork_bomb once |

The "earlier after" run took this change before it was finished, with the
same scheduling. After run 2's six further reds came from the fork bomb's
clean-up. It logged about 11,700 lines of systemd killing the bomb's shells
into the router's journal, which is kept in memory. That rotated the
boot's kernel lines out of it, so the claims that read them failed:
`hardening:kernel/init_on_alloc`, `init_on_free`, `iommu_strict`,
`iommu_translated`, `boot:machine_id_kept` and `target:root/hash_driver`.

On a host 90 to 100 % busy, two tests at once shared busy processors. The
sizing now counts the processors idle, as after run 1 above shows.

## 7. What is left

- **A sample of two seconds.** The processors idle are read once, over two
  seconds before the first boot, and the tests then last twenty minutes
  while the host's load moves. In the host record of after run 1, the busy
  share of each 15 s ranged from 77 to 100 %. In after runs 2 and 3 it
  ranged from 0 to 100 %. A lull lets two tests start that a burst
  afterwards slows down, and a burst at the start keeps one test at a time
  for the whole run.
- **The builds one after another**, 72 to 189 s.
- **Disturbances and variants beside each other.** Rule 3.3 names them
  too. Each disturbance of a machine is a round on the same booted world,
  one after another. Two at once would need two worlds, each booted.
- **A second host size.** The roadmap row asks for a measurement at two
  host sizes. These runs are on one.
- **A host no one else uses.** Every run here shared its host with the
  pool's other work, so their means hold the host's load as well as the
  change.
