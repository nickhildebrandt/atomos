# 0560 -- The margin of a release-tier acceptance test's deadline

**Date:** 2026-12-30
**Question:** By what margin over its recorded time is an acceptance test
of the release tier ended, so that no test runs without an end and none
that would pass is cut (roadmap M0.693, the brief releaseeffectbound,
point 1); and how long did the release tier's effect job take on
atomos-build4 before (point 4)?
**Answer:** **Three times the recorded time, the factor every deadline of
the driver already draws with (decision 0144, point 4): of 231 pairs of
one test's passing times in two release-tier runs on atomos-build4, the
later took at most 2.55 times the earlier, the median 0.95 to 1.01, none
over 3.** Before, in the newest run every release-tier test there had no
run of its own that counted and was held to the night's eight hours: the
effect job of the three runs took 392 min 04 s (red), 351 min 59 s (red) and was ended by hand
after 342 min 57 s, the protection matrix's test alone 2,266 s, 1,212 s
and 9,276 s, red each time.

## Input

The acceptance tests' times of the three release-tier runs atomos-build4
made, as each run's `effect.log` tabled them at its end
(`results/<run>/effect.log` of the release loop, read over ssh on
2026-12-30): `times.tsv` in this directory, one row a test and run -- the
run (its commit), the seconds (the waits for room for its machines left
out, as the driver leaves them out of a test's time), the most it held in
GiB, the test, what the log said beside it, and the seconds it waited for
room.

| Run | Commit | Tests timed | Red | Their seconds summed | The effect job |
| --- | --- | --- | --- | --- | --- |
| 20261224T203727Z | cdf07dda | 170 | 32 | 21.2 h | 392 min 04 s, red |
| 20261225T094947Z | 46b25c99 | 182 | 22 | 21.5 h | 351 min 59 s, red |
| 20261230T025222Z | c37b6ccc | 407 | 20 | 56.2 h | ended by hand at 342 min 57 s |

What the log said beside each is the regression judge's word ("N runs
before, too few to judge by", which wants five; "failed, which judges no
time"), not the deadline's, which a single counted run draws. In
c37b6ccc every test said "0 runs before": no run of the release tier
counted for any, and each was held to the tier's unmeasured 28,800 s. In
the two earlier runs a test with runs before was held to three times the
most of them, one without to the 28,800 s.

## Hardware

atomos-build4: 64 processors, 251 GiB, the release loop's machine, its
tests run beside each other as the effect stage admits them.

## Command lines

The tables were cut out of each `effect.log` (its section of the
acceptance tests' times) and written into `times.tsv` by a few lines of
Python. The ratios: for every test that passed in two of the runs and took
at least 60 s in both (a shorter one is held to the floor of 900 s, far
above any ratio), its time in the later run over its time in the earlier:

```
python3 - times.tsv <<'EOF'
import sys, collections, statistics as st
rows = [l.rstrip('\n').split('\t') for l in open(sys.argv[1])][1:]
by = collections.defaultdict(dict)
for run, seconds, held, test, said, waited in rows:
    if not said.startswith('failed'):
        by[run][test] = float(seconds)
runs = ['cdf07dda', '46b25c99', 'c37b6ccc']
for i in range(3):
    for j in range(i + 1, 3):
        a, b = by[runs[i]], by[runs[j]]
        q = sorted(b[t] / a[t] for t in a if t in b and a[t] >= 60 and b[t] >= 60)
        print(runs[i], runs[j], len(q), min(q), st.median(q), q[int(.9 * len(q))], max(q))
EOF
```

## Results

| Earlier | Later | Pairs | Least | Median | 90th | Most | Over 2 | Over 3 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cdf07dda | 46b25c99 | 83 | 0.45 | 0.96 | 1.05 | 1.53 | 0 | 0 |
| cdf07dda | c37b6ccc | 69 | 0.18 | 0.95 | 1.39 | 2.55 | 1 | 0 |
| 46b25c99 | c37b6ccc | 79 | 0.18 | 1.01 | 1.60 | 2.51 | 2 | 0 |

The most: `installed::atomos_install_beside_another_system_leaves_its_partition_as_it_was_and_starts`,
188.2 s and 190.7 s, then 479.3 s in c37b6ccc, the run of 407 tests at
once where the others ran 170 and 182. The least:
`a_signed_image_boots_under_secure_boot_and_one_changed_byte_does_not`,
355.9 s, then 63.9 s.

The longest of the tests (said in the brief): the protection matrix's
test, recorded at 1,477.2 s in `ci/effect-times.tsv` (the merge tier's
column), took 2,265.8 s, 1,211.6 s and 9,275.5 s in the release tier and
failed each time; `a_pairwise_variant_holds_every_claim_it_makes`, 171.3 s
recorded, 22,239.8 s and 18,498.1 s, failed both times.

## Reading

- A test's time moves with how much else runs beside it -- up to 2.55
  times between a run of 170 tests and one of 407 -- and not past three.
  Three times its recorded time, the driver's one factor
  (`atomos_ci::deadline::FACTOR`), is the margin: a passing test is not
  cut by it, and a test past it is no slow pass.
- The time is the release tier's own: the merge tier's 171.3 s of the
  pairwise variants would cut every release-tier run of them, which makes
  every variant (Q-189). The tree's times carry it in a column of its own,
  `release`, written on the release loop's machine by `cargo xtask build
  part-times --release-tier`; until it is written, a test has no
  recorded time there and keeps the night's eight hours, named beside it.
- Few of these pairs are long tests: the long ones failed, and a failed
  run judges no time. The margin is drawn from the 231 pairs there are;
  the column, once written, is measured anew by every run of the loop.
- The grace a test past its deadline is given once its machines were
  ended, before its scope is (`atomos_ci::admission::RECORDED_WITHIN`, 2
  min): what it does then is fail its wait on a machine whose QEMU exited
  -- `SIGTERM` ends QEMU at once ("terminating on signal 15"), its guest
  stopped where it stood, not shut down, its console in its file already
  --, unwind and write its record, its consoles compressed, its journals
  already written as they came. Two tests so stopped ended 1.2 s and 3.5
  s after their machines, every console kept (below, "Past its
  deadline"); two minutes is some thirty times the longer, for the
  consoles of a test that ran for hours, and a test that ends by itself
  is not held by it. A test that runs no machine at its deadline (one
  building its image) is ended at once, as before.

## Past its deadline: what a test keeps

Two booted tests, each run through the runner alone with a deadline
shorter than its time, on lane VMs of atomos-build4's size (64
processors, 251.6 GiB), by `vm-run.sh <worktree> -- bash -c '<the lines
below>'` from the tree's root:

- the first on atomos-build5, 2026-12-31 00:13, the block as its fix
  round 1 left it, staged on b2aa9f89841;
- the second on atomos-build17, 2026-12-31 11:45, the block staged on
  3bf724a9e80, its code as the tree 256d8ae7cfb holds it (only
  `RECORDED_WITHIN`'s doc comment and documents changed after the copy).

The prerequisites are laid as `vm-qemu.sh` lays them, the qemu test
binary built, and the test given its deadline. The runner's first
argument, `<memory>` in its usage (here `$P/history.tsv`, the name the
runs used), is the history of what each test held, and a file that does
not exist yet: the test's need is unknown, estimated at
`atomos_ci::admission::UNMEASURED` (10 GiB), and with one job it runs
alone. It bears on room only, not on the deadline: the runner holds the
test to the deadline given on standard input, `180` here, whatever that
file holds. The records go to `$P/records`:

```
R=$PWD
cargo run --locked --quiet --profile tooling --package atomos-xtask -- setup --for compile
cargo xtask sysroot check || cargo --locked xtask sysroot lay
cargo xtask release programs
cargo xtask release programs --tested
. ci/release-flags.sh && release_lay $R $R/target
mkdir -p target/tmp && cargo --locked xtask recipes warm target/release/atomos examples target/tmp target/tmp/recipes-history.tsv feature
B=$(cargo test --locked -p atomos-cli --features qemu --test qemu --no-run 2>&1 | sed -n 's/.*Executable .*(\(.*\))$/\1/p' | tail -1)
P=$R/target/pasttime; rm -rf -- "$P"; mkdir -p "$P/results" "$P/records"
export ATOMOS_CI_RECORDS=$P/records
printf '%s\t%s\n' 180 a_hub_s_two_links_each_carry_its_site_to_the_hub_and_back | ATOMOS_TIER=commit cargo xtask acceptance "$P/history.tsv" commit 1 - "$R/crates/atomos-cli" "$R/$B" "$P/results"
cat "$P/results/"*.done
find "$P/records" -path '*consoles*' -type f -printf '%s %p\n'
```

The first run gave `170` and
`protection::the_gateway_s_cells_each_fail_while_broken_and_hold_once_mended`
in the `printf` line. The `.done` file holds the status, the seconds, the
most held in MiB and the seconds waited for room; the record's `ended`
holds the same.

| Test | Deadline | Machine processes ended | Ended | After them | Written | Consoles kept |
| --- | --- | --- | --- | --- | --- | --- |
| `protection::the_gateway_s_cells_each_fail_while_broken_and_hold_once_mended` (2026-12-31, atomos-build5) | 170 s | 4 | 171.2 s | 1.2 s | 124 | both: the image, the prober, 23 and 39 KiB compressed |
| `a_hub_s_two_links_each_carry_its_site_to_the_hub_and_back` (2026-12-31, atomos-build17) | 180 s | 8 | 183.5 s | 3.5 s | 124 | all four: the two gateways beside it, the image, the prober, 38 to 66 KiB compressed |

Of the second the runner said "past its time: its deadline of 3 min 00
s passed; its 8 machine process(es) ended first, so that it keeps its
record with their consoles, and it is ended 2 min 00 s later if it has
not ended by then". Each test failed its wait on its image -- the first
said "image stopped (exit status: 0) before the summary of its answers"
--, its record naming the image's console. The second's consoles each
end where the guest stood, with no shutdown in them: the gateways' at
"Startup finished", the prober's at 39.4 s, the image's amid its
answers. The time after the machines includes the runner's next look,
up to two seconds (`atomos_ci::admission::LOOK`). The same test with a
deadline of 300 s passed in 250.2 s, written 0.

## After: the protection matrix's test in the release tier

Run with `ATOMOS_TIER=release vm-qemu.sh <worktree> -- -p atomos-cli
--features qemu --test qemu -- --exact
protection::every_built_topology_of_the_protection_matrix_holds_every_claim_its_image_carries`
on lane VMs of atomos-build4's size (64 processors), one test
alone, its images built cold:

| Run | Tree | Host | Reached | Seconds |
| --- | --- | --- | --- | --- |
| 1 | the block on its base b2aa9f89841 | atomos-build5 | Desk whole (broken; delay, cables); Gateway red at its first ask, the base's SSH host key not sealed (the block's report, foreign reds) | 2,732.6 |
| 2 | the block on 684bd837cd9, which mends that | atomos-build21 | Desk's router red at its first ask, the prober's network unreachable (once) | 1,459.8 |
| 3 | the same | atomos-build2 | Desk, Gateway and Uplinks whole, each broken and disturbed as given (Gateway: disk, reboot; Uplinks: loss, uplink); then red by the test's own check of the summary's words, which the table wraps (now matched by the step's line) | 8,101.4 |
| 4 | the same, `--unbroken` handed to the image's daemon too (REQ-TEST-783) | atomos-build8 | lost: the host was evicted under the run before its tests | - |
| 5 | the same | atomos-build15 | Desk's router red in its breaking: `exhaustion:fork_bomb` asked again once mended, "the base could not start a process 25 seconds into the attack while a fork bomb ran above it", the known red of open-reds row 4 | 1,927.5 |
| 6 | the same | atomos-build2 | stopped with the session that started it (03:12), Desk whole | - |
| 7 | the same, the final tree | atomos-build10 | all five whole and passed, with the two data tests: Desk, Gateway, Uplinks, Dialling, Linked, each broken and disturbed as given | 8,720.0 |

Run 7 took 8,720.0 s for the whole matrix, five topologies with their
builds, `test result: ok. 3 passed` (2026-12-31, 03:44 to 06:10, on a
lane VM of atomos-build4's size, one test alone, its images built cold).
Read by the topology's directory the run was in, looked at every four
minutes: Desk about 40 minutes, Gateway about 45, Uplinks about 32,
Dialling about 10, Linked about 20. On run 3's third topology, Uplinks,
the steps took: loss 5 min 36 s, its way out 3 min 45 s, breaking 8 min
29 s and 10 min 14 s (418 claims broken).
Before, every topology was given every disturbance that applied to it,
and every claim was broken on every topology: the run on atomos-build4
of 2026-12-30 failed at 9,275.5 s, and the brief's stage 3 sat over five
and a half hours on it.

What the breaking cost before run 4: `--unbroken` reached only the claims
broken from the networks, and the image's daemon broke every claim
inside, whatever the run left unbroken. Run 3 so spared one claim on
Uplinks, `firewall:answers/lan`, and broke 418. `atomos validate
--expectations` lists every claim the image carries, those every image
carries (layers, exhaustion, hardening, memory, health) among them: 363
of Uplinks' 452 were broken on an earlier topology already. Since run 4
the daemon is handed them too (`atomos.unbroken`, REQ-TEST-783), and
answers each without breaking it (roadmap M0.693).

The effect job of the release tier: its wall time is its longest test
and the waits for room. With the `release` column written, no test runs
past three times its passing time, and none past eight hours however it
is recorded. The longest tests seen before -- the pairwise variant,
18,498 s and 22,240 s, red both times -- keep eight hours until they
pass once. A whole stage 3 within twelve hours needs the column written
and the pairwise variant passing or narrowed: not shown here.

## Projected: the effect job after

Not measured: the release tier's whole effect job with the `release`
column written is owed by the first stage 3 run after it is written
(roadmap M0.693, its Waits). Projected from the run of c37b6ccc in
`times.tsv`, each test held to the deadline it would have and the
protection matrix's test at its run-7 time. The counts, sums and
maxima below, from `times.tsv` in this directory:

```
python3 - times.tsv <<'EOF'
import sys
rows = [l.rstrip('\n').split('\t') for l in open(sys.argv[1])][1:]
matrix = 'protection::every_built_topology_of_the_protection_matrix_holds_every_claim_its_image_carries'
run = [r for r in rows if r[0] == 'c37b6ccc']
passed = {r[3]: float(r[1]) for r in run if not r[4].startswith('failed')}
red = {r[3]: float(r[1]) for r in run if r[4].startswith('failed')}
longest = max(list(passed.values()) + [8720.0])  # the column, the matrix at run 7's time
unrecorded = min(3 * longest, 28800)  # a test the column does not hold
capped = dict(passed)  # a passing test is held to three times its own time
capped.update({t: 8720.0 if t == matrix else min(s, unrecorded) for t, s in red.items()})
print('tests', len(run), 'passed', len(passed), 'red', len(red))
print('longest passing', max(passed.values()), 'longest', longest, 'unrecorded', unrecorded)
print('longest red but the matrix', max(s for t, s in red.items() if t != matrix))
print('red at the bound', sum(1 for t, s in red.items() if t != matrix and s >= unrecorded))
print('hours', sum(float(r[1]) for r in run) / 3600, 'capped', sum(capped.values()) / 3600)
for r in rows:
    if r[3] == 'a_pairwise_variant_holds_every_claim_it_makes':
        print('pairwise', r[0], r[1])
EOF
```

It prints 407 tests, 387 passed, 20 red; the longest passing 7,552.4 s,
the longest 8,720 s, the unrecorded 26,160 s; the longest red but the
matrix 2,419.0 s, none at the bound; 56.23 h, capped 56.08 h; the
pairwise variant 22,239.8 s in cdf07dda and 18,498.1 s in 46b25c99. The
jobs' wall times are the Input's table's.

- The column, written from that run's passing times: 387 tests, the
  longest `a_router_takes_an_address_it_needs_out_of_a_version`, 7,552.4
  s; with the matrix's 8,720 s, the longest 8,720 s, so a test the column
  does not hold is given three times that, 26,160 s
  (`atomos_ci::deadline::of_recorded`).
- Each test so capped: a passing test is held to three times its own
  time and none of the 20 red ones reached 26,160 s -- the longest,
  `beside::atomos_test_boots_a_project_s_machines_beside_each_other`, took
  2,419.0 s --, so only the matrix's test moves, 9,275.5 s to 8,720 s.
  Their seconds summed: 56.08 h where they were 56.23 h, and the 407
  tests all ended within the 342 min 57 s the job ran (5 h 43 min).
- The pairwise variant, which that run's table does not hold (it had not
  ended when the job was ended by hand), took 22,239.8 s and 18,498.1 s
  before, red, and is held to 26,160 s (7 h 16 min) until it passes once.
  The jobs of cdf07dda and 46b25c99 took its time and 21 and 44 minutes
  more (392 min 04 s over 22,239.8 s, 351 min 59 s over 18,498.1 s).

So the effect job of the release tier, projected: the longer of the 5 h
43 min its other 407 tests took and the pairwise variant's time with up
to 44 minutes more -- about 5 h 45 min to 6 h 55 min, and at most 8 h
(26,160 s and 44 minutes) while the variant fails. Within the twelve
hours of a whole stage 3, which the follow-up brief releasepairwise
narrows further.
