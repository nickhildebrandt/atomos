# 0396 -- The apps' memory on a machine with a GPU, against R22.9

**Date:** 2026-12-25 (protocol, verdict rule and instrument; the first
run on the test laptop is QA's, and its figures are added here as an
amendment)
**Question:** Does each app of the kit, alone in the person's session on a
machine whose session draws on its GPU, hold no more than R22.9's 150 MiB
of proportional set size, started cold and started warm -- and by what
protocol is that judged, so that the verdict is the same on any machine
with a GPU, the test laptop first (roadmap M0.142; the rulebook's R16.3,
R22.7, R22.9 and R20.1; the escape ESC-2)?
**Answer:** **Not yet measured: the protocol and its verdict rule are
fixed here before the first run**, the instrument is the hardware
harness's `app-memory` claim, and the budgets are its table,
`crates/atomos-hardware-harness/data/budgets`, every app at R22.9's own
150 MiB until this record's first run sets a regression budget below it
where its spread allows (R22.7). What is known beforehand is three
indications measured differently (below): under 150 MiB on the laptop's
GPU with all ten apps open, above it, or near it, wherever the session
drew in software.

## What is known before the first run

| Where | How | Figure |
| --- | --- | --- |
| The test laptop, image r6 (20261224T2129Z), its GPU, the night of 2026-12-24 (QA's records `gnomebaseline-idle-lit-1-224205.log` and `-231026.log`) | all ten apps open together, so that they share GTK's pages; each app's own process; idle-lit | 77.8 to 94.1 MiB each; the compositor 58.3 MiB on the empty desktop |
| QEMU, no GPU, llvmpipe and softpipe (measurement 0186's addendum, `memory-budgets.tsv`) | each app's unit alone in the session; its second login | 138.0 to 162.4 MiB; budgets 155 to 180 MiB, regression budgets past R22.9 (Q-656) |
| The test laptop, 2026-12-22, the coordinator's measurement (ESC-2) | with the session drawn in software (ESC-1) | 141 to 304 MB each |

None is this record's measure: the first shares pages among ten apps,
which an app alone pays whole; the second and the third are a software
rasteriser's, whose IR, LLVM and threads are about 100 MiB of each app
(0186). This
record's first run is the first of each app alone on the GPU, and its
amendment sets each app's figure beside QEMU's with both conditions named.

## Method (the `app-memory` claim)

- **The machine** has a GPU: a render node whose driver is no software
  device's (`simpledrm`, `vgem`, `vkms`). Its session's renderer is read
  first, by the `renderer` claim (measurement 0237): only where that holds
  -- every running compositor says its renderer on a render node -- is
  anything started. A machine with no GPU, or with one whose driver's
  render engine the `gpu` claim's reader does not know (so that "drawn",
  below, cannot be read), leaves the claim unmet (R22.9's bound is the GPU
  path's, Q-656's recommended answer (a)); a session drawn
  in software on a machine with a GPU, or one whose renderer is not
  proven, makes it invalid: a measurement there would be of the wrong
  renderer.
- **The person** is the one whose login session holds the compositor (its
  control group's `user-<uid>.slice`); more than one, or no compositor at
  all, leaves the claim unmet. Nothing of hers is touched: where any
  process runs in her manager's `app.slice`, or any kit app's unit is
  active, the claim is unmet and starts nothing; and each start looks
  again, so that an app she opens during the run is hers -- it is neither
  started nor stopped, the run ends there, unmet, unless what it measured
  before failed already.
- **Each app** is started as its desktop entry starts it, by its own unit
  `app-<id>.service` in the person's manager, asked as root on the
  manager's private socket `/run/user/<uid>/systemd/private`
  (`StartUnit`, `replace`); `Type=dbus` makes its job done once the app
  owns its name, which the manager's `JobRemoved` says. Its main process
  must run the app's program. A start that fails is followed by a stop, so
  that nothing it began runs on. This is interim: decision 0239's
  supersession of 2026-12-23 makes each app a unit of the system's manager
  in the person's root-owned slice (block appunits, M22.238), and the
  claim's manager, slice and unit names change with it.
- **Drawn:** the app's own process has run work on the GPU's render engine
  (`drm-usage-stats` in its descriptors' fdinfo, the `gpu` claim's
  reader), read every 0.1 s for up to 30 s. An app that ran none draws in
  software on a machine with a GPU (R20.1): its memory is not judged and
  the claim fails.
- **Settled:** its unit's processor time (`cpu.stat`'s `usage_usec`) grew
  by at most 10 ms in a second, read each second until 90 s after its
  start, the wait for its drawing included; an app that does not settle by
  then is said and not judged.
- **Measured:** the proportional set size (`smaps_rollup`'s `Pss`) of every
  process of the unit's control group and of the groups under it -- the
  same quantity the desktop's QEMU test holds to `memory-budgets.tsv`.
  Then the unit is stopped, its job waited for.
- **Cold and warm:** a cold start follows `3` written to
  `/proc/sys/vm/drop_caches`, which drops the clean page cache but no page
  a process maps (the kernel skips a mapped folio when it evicts):
  GTK's, Mesa's and glib's libraries stay, mapped by the compositor and the
  shell's parts, and cold is the app's own files alone -- its program, its
  resources, the libraries only it maps. A warm start follows the app's own
  cold start. The two alternate, cold first.
- **The host** is recorded beside the figures: whether it runs on mains,
  its memory, its kernel, and how long its tasks stalled on memory over
  the whole run. The processors' power settings -- governor, energy
  preference, platform profile -- are `atomos-power`'s alone to name
  (decision 0202): the harness's `capture power` takes their directories
  whole, as step 3 of the procedure does before the apps.

## The noise model and the verdict rule (R22.7)

- **The statistic:** each app and kind of start is a series, judged by
  CONTRIBUTING §5d rule 45's sign test of its median
  (`atomos_frametrace::statistics::decided`): from fifteen starts on,
  after each, where that look's distribution-free 99 % interval of the
  median lies at the budget or below it, within; wholly above it, beyond;
  where it holds the budget, a start more, up to forty-five (or the run's
  `--samples`, which may lower it for a trial no further than fifteen:
  fewer starts never decide), whose median decides -- said "not
  decisively". Starts taken again for a memory stall count toward the
  most, so that no series takes longer than the run's bound allows; a
  series whose starts reach the most with its median undecided is no
  pass. Of up to 31
  looks, the chance that one decides wrongly is above one look's 1 in 200 a
  side and below the looks' sum, 9 % a side.
  **Amended 2026-12-28** (block onesequentialrule, decision 0343's
  amendment, measurement 0482): the sign test is gone, and every run
  held to a bound is judged by one rule. A series is judged by its
  median's 99 % confidence sequence
  (`atomos_statistics::BudgetSequence::median_of_runs`), after each start
  from the first: within the first time the sequence lies wholly at the
  budget or below it, beyond the first time it lies wholly above it, each
  wrongly in at most half a per cent of series however many starts are
  looked at (the sign test's looks erred in 1.5 % a side at the bound,
  worked exactly). Ten starts on one side are the fewest that decide,
  fifteen at the latest with one on the other side; a series still
  undecided at the most starts (forty-five, or `--samples`, which may
  lower it no further than ten) is judged by its median, Hyndman and
  Fan's, and said "undecided at the most starts, judged by its median".
  The record's line says the median and the sequence's bounds.
- **The guard:** the kernel's pressure stall information for memory
  (`/proc/pressure/memory`, its `some` total) is read before each start
  and after its reading; a start during which any task stalled on memory
  -- reclaim or refaults, which take pages from the processes measured --
  is taken again and never judged. A series stalled at as many starts as
  it may take ends undecided. A kernel without the file judges nothing.
- **The verdict:** held where every series is decided within its budget;
  failed where one is decided beyond it, or an app drew in software;
  otherwise invalid -- a series undecided, or a start, a stop or a read
  that failed -- which is no pass, and `cargo xtask hardware` ends 75 to
  run it again. A stop that fails ends the run: nothing more is started.
- **The bound** is each app's row of the harness's budgets, in the columns
  of atomos's one table of budgets (decision 0279 section 4), none looser
  than R22.9's 150 MiB (its tests hold that); the breaker is the series'
  verdict over recorded values beyond the bound, held by the claim's test
  `an_app_past_its_budget_fails_and_one_within_holds`.

## Dimensioning

rule 45's procedure decides how many starts a series takes: fifteen where
its spread lies clear of the bound, more up to forty-five where it does
not (**amended 2026-12-28**: ten where every start lies on one side,
measurement 0482). The first run therefore is the dimensioning run: its
record says each series' starts and every start's figure, so that the
spread of each app on the GPU is read from it, and the amendment of this
record sets:

- each app's regression budget: its largest decided figure over cold and
  warm plus a tenth, rounded up to the next 5 MiB, as `memory-budgets.tsv`
  sets QEMU's, and never above R22.9's 150 MiB -- an app that holds more
  fails, and its row stays at R22.9 until it is mended;
- the run's length, from the starts each series took.

## How to run it (the test laptop, and any machine with a GPU after it)

1. Boot the machine into the image to be judged, a person logged in to the
   atomos Desktop on its GPU, no app open, and leave it untouched; on the
   test laptop QA starts it after 30 minutes with no input on seat0.
2. Build the harness on a build VM: `cargo build --locked --release -p
   atomos-hardware-harness`, and copy `target/release/atomos-hardware-harness`
   home.
3. Capture the power settings, ask the renderer, then the apps:
   `cargo xtask hardware capture --machine root@<host> --program
   <atomos-hardware-harness> power`, then
   `cargo xtask hardware run --machine root@<host> --program
   <atomos-hardware-harness> renderer`, then
   `cargo xtask hardware run --machine root@<host> --program
   <atomos-hardware-harness> app-memory`; the controller bounds the run by
   its longest, 600 s and 30 s a start of forty-five in each of twenty
   series (7 h 40 min), where ten to fifteen starts a series of about
   10 s each take under an hour. The trend keeps
   both records with the image, the boot and the renderer
   (`$XDG_STATE_HOME/atomos/hardware/<host>/trend.jsonl`).
4. The record's evidence holds each series' verdict and every start's
   figure; its measures each decided median (`pss-<app>-<cold|warm>`), the
   starts taken and the host.

The same steps judge any machine with a GPU: nothing in the claim names
the laptop.

## Caveats

- **Start times are not yet measured here.** R22.9's warm and cold start
  bounds are measured by the processor time from an app's spawn to its
  first frame presented, which the compositor says once the desktop's start
  suites (block startsuites, M22.32) are on this line; the claim's start
  figure follows them, by the same reader, as a second claim of the
  harness.
- **Cold is not a first start after boot.** The page cache is dropped but
  every library another process maps stays: a cold start reads the app's
  own files from the disk and none of the shared ones. Its PSS is the same
  either way -- what a page costs is shared by the processes that map it
  -- so the figure judged does not depend on it; a start's time would, and
  R22.9's cold start bound is measured after a boot (see the start times
  above).
- **"With a typical document"** (R22.9): each app is measured as it starts,
  with no document, as QEMU's budgets are; a document's cost is the Text
  Editor's 26 MiB more on llvmpipe (Q-656), not measured on the GPU.
- **An app that keeps working** -- System Monitor redraws its figures
  every second -- may spend more than 10 ms in each second and never
  settle; the first run says so of each app, and where one does not settle
  its settling is to be defined by its own idle (a frame-clock's tick, not
  a layout), not loosened for all.
- **Shared pages:** the person's shell parts and services map some of an
  app's libraries, so an app alone pays slightly less than on a machine
  with nothing else; the QEMU test measures with the same session.
