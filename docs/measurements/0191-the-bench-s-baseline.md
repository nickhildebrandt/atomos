# 0191 -- The bench's baseline: develop measured against itself

**Date:** 2026-12-22
**Question:** How long do develop's builds and `atomos test` take on a
shared build machine, cold and warm, by phase? These times are the baseline
every later block of the performance work (roadmap M15.49's PF rows)
measures itself against. And how far apart are two runs of the same version
there? That is the noise the performance gate, `cargo xtask bench` (M15.49),
judges a candidate against: how often does it fail a release that changed
nothing?
**Answer:** **The gate gave no false alarm: all eight processor-time
verdicts of develop against itself, on two machines, are "same". From the
noise measured here, a release run with nothing changed fails about
3.5 in a million times; whatever the noise, at most 1.5 in ten thousand.
Wall time, which only is said, varied by up to a factor of 3.3 between the
rounds of one version.** The office on atomos-build, the laptop and the
lobby on atomos-build8:

| Scenario | Wall, median of both | CPU, median of both | CPU: 99 % interval of the factor | Verdict |
|---|---:|---:|---:|---|
| office, cold | 214 s | 980 s | ×0.88 – 1.05 | same |
| office, kernel update | 246 s | 1 022 s | ×0.92 – 1.07 | same |
| office, archive moved | 111 s | 182 s | ×0.92 – 1.21 | same |
| office, warm | 42 s | 50 s | ×0.93 – 1.27 | same |
| laptop, cold | 96 s | 300 s | ×0.89 – 1.06 | same |
| laptop, warm | 2.7 s | 9.8 s | ×0.98 – 1.04 | same |
| lobby, cold | 62 s | 233 s | ×0.85 – 1.10 | same |
| lobby, warm | 2.5 s | 7.9 s | ×0.96 – 1.18 | same |
| lobby, `atomos test` | 114 s | 87 s | measured, not judged | -- |

- **False reds.** The gate fails a scenario only where its processor time
  is slower in a first pass and again in a second (docs/ci.md). Judged as
  the bench judges, over every way to split each scenario's twelve runs
  into two versions, one split in 924 of three cold scenarios comes out
  slower; none of the others does. That makes a release run of these eight
  scenarios slower once somewhere 0.32 % of the time, and red, slower
  twice, about 3.5 × 10⁻⁶. The bound that holds whatever the noise is
  4 in 924 a scenario and pass at six rounds against six: 1.87 × 10⁻⁵
  slower twice, 1.5 × 10⁻⁴ for eight scenarios.
- **The noise is the other tenants.** Other lanes kept a median of 7 to 54
  of the 64 processors busy during a run, at load averages of up to 266 at
  a run's start. Processor time stays within a few per cent of itself: a
  cold build's spread is 2 % to 8 %, a warm laptop's or lobby's 1 % to 3 %.
  The office's warm build is the exception, at 6 % and 14 %.
- **The archive held still.** The bench served the archive to both
  versions from its own copy, which keeps the first answer of every
  address: 370 files fetched once and 1 114 answers from the copy on
  atomos-build, 628 and 2 046 on atomos-build8. The lobby's test found its
  prober in the cache in every run (19 of 19 steps). In this measurement's
  first run, without that copy, Debian published during the bench, and
  every test built the prober again for 35 s.
- **Where the time goes:** a cold office build spends 207 s in its steps.
  113 s of that goes to building OpenZFS for the kernel (the `recipe` span).
  Packing takes 4.0 s and fetching 1.0 s. Resolving, signing, planning and
  checking take less than 0.2 s together.
- **Three findings for the PF rows:**
  - A warm office build still runs 19 of its 54 steps, all of them in
    `files.atomos.yaml`: 38 s of step time.
  - An archive move runs 52 of 54 steps again: 101 s of step time, against
    38 s warm and 207 s cold.
  - `atomos test` starts the machine under test without a screen, so the
    lobby's kiosk fails four of its claims in every run, and the test is
    measured, not judged (below).

---

## Input

- **The code:** develop `b653c876f` with block M15.49's change applied, the
  same tree as both "before" and "candidate". This is an A/A run: whatever
  the gate tells apart here is its own noise.
- **The programs:** release programs, built from the tree with
  `ci/release-flags.sh` as the release builds them.
- **The projects:** the `examples/` office, laptop-desktop and lobby. The
  studio and the office gateway's test are left out, with their causes
  (below).
- **Rounds:** six per version for the cold scenarios and the test, twelve
  for the warm ones (the bench's defaults). The versions take turns, each
  first in half the rounds (A B, B A).

## Hardware

Two Azure build VMs, both shared with the other lanes' gates while they
were measured:

| | atomos-build | atomos-build8 |
|---|---|---|
| Processor | AMD EPYC 9V45, 64 processors | AMD EPYC 9V45, 64 processors |
| Memory | 125 GiB | 251 GiB |
| Work disk | XFS on local NVMe | XFS on local NVMe |
| Kernel | Debian 13, 6.12.122+deb13-cloud-amd64 | the same |
| Measured | the office: cold, kernel update, archive move, warm | the laptop and the lobby: cold, warm; the lobby's test |
| When (UTC) | 11:50 -- 14:13 | 11:50 -- 12:59 |

Nothing was measured on the workstation.

## Command lines

Each VM's tree was a clone of the repository at `b653c876f` with this
block's staged change applied as `work.patch`. The script,
`/srv/work/benchgate-base/baseline.sh`, verbatim:

```sh
#!/bin/bash
# baseline (fix round 1): the bench of this block's tree, the same version twice, the scenarios named
set -u; export PATH=$HOME/.cargo/bin:$PATH CARGO_BUILD_JOBS=32
B=/srv/work/benchgate-base; cd $B
[ -d src ] || git clone -q --no-checkout ~/tcc/atomos/.git src
cd src && git reset -q --hard b653c876f && git clean -qfd -e target && git apply --index $B/work.patch || { echo apply failed; exit 1; }
. ci/release-flags.sh
mapfile -t cfg < <(release_build_config "$PWD")
args=()
while read -r p _; do args+=(-p "$p"); done < <(release_programs "$PWD")
while read -r p; do args+=(-p "$p"); done < <(release_tools)
while read -r p _; do args+=(-p "$p"); done < <(release_desktop_programs)
nice -n 19 timeout 3000 cargo build --quiet "${cfg[@]}" "${args[@]}" --release || { echo "build failed"; exit 1; }
release_manual "$PWD" "$PWD/target" > $B/manual.log 2>&1 || { echo manual failed; exit 1; }
release_desktop "$PWD/target" > $B/desktop.log 2>&1 || { echo desktop failed; exit 1; }
echo "programs built $(date -u +%H:%M:%SZ)"
rm -rf $B/baseline
scenarios=(); for name in "$@"; do scenarios+=(--scenario "$name"); done
timeout 18000 cargo xtask bench --before "$PWD" --candidate "$PWD" --into $B/baseline "${scenarios[@]}"
echo "bench exit=$? $(date -u +%H:%M:%SZ)"
```

Started from the workstation, verbatim:

```sh
ssh atomos-build 'systemd-run --user --unit benchgate-base -p RuntimeMaxSec=25000 bash -c "bash /srv/work/benchgate-base/baseline.sh office-cold office-kernel-update office-archive-move office-warm office-test studio-cold studio-warm > /srv/work/benchgate-base/baseline.log 2>&1"'
ssh atomos-build8 'systemd-run --user --unit benchgate-base -p RuntimeMaxSec=25000 bash -c "bash /srv/work/benchgate-base/baseline.sh laptop-cold laptop-warm lobby-cold lobby-warm lobby-test > /srv/work/benchgate-base/baseline.log 2>&1"'
```

Both benches ended with status 2: nothing slower, and a scenario not
compared (`office-test`, `studio-cold` and `studio-warm` blocked;
`lobby-test` measured and not judged).

## Results

The bench's own files, as it wrote them, are kept beside this record:
[`atomos-build/`](0191-the-bench-s-baseline/atomos-build/) and
[`atomos-build8/`](0191-the-bench-s-baseline/atomos-build8/), each with
`runs.tsv` (a run a line), `verdicts.tsv` and `left-out.tsv`.

### Wall and CPU time per scenario

The spread is 1.4826 × the median absolute deviation of the log times
(0.15 is about ±15 %). "Others" is the threads the rest of the machine kept
busy during a run: the machine's busy time less the run's own, over its
wall time. A run's CPU time is its own, read from its `/proc/<pid>/stat` as
it ended.

| Scenario | Version | Rounds | Wall median (min – max) | Wall spread | CPU median | CPU spread | Others, median (min – max) | Load average at start, median |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| office-cold | before | 6 | 240.1 s (188.2 – 268.8) | 0.144 | 984.1 s | 0.049 | 50.4 (27.7 – 54.4) | 56 |
| | candidate | 6 | 200.0 s (148.8 – 236.8) | 0.180 | 968.3 s | 0.042 | 35.7 (6.0 – 50.4) | 90 |
| office-kernel-update | before | 6 | 245.8 s (203.6 – 286.0) | 0.176 | 1 015.1 s | 0.030 | 46.8 (36.5 – 51.1) | 82 |
| | candidate | 6 | 237.9 s (177.9 – 320.1) | 0.315 | 1 026.5 s | 0.020 | 38.8 (18.0 – 57.4) | 84 |
| office-archive-move | before | 6 | 96.0 s (82.5 – 136.2) | 0.211 | 168.1 s | 0.083 | 34.4 (19.2 – 53.9) | 78 |
| | candidate | 6 | 135.5 s (98.1 – 176.5) | 0.330 | 186.9 s | 0.032 | 48.8 (37.3 – 62.7) | 94 |
| office-warm | before | 12 | 39.6 s (28.4 – 82.9) | 0.225 | 48.5 s | 0.055 | 40.9 (8.6 – 62.6) | 94 |
| | candidate | 12 | 47.9 s (31.5 – 102.7) | 0.423 | 55.9 s | 0.136 | 53.9 (23.6 – 62.4) | 102 |
| laptop-cold | before | 6 | 104.6 s (94.0 – 152.3) | 0.101 | 302.8 s | 0.052 | 52.0 (40.5 – 61.7) | 74 |
| | candidate | 6 | 89.9 s (69.9 – 114.3) | 0.240 | 297.8 s | 0.045 | 44.3 (10.7 – 53.9) | 88 |
| laptop-warm | before | 12 | 2.7 s (2.6 – 4.4) | 0.033 | 9.8 s | 0.013 | 9.0 (5.5 – 51.5) | 46 |
| | candidate | 12 | 2.7 s (2.6 – 3.2) | 0.044 | 9.7 s | 0.012 | 7.7 (3.5 – 30.0) | 47 |
| lobby-cold | before | 6 | 64.4 s (54.4 – 94.8) | 0.080 | 243.4 s | 0.077 | 22.3 (8.4 – 53.9) | 23 |
| | candidate | 6 | 56.2 s (52.3 – 70.9) | 0.061 | 226.0 s | 0.060 | 14.1 (6.4 – 29.0) | 29 |
| lobby-warm | before | 12 | 2.8 s (2.3 – 4.6) | 0.232 | 8.0 s | 0.024 | 31.0 (8.1 – 61.5) | 65 |
| | candidate | 12 | 2.5 s (2.2 – 6.1) | 0.120 | 7.9 s | 0.016 | 17.2 (8.6 – 61.6) | 65 |
| lobby-test | before | 6 | 118.0 s (111.5 – 131.1) | 0.060 | 89.9 s | 0.055 | 42.5 (41.2 – 47.9) | 50 |
| | candidate | 6 | 111.1 s (103.2 – 136.9) | 0.074 | 83.6 s | 0.092 | 32.0 (20.7 – 51.0) | 66 |

### The verdicts

The factor is the Hodges–Lehmann shift of the log times. The interval is
the exact Mann–Whitney interval, 99.13 % at six rounds against six and
99.17 % at twelve against twelve. The least change is 3 % cold and 10 %
warm. Processor time gates; wall time is said.

| Scenario | Measure | Before | Candidate | Factor | Interval | Verdict | Gate |
|---|---|---:|---:|---:|---:|---|---|
| office-cold | wall | 240.1 s | 200.0 s | ×0.824 | 0.587 – 1.139 | same | said |
| office-cold | cpu | 984.1 s | 968.3 s | ×0.969 | 0.883 – 1.049 | same | held |
| office-kernel-update | wall | 245.8 s | 237.9 s | ×0.979 | 0.695 – 1.447 | same | said |
| office-kernel-update | cpu | 1 015.1 s | 1 026.5 s | ×1.007 | 0.919 – 1.069 | same | held |
| office-archive-move | wall | 96.0 s | 135.5 s | ×1.267 | 0.831 – 2.001 | same | said |
| office-archive-move | cpu | 168.1 s | 186.9 s | ×1.075 | 0.925 – 1.206 | same | held |
| office-warm | wall | 39.6 s | 47.9 s | ×1.201 | 0.839 – 1.877 | same | said |
| office-warm | cpu | 48.5 s | 55.9 s | ×1.101 | 0.926 – 1.273 | same | held |
| laptop-cold | wall | 104.6 s | 89.9 s | ×0.830 | 0.580 – 1.132 | same | said |
| laptop-cold | cpu | 302.8 s | 297.8 s | ×0.969 | 0.891 – 1.058 | same | held |
| laptop-warm | wall | 2.7 s | 2.7 s | ×1.007 | 0.968 – 1.062 | same | said |
| laptop-warm | cpu | 9.8 s | 9.7 s | ×0.995 | 0.979 – 1.041 | same | held |
| lobby-cold | wall | 64.4 s | 56.2 s | ×0.879 | 0.591 – 1.195 | same | said |
| lobby-cold | cpu | 243.4 s | 226.0 s | ×0.971 | 0.852 – 1.099 | same | held |
| lobby-warm | wall | 2.8 s | 2.5 s | ×0.963 | 0.655 – 1.575 | same | said |
| lobby-warm | cpu | 8.0 s | 7.9 s | ×0.994 | 0.959 – 1.180 | same | held |

No scenario was slower, so none was measured again.

### How often a release run fails with nothing changed

A release run fails where a scenario's processor time is slower twice, in
two passes of fresh rounds. Two rates answer the question:

- **The bound, whatever the noise.** With nothing changed, the runs of
  both versions are alike in law. All C(12, 6) = 924 ways to arrange them
  between the versions are then equally likely, and the exact 99 %
  interval's low end -- the third smallest of the 36 differences -- lies
  above 1 in at most 4 of them. So a scenario at six rounds against six is slower by
  chance at most 4 / 924 = 0.433 % of the time a pass, 1.87 × 10⁻⁵ twice.
  At twelve against twelve it is 0.415 % and 1.72 × 10⁻⁵. Above a least
  change of 3 % or 10 % it is lower still. For eight judged scenarios, a
  release run is red at most 1.5 × 10⁻⁴ of the time, about once in 6 700
  runs.
- **The rate from the noise measured here.** Each scenario's twelve runs
  (twenty-four warm) were split into a "before" and a "candidate" in every
  way, and each split was judged as the bench judges. The warm scenarios'
  2 704 156 splits are stood for by 20 000 drawn with a fixed seed. The
  program is below.

| Scenario | Splits judged | Slower | Share a pass | Slower twice |
|---|---:|---:|---:|---:|
| office-cold | 924 | 0 | 0 | 0 |
| office-kernel-update | 924 | 0 | 0 | 0 |
| office-archive-move | 924 | 1 | 0.108 % | 1.2 × 10⁻⁶ |
| office-warm | 20 000 | 0 | 0 | 0 |
| laptop-cold | 924 | 1 | 0.108 % | 1.2 × 10⁻⁶ |
| laptop-warm | 20 000 | 0 | 0 | 0 |
| lobby-cold | 924 | 1 | 0.108 % | 1.2 × 10⁻⁶ |
| lobby-warm | 20 000 | 0 | 0 | 0 |
| **A release run** | | | **0.32 % slower once somewhere** | **3.5 × 10⁻⁶ red** |

Two assumptions stand under the second figure, and the bound needs
neither:

- **The passes are independent.** A second pass runs fresh rounds after
  the first, under whatever load the machine then has. A load that rose
  for the candidate's rounds alone in both passes would break this, which
  is what the versions' taking turns guards against.
- **The splits stand for the versions.** They mix the runs of both
  versions' seeds. A seed that made all of one version's runs slower would
  show here as a wider spread, not as a split. The actual pairing, the
  verdicts above, found none.

The shares are counts in 924. A share of 0 says less than about 1 in 924,
not none.

### Phases

Medians per run, in seconds, over both versions. The `recipe` and `resolve`
rows are spans inside the steps: a recipe's time is part of its step's.

| Scenario | step | recipe | pack | fetch | assemble | boot | output | sign | resolve | the rest |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| office-cold | 207.3 | 113.0 | 4.0 | 1.0 | 0.4 | 0.3 | 0.2 | 0.1 | < 0.05 | 0.1 |
| office-kernel-update | 238.9 | 132.8 | 3.9 | 1.1 | 0.4 | 0.3 | 0.2 | 0.1 | < 0.05 | 0.2 |
| office-archive-move | 101.0 | 0.3 | 4.5 | 1.2 | 0.4 | 0.3 | 0.2 | 0.1 | < 0.05 | 0.2 |
| office-warm | 38.2 | 0.1 | 1.8 | 0.3 | 0.4 | 0.2 | 0.2 | 0.1 | < 0.05 | 0.2 |
| laptop-cold | 85.0 | 12.8 | 7.9 | 1.0 | 0.4 | 0.2 | 0.2 | < 0.05 | < 0.05 | 0.3 |
| laptop-warm | 0.7 | -- | 0.5 | 0.1 | 0.3 | 0.1 | 0.2 | < 0.05 | -- | 0.2 |
| lobby-cold | 52.7 | 9.0 | 4.8 | 0.8 | 0.4 | 0.1 | 0.2 | < 0.05 | < 0.05 | 0.1 |
| lobby-warm | 0.6 | -- | 0.4 | 0.1 | 0.4 | 0.1 | 0.2 | < 0.05 | -- | 0.1 |

The warm laptop and lobby builds took half the wall time of this
measurement's first run on atomos-build3 (2.7 s against 5.5 s, 2.5 s
against 4.7 s). Their fetch fell from 0.3 s to 0.1 s: their package indexes
were answered from the bench's copy of the archive, not across the network.
Their packing fell from 2.0 s and 1.7 s to 0.5 s and 0.4 s, which this
measurement does not explain; the machine differs.

### The cache's hit rate

The plan steps taken from the cache, of all the plan steps, were the same
in every run of both versions. The bench checks this: runs of one version
that found the cache differently are not judged.

| Scenario | Taken from the cache |
|---|---:|
| office-cold, office-kernel-update, office-archive-move | 2 of 54 |
| office-warm | 35 of 54 |
| laptop-cold, lobby-cold | none of 30 and 23 |
| laptop-warm, lobby-warm | 30 of 30, 23 of 23 |
| lobby-test (the prober's build) | 19 of 19 |

- **The office's warm build:** all 19 steps it runs are the files machine's
  (`files.atomos.yaml`). The longest of them, medians:
  - building OpenZFS for its kernel, signing and installing it: 11.4 s;
  - the kernel, microcode and firmware: 8.5 s;
  - chrony: 5.2 s;
  - the keyboard: 3.0 s;
  - NetworkManager: 2.7 s.
- **The archive move:** 52 of 54 steps run again, both machines' (33 of the
  gateway's, 19 of the files machine's). The scenario empties the step
  cache to stand for a move: it measures what a move costs while the
  steps' cache keys follow the archive's whole state. It cannot show a
  change that keys steps by the packages they install (M15.53). A scenario
  of two real archive states is roadmap M15.85.

### `atomos test` on the lobby

The test's routes, medians per run:

| Phase | Seconds |
|---|---:|
| Start the prober on its wire | 25.4 |
| Wait for the answers to what is asked from inside | 85.2 |
| Wait for the prober's answers from every network | < 0.05 |
| Start the kiosk's image | 0.1 |
| The prober's build (all cached), packing, output and the rest | 1.5 |

Four of the kiosk's 181 claims failed in every run of both versions:
`kiosk:running`, `kiosk:shows`, `kiosk:display` and `kiosk:devices`. A
test that stops at a claim does less than one that holds them all, so the
bench measured the test and did not judge it (`left-out.tsv`: "measured,
not judged: not every claim of its test held").

**The cause** is in the image's serial log of a run of the same test,
`atomos test kiosk01.efi --keys atomos.project.keys/kiosk01 --leave-out
breaking --leave-out disturbing`, on atomos-build:

```text
env[528]: initializing drm backend
env[528]: [libseat/libseat.c:73] Seat opened with backend 'logind'
env[528]: no drm device found
env[528]: fatal: failed to create compositor backend
systemd[1]: atomos-kiosk.service: Main process exited, code=exited, status=1/FAILURE
```

`atomos test` starts the machine under test without a screen
(`Display::None`, `crates/atomos-cli/src/testing/qemu.rs`). The kiosk's
Weston finds no DRM device and ends, and the other three claims follow
from its service having failed. The acceptance tests boot the same kiosk
with a screen (`Display::Vga`). Until `atomos test` gives a screen-bound
image a screen, `atomos test` is measured and not gated.

### The seeds

Each scenario first builds a seed, once per version. The seed fills the
cache and fetches everything. Its time is said, never judged:

| Seed | before | candidate |
|---|---:|---:|
| office (atomos-build) | 236.5 s | 161.3 s |
| laptop-desktop (atomos-build8) | 67.6 s | 61.7 s |
| lobby (atomos-build8) | 53.3 s | 54.3 s |
| lobby, built for its test (atomos-build8) | 133.1 s | 141.9 s |

The office's second seed was answered from the archive's copy that the
first had filled.

### Left out

`left-out.tsv` names each scenario not compared, with its cause:

- **`studio-cold`, `studio-warm`:** blocked. The studio does not build
  from a checkout without an operator. Its router names the backup's
  public key, which is made with the project's vault, and its intranet
  opens a vault by passphrase.
- **`office-test`:** blocked. The gateway dials its provider with a
  password from the project's vault, which a test opens only with an
  operator's key. Its networks name no socket either. Its image would need
  a settings file built for the test.
- **`lobby-test`:** measured, not judged (above).

In the release tier, each of these is a skip of the `bench` stage. No row
of `ci/skips-allowed.tsv` allows it, so it holds `main` until the owner
consents.

## Conclusion

1. **The gate is honest.** All eight processor-time verdicts of the same
   version against itself, on two machines, are "same". Wall times varied
   by up to a factor of 3.3 between the rounds of one version, and none of
   that reached a verdict.
2. **A false red is rare by construction, and rarer in fact.** The bound
   on a release run with nothing changed is 1.5 × 10⁻⁴, whatever the
   noise. The rate from this noise is about 3.5 × 10⁻⁶. The second pass
   does the work: without it, a release run would be slower once somewhere
   0.32 % of the time here, and at most 3.5 % for any noise.
3. **What the gate resolves here.** Six rounds against six (twelve for
   warm builds) resolve a change of processor time of about, half the
   interval's width:
   - 8 % to 12 % for the cold builds (the office, the laptop, the lobby);
   - 3 % (the laptop) and 11 % (the lobby) for the warm builds of seconds;
   - 14 % for the office's archive move;
   - 17 % for the office's warm build, whose candidate runs spread by 14 %.

   The interval given with every verdict says what was resolvable. More
   rounds narrow it as about 1 / √rounds.
4. **Wall time is no gate on a shared machine.** Its intervals here run
   from ±5 % (the laptop, warm) to ×0.83 – 2.0 (the office's archive move).
5. **The PF rows' first targets, from the phases:**
   - the OpenZFS recipe: 113 s of a cold office build's 207 s of steps,
     and again on every kernel update;
   - the archive move's 52 steps run again;
   - the office warm build's 19 steps that never hit the cache;
   - the lobby test's 85 s waiting for answers from inside;
   - `atomos test`, which gives a screen-bound image no screen.

## Reproducing

The script and commands above, on a build VM. `--into` names an empty or
absent directory. It receives:

- `runs.tsv`: one row per run, with the load, the steps and the cache's
  hits;
- `phases.tsv`: one row per route step or span;
- `verdicts.tsv`: a scenario's pass, measure, medians, factor, interval,
  verdict and whether it gates;
- `left-out.tsv`: each scenario not compared, and why;
- `keys/`;
- `runs/<scenario>/<round>-<version>/`: each run's log and timeline.

The false-red rates come from this program, run on the rows of both
machines' `runs.tsv` joined under one header:
`python3 false-reds.py both.tsv`.

```python
"""The bench's false-red rate from measured noise (measurement 0191).

For each scenario of an A/A run -- the same version twice -- every way of
splitting its runs into a "before" and a "candidate" of equal size is judged
as `cargo xtask bench` judges (crates/atomos-ci/src/bench/statistics.rs: the
Hodges-Lehmann shift of the log times, the exact Mann-Whitney interval at
99 %, slower where its low end lies above 1 + least). The share of splits
judged slower is the chance that a run with nothing changed comes out slower
there, given the noise those runs show. A release run fails only where a
scenario is slower twice, in two independent passes.

Where there are more splits than SAMPLED (twelve runs a version: 2 704 156),
a fixed sample of SAMPLED splits, drawn with the seed 191, stands for them.

Read: runs.tsv of an A/A bench. Written: a line a scenario, then the run.
"""
import csv
import itertools
import functools
import math
import random
import sys
from collections import defaultdict


SAMPLED = 20000


def arrangements(n, m):
    """How many arrangements of n and m runs give each U, as the bench counts them."""
    # f(n, m, u) = f(n-1, m, u-m) + f(n, m-1, u)
    table = {}
    def f(a, b):
        if (a, b) in table:
            return table[(a, b)]
        width = a * b + 1
        if a == 0 or b == 0:
            row = [1] + [0] * (width - 1)
        else:
            left, down = f(a - 1, b), f(a, b - 1)
            row = [0] * width
            for u in range(width):
                row[u] = (left[u - b] if 0 <= u - b < len(left) else 0) + (down[u] if u < len(down) else 0)
        table[(a, b)] = row
        return row
    return f(n, m)


@functools.cache
def interval(n, m, confidence=0.99):
    counts = arrangements(n, m)
    total = sum(counts)
    tail = (1 - confidence) / 2
    below, rank = 0.0, 0
    for u, count in enumerate(counts[: n * m // 2]):
        nxt = below + count / total
        if nxt > tail:
            break
        below, rank = nxt, u + 1
    rank = max(rank, 1) - 1
    return rank, below if rank else counts[0] / total


def slower(before, candidate, least):
    differences = sorted(c - b for c in candidate for b in before)
    rank, _ = interval(len(candidate), len(before))
    return math.exp(differences[rank]) > 1 + least


def main(path, measure="cpu_s"):
    runs = defaultdict(list)
    with open(path, encoding="utf-8") as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            if row.get("ended", "done") == "done":
                runs[row["scenario"]].append(math.log(float(row[measure])))
    print("scenario\truns\tleast\tsplits\tslower\tshare\tshare_twice")
    never_twice, never_once = 1.0, 1.0
    for scenario, times in runs.items():
        least = 0.10 if scenario.endswith("-warm") else 0.03
        half = len(times) // 2
        times = times[: 2 * half]
        splits = slowers = 0
        every = math.comb(len(times), half)
        if every <= SAMPLED:
            choices = itertools.combinations(range(len(times)), half)
        else:
            # Too many to judge every one: a fixed sample, drawn alike each time.
            drawn = random.Random(191)
            choices = (drawn.sample(range(len(times)), half) for _ in range(SAMPLED))
        for chosen in choices:
            chosen = set(chosen)
            before = [times[i] for i in chosen]
            candidate = [times[i] for i in range(len(times)) if i not in chosen]
            splits += 1
            slowers += slower(before, candidate, least)
        share = slowers / splits
        never_once *= 1 - share
        never_twice *= 1 - share * share
        print(f"{scenario}\t{len(times)}\t{least}\t{splits}\t{slowers}\t{share:.5f}\t{share * share:.2e}")
    print(f"a release run: slower once somewhere {1 - never_once:.4f}, red (slower twice) {1 - never_twice:.2e}")
    for rounds in (6, 12):
        _, tail = interval(rounds, rounds)
        print(f"the bound at {rounds} against {rounds}, any noise: {tail:.5f} a scenario a pass, {tail * tail:.2e} twice")


if __name__ == "__main__":
    main(*sys.argv[1:])
```
