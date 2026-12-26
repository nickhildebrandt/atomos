# 0403 -- The noise of an image's start: the kiosk booted twenty times by one build

**Date:** 2026-12-25
**Question:** How far apart are two starts of the same image? The bench's
scenario `lobby-start` (roadmap M0.44, docs/ci.md "The images"; since
merged into `lobby-test`, which carries the same measure beside the
programs' time) boots the
lobby's kiosk image with `atomos test` once a round and version. It gates
the processor time the machine spent until its test daemon started, and
fails a release where that time is slower beyond a least change of 10 % at
99 %, measured twice. Two questions hang on that. How often does the gate
fail a release that changed nothing? And how large a slowdown does it tell
from the noise?
**Answer:** **No false alarm. In every one of the 1 848 ways to split the
runs into two versions of six, the gate judged the same build "undecided",
never slower. The highest lower end of an interval was ×1.068, below the
gate's ×1.10. But the noise is large: the start took 5.7 s to 11.8 s of
processor time, and it grew with the host's other load. On this host the
gate tells a slowdown of a quarter in 2.5 % of the splits, a half in 12 %,
twice the time in 73 %, and three times in every split.** On a quiet host
the noise is ±7 %: the five runs with at most 13 other threads busy took
5.7 s to 6.5 s.

| Quantity (20 runs) | Median | Lowest | Highest |
|---|---:|---:|---:|
| `machine-start-cpu`: processor time until the daemon started (gated) | 8.15 s | 5.68 s | 11.82 s |
| `machine-start`: the clock then | 9.16 s | 6.44 s | 24.31 s |
| `machine-ready-cpu`: processor time once every claim was answered | 37.9 s | 26.5 s | 98.3 s |
| `machine-ready`: the clock then | 114.5 s | 98.6 s | 166.6 s |
| `machine-memory`: every unit's proportional set size | 605 MiB | 440 MiB | 644 MiB |

- **The gate gave no false alarm.** The bench judges a scenario slower
  only where the whole 99 % interval of the Hodges-Lehmann shift lies above
  ×1.10, in a first pass and again in a second. Every way to split the
  first six rounds' twelve runs into two versions of six (924 splits),
  and the same for the last six rounds, was undecided: none slower, none
  faster, none the same. Without a first pass slower there is no second,
  so a release that changed nothing does not fail on noise like this.
- **The gate's power is low on a loaded host.** The same splits, the
  candidate's runs multiplied by a factor, came out slower in this many of
  1 848: ×1.25 in 46, ×1.5 in 216, ×2 in 1 351, ×3 in all. Needing slower
  twice, a doubling fails a release about half the time
  (0.73² ≈ 0.53). The gate holds what a slowdown on this scale breaks. It
  does not hold a drift of a few per cent.
- **The noise is the host's load.** Unlike the processor time of the
  bench's own programs, which measurement 0191 found within a few per cent
  under load, the guest's processor time grows with the host's: other
  lanes kept 10 to 63 of the 64 processors busy during the runs, the load
  average rising from 17 to 208. The five runs with at most 13 other
  threads busy spent 5.7 s to 6.5 s. Of the runs with more than 20, all
  but three spent over 7 s. So CONTRIBUTING §5d rule 45's premise, that
  processor time does not lengthen with a shared machine's load, holds
  for a program on the host but not for a guest's busy time. Why it does
  not -- the hypervisor's steal time not reaching the guest, or the
  guest's work slowed by its neighbours -- this measurement does not say.
- **The memory.** The kiosk's browser (`atomos-kiosk-program.service`)
  holds 377 MiB and its session (`session-c10.scope`) 173 MiB of the
  605 MiB. Every other unit holds less than 15 MiB, systemd-journald the
  most. Two runs held far less, 502 and 440 MiB, with the browser at
  271 and 250 MiB: in those runs readiness's processor time was 89 s and
  98 s, against a median of 38 s. Something in those two runs went
  differently, and the readings do not say what.
- **Every run failed a claim.** One of the kiosk's 202 claims did not
  hold in any run: `kiosk:devices` (`TESTD failed kiosk:devices
  [kiosk:-]` on every kept console of the A/A through the bench). It was
  the claim's own defect, not the image's and not a missing screen: it
  still asked for the console, `[ -c /dev/tty1 ]`, in the compositor's
  unit, after commit 368c1a8a80 (2026-12-25, decision 0293) had moved the
  console into the unit of its holder, `atomos-kiosk-console.service`,
  and out of the compositor's. A boot with the claim taken apart on
  atomos-build19 held every other part of it -- no block device, no
  `/dev/mem`, `/dev/kmsg`, `/dev/input` or card node, the device policy
  closed -- and failed the console alone. The claim now asks that the
  compositor holds no console at all; the image built again by the
  mended tree on atomos-build19 answered 203 claims, none failed
  (`kiosk:devices` held). The bench as first written left a test whose
  claims failed out, "measured, not judged", so the gate would never
  have judged a start. It now judges the machine's start in any case, as
  it is read before the first claim is asked, and the programs' time
  only where every claim held (docs/ci.md "The images").

---

## Input

- **The code:** the tree of block imageperformance: the base
  `1fe225bebb` with this block's staged change. The same checkout served
  as "before" and "candidate", so this is an A/A run, and whatever the
  gate tells apart is noise.
- **The programs:** release programs, built and laid out as the release
  builds them (`cargo build --release --workspace --bins`, then
  `release_lay` of `ci/release-flags.sh`).
- **The project:** `examples/lobby`, its kiosk image `kiosk01`, booted by
  `atomos test` from the lobby's tested seed.
- **Rounds:** ten per version (`--rounds 10`), the versions taking turns
  (A B, B A). The gate itself asks for six; the splits above use six.

## Hardware

atomos-build16, an Azure build VM shared with the other lanes' gates
while it was measured: AMD EPYC 9V45, 64 processors, 251 GiB, Debian 13,
the work disk XFS on local NVMe. The load average was 17 at the bench's
start and 76 at its end; `runs.tsv`'s `other_threads` gives each run's.
The bench ran 2026-12-25 between about 18:25 and 19:45 UTC. Nothing was
measured on the workstation.

## Command lines

Started from the workstation, verbatim (`$TMPDIR` the lane's own):

```sh
systemd-run --user --collect --unit=imageperformance-aa2 -p RuntimeMaxSec=18000 \
  -p StandardOutput=append:$TMPDIR/aa2.log -p StandardError=append:$TMPDIR/aa2.log \
  --working-directory=/home/nick/tcc/atomos-imageperformance \
  --setenv=VM_SLOT=$VM_SLOT --setenv=VM_RUN_TIMEOUT=17000 --setenv=HOME=$HOME \
  --setenv=PATH=$PATH --setenv=TMPDIR=$TMPDIR --setenv=CARGO_BUILD_JOBS=6 \
  /home/nick/tcc/atomos-coordination/vm-run.sh /home/nick/tcc/atomos-imageperformance -- \
  bash -c 'set -u; [ "${CARGO_TARGET_DIR:-$PWD/target}" = "$PWD/target" ] || ln -sfn "$CARGO_TARGET_DIR" target;
    cargo build --locked -q --release --workspace --bins || exit 11;
    . ci/release-flags.sh && release_lay "$PWD" "$PWD/target" || exit 12;
    into="$PWD/target/aa2-lobby-start"; rm -rf "$into"; nproc; cat /proc/loadavg;
    cargo xtask bench --before "$PWD" --candidate "$PWD" --into "$into" --scenario lobby-start --rounds 10;
    status=$?; echo "BENCH_EXIT=$status"; cat /proc/loadavg;
    for f in verdicts runs readings left-out outstanding; do echo "== $f.tsv"; cat "$into/$f.tsv"; done;
    for c in "$into"/runs/lobby-start/*/consoles/*/image.serial.log; do echo "== $c";
      grep -a "TESTD measured\|TESTD summary" "$c"; done; exit $status'
```

The bench ended with status 2. Every run's claims had failed, so the
scenario was left out and its `readings.tsv` stayed empty (above). The
readings were taken from the consoles it kept, `image.serial.log` of each
run, as its daemon wrote them (docs/boot/testd.md "What coming up took").

## Results

Kept beside this record, in
[`0403-the-noise-of-an-image-s-start/`](0403-the-noise-of-an-image-s-start/):

- `runs.tsv`, as the bench wrote it.
- `readings.tsv`, the consoles' readings in the bench's own form, one row
  a reading, in the order the runs ran.

The splits are the bench's own tests:
`the_same_image_twice_is_judged_slower_by_no_split_of_measurement_0403`
and `a_slower_start_is_told_from_measurement_0403_s_noise_as_its_size_says`
(crates/atomos-ci/src/bench/tests.rs). They judge every split with
`atomos_statistics::compared` at the bench's confidence and the machine's
least change (`MACHINE_LEAST`), and they fail if this record's numbers no longer come out.

| Round | Version | Other threads | Load at start | Start, processor (s) | Start, clock (s) |
|---:|---|---:|---:|---:|---:|
| 0 | before | 10.7 | 17.3 | 6.07 | 6.92 |
| 0 | candidate | 11.5 | 11.5 | 6.50 | 7.80 |
| 1 | candidate | 10.5 | 10.4 | 5.71 | 6.44 |
| 1 | before | 44.5 | 12.6 | 9.15 | 10.93 |
| 2 | before | 28.9 | 56.1 | 5.81 | 6.64 |
| 2 | candidate | 54.1 | 76.2 | 11.21 | 13.58 |
| 3 | candidate | 56.2 | 208.1 | 10.46 | 24.31 |
| 3 | before | 38.3 | 179.0 | 5.68 | 6.50 |
| 4 | before | 23.1 | 116.1 | 6.15 | 7.00 |
| 4 | candidate | 36.4 | 44.8 | 8.25 | 9.29 |
| 5 | candidate | 13.2 | 48.6 | 5.77 | 6.55 |
| 5 | before | 9.8 | 19.8 | 6.03 | 7.12 |
| 6 | before | 23.5 | 14.7 | 9.12 | 11.97 |
| 6 | candidate | 22.7 | 32.3 | 8.11 | 9.05 |
| 7 | candidate | 52.0 | 33.8 | 9.13 | 10.52 |
| 7 | before | 45.0 | 143.6 | 7.02 | 8.02 |
| 8 | before | 45.4 | 65.8 | 8.19 | 9.26 |
| 8 | candidate | 46.6 | 66.2 | 9.81 | 11.48 |
| 9 | candidate | 62.6 | 92.0 | 11.82 | 14.90 |
| 9 | before | 58.3 | 124.6 | 8.75 | 9.79 |

## Conclusion

The gate is safe: on this noise it fails no release that changed
nothing. It is coarse: a start twice as slow fails a release about half
the time, three times as slow always. It becomes finer only on a quieter
host. Making it finer means measuring the guest's start where nothing
else runs, or taking the host's load out of the guest's time. Either one
needs a measurement of its own before the least change goes below 10 %.
Until then the machine's start keeps 10 %.

**The bench judging it.** Once the bench judged a machine's start despite
failed claims, the same A/A ran again through it, on atomos-build19
(Debian 13, 6.12.122+deb13-cloud-amd64; 2026-12-25, 19:12 to 20:26 UTC;
the load average up to 276), started as above with the unit
`imageperformance-aa3` and `--into target/aa3-lobby-start`. The bench
ended with status 0: `machine-start-cpu` was ×0.96, its interval ×0.67 to
×1.38, undecided, so the gate held. The start took 6.0 s to 13.4 s of
processor time. Its own `verdicts.tsv`, `runs.tsv` and `readings.tsv` are
kept in [`judged-by-the-bench/`](0403-the-noise-of-an-image-s-start/judged-by-the-bench/).

Earlier the same day an A/A with the daemon's first readings, readiness
alone (`imageperformance-aa`, atomos-build12), ended the same way: every
run's claims failed and nothing was judged. Its consoles showed the
readings arriving whole on every run's console.
