# 0216 -- The start of an app stage by stage, and what `cgroup_favordynmods` gains and costs

**Date:** 2026-12-28 (first taken 2026-12-23 by the confinement
review's part 1, never landed; every figure here is of the runs below:
six boots in the night, four in the morning with the landed harness)
**Question:** How long does an app of the atomos Desktop take from the
request to start it to the first frame the compositor has used (SP-5's
measure), spawned and as a unit of the system's service manager for the
person, and how much of it is the unit? What does the kernel's
`cgroup_favordynmods` gain an app's start, and what does it cost forks
and exits -- one at a time, on every processor at once, and in a build
with as many jobs as processors -- so that rule R22.51 (the image of a
desktop session boots with it) rests on both sides measured on one
guest (D-20261227-0040: apps start really fast in spite of all the
separation)?
**Answer:** **The word took about half of what a unit of the system's
manager adds to a warm start before the app's first Wayland message:
27.6 against 52.8 ms over 40 pairs a side, on a QEMU guest of a shared
build VM. Its price showed as a hint only: with every processor
forking at once, two of the night's three boots with the word were
dearer than every boot without, and the morning's two were cheaper.
The build, the session's real parallel work with as many jobs as
processors, was not dearer with it, boot for boot, and the stop
condition rests on the build. The price does not outweigh the gain;
the laptop's figures, its parallel forks among them, say how large
both are there.**
- **The unit's share** (warm: the unit's first Wayland message less the
  spawned one of the same round, 10 pairs a boot):
  - with the word: 23.8 (W1), 51.4 (W3), 15.5 (W4) and 25.9 ms (W5),
    27.6 ms over all 40 pairs;
  - without: 41.3 (O2), 49.0 (O3), 49.1 (O4) and 69.8 ms (O5),
    52.8 ms over all 40;
  - a rank test of the 40 pairs against the 40 gives z = -2.96; by
    boots, the unit of replication, three of the four boots with the
    word lie below every boot without, and W3 above O2 alone (13 of 16
    comparisons, p ~ 0.1 one-sided by the exact rank test of four
    against four);
  - the two pairs of boots run with the landed harness (W4, W5 against
    O4, O5) agree: 25.1 against 59.0 ms over their 20 pairs a side.
- **The unit's own stages** (warm medians of 40 runs, with the word
  against without): the fork 17.1 against 19.9 ms after the request,
  the first message 97.1 against 130.1 ms. The spawned floor is the
  same either way (37.9-75.2 ms a boot with the word, 57.0-84.3
  without): what the word changes is the unit's, mostly after the fork.
- **Cold** (3 pairs a boot), the unit's share spreads from -126 to
  +230 ms: the page cache's reads, not the hierarchy.
- **The first frame is used 0.8 to 2.1 s after the request**, however
  the app is started -- three to ten times SP-5's warm budget of 220 ms,
  on a 4-vCPU guest with Mesa's software rasteriser.
- **The price.** Every processor forking at once, against the same
  boot's serial rounds, took 0.59-1.10 of a serial round with the word
  and 0.82-1.15 without (medians 0.79 and 0.86). The night's boots hinted
  at the documented price -- two of the three boots with the word, 0.98
  and 1.10, lay above all three without -- and the morning's did not:
  0.59 and 0.74 with the word, 0.82 and 1.15 without. The build of one
  crate with `-j 4` took, beside the boot without the word run after
  it, 1.36/1.39, 1.70/1.65, 0.96/0.98 and 1.74/1.35 s.

---

## Input and hardware

- **Host:** atomos-build5, an Azure VM with 64 vCPUs, KVM and Debian 13,
  shared with other lanes' runs. Its load per core at each run's start
  and end (vm-qemu's own lines): W1 3.98 and 5.07, O1 5.33 and 3.56,
  W2 1.77 and 1.77, O2 3.27 and 2.35, W3 1.10 and 1.56, O3 2.80 and
  4.71, W4 2.12 and 1.83, O4 1.16 and 1.15, W5 2.01 and 1.00, O5 1.32
  and 0.82.
- **Guest:** atomos's bounded desktop fixture (`a_desktop_with`,
  `alarms.rs`), the same for every boot.
  - **Hardware:** 4 vCPUs and 4096 MiB (`MemTotal` 3,974,440 kB), the
    desktop's hardware of `its_hardware`.
  - **Image:** built from the tree under test, with `ada` logged in by
    key.
  - **Kernel:** `6.12.122+deb13-amd64`, with the image's own command
    line; cgroup2 mounted `rw,nsdelegate,memory_recursiveprot`, and
    `rw,nsdelegate,favordynmods,memory_recursiveprot` in a boot with the
    word.
  - **Userland:** systemd `257 (257.13-1~deb13u1)`, the
    compositor `atomos-compositor` with Mesa's software rasteriser.
  - **Steal:** about 1-3 % of the guest's ticks (`/proc/stat`, read
    before and after each series); the guest's own load 0.3-0.9 before
    each series (only the runs).
- **Trees:** develop 342d21d3e4 with this record's block staged (its
  harness, the word in `DESKTOP_COMMAND_LINE`, the claim). The boots
  without the word were built from the same tree with one line of
  `deliver::cmdline` leaving the word out, laid for the run and taken
  back after it -- never staged:
  `let desktop = DESKTOP_COMMAND_LINE.iter().filter(|_| booted.desktop)`
  `.filter(|word| **word != FAVOURED_DYNAMIC_MODIFICATIONS);` -- the
  image's line is the one atomos-init holds the running line to
  ([decision 0102](../decisions/0102-the-image-s-own-command-line.md)),
  so that another line is another image. A boot says which it is by
  what the kernel shows (`/proc/cmdline` and the hierarchy's options
  agreeing), and the desktop's claim `desktop:cgroup/favordynmods` held
  exactly in the boots with the word.
- **The harness as run:** the night's boots (W1 to O3) waited for a
  run's frame by pausing a second on the host between read-backs of the
  guest's log. The morning's (W4 to O5) ran the landed harness: the
  guest counts the callbacks' `done`s in the log once a second until
  one more is there, the stages are read back, and a `done` that is not
  the frame's is looked past and waited beyond (§5d rule 44: a test
  waits for an event). Either way the stages are libwayland's own
  stamps; what the wait changes is only when the guest is asked. The
  morning's trees add fix round 1's claim kind and tests, nothing on
  the path a start takes. The harness then moved with its block onto
  develop 8e9f68344f1, where no app starts at login any more (624657b6333,
  rulebook R22.63): it opens the Clocks as a launcher opens it, by the
  bus, before it reads the session's instance; what it times after that
  is unchanged.
- **The app:** the Clocks (`/usr/bin/atomos-clocks`), which the
  measured trees' session started at login.

### Where today's images differ

On develop an app is a unit of the person's own service manager
([decision 0239](../decisions/0239-every-app-is-activatable-by-its-own-unit.md)):
`Type=dbus`, `Slice=app.slice`, started by D-Bus activation on its
first use (the measured trees' session also started it at login). The system's manager with `User=` in the root-owned
`user-<uid>-app.slice` is the form D-20261223-0802 and -0822 leave a
person's programs (roadmap M22.238, 12-appunits), and the only unit this
record times. Three things of it are this harness's, not the image's:

- the unit file is laid in `/run/systemd/system` by root, named as
  12-appunits names it (`atomos_app_id::app_unit_for`), with the
  image unit's confinement lines and the session's environment, and
  started by `systemctl start` -- the launcher's request and its
  authorisation are not timed;
- it is `Type=exec`: the system's manager has no session bus to wait on
  for `Type=dbus`, and the stages read stop at the fork and the app's
  own log;
- the session's own instance of the Clocks is opened as a launcher opens
  it, read, and stopped and masked for the boot through the person's
  manager, the one use of that manager here.

The ways of the person's own manager -- a unit it starts, and the bus
activation the launcher asked it for, both timed by the first take on
2026-12-23 -- are not timed again: they go with that manager
(D-20261223-0802, -0822).

## Method

The harness is `crates/atomos-cli/tests/acceptance/app_start.rs`, run by
the ignored test `the_start_of_an_app_is_measured_stage_by_stage` in
`crates/atomos-cli/tests/qemu/desktop_session.rs`; its module
documentation is the method in full. In short:

**Clock and log.** The app's environment carries `WAYLAND_DEBUG=client`,
so libwayland logs each message stamped with `CLOCK_REALTIME` in
microseconds modulo 2^32 (`wl_closure_print`, as the perf lab's
`launch.py` reads it). The request's time is `date +%s%6N` on the guest,
read right before it.

**The ways, alternating within each round:**
1. **spawned:** the program started by a login of `ada`'s with the
   session's environment (`env -i`), no unit;
2. **unit:** `systemctl start app-<id>@<uid>.service` by root, the unit
   of the system's manager above.

**Each run:** every instance stopped and waited for; cold runs only,
`sync; echo 3 > /proc/sys/vm/drop_caches`; three seconds idle; the
request; then the stages read back: the unit's `InactiveExitTimestamp`
(the job) and `ExecMainStartTimestamp` (the fork), and from libwayland's
log the first message, `xdg_surface.get_toplevel`, the toplevel's first
`commit` after an `attach` of a buffer, and the `done` of the
`wl_callback` asked by `frame` for that commit -- the first frame the
compositor has used.

**Series in each boot, in order:**
1. **The prices:** 2,000 fork, exec and exit of `/bin/true` by the
   guest's shell, one loop a round (serial), and as many loops at once as
   the guest has processors (parallel), 1 + 10 rounds each, the first
   discarded; then a build of `regex-syntax` 0.8.12 (no dependency, no
   build script, its manifest's optional and development dependencies
   left out) by cargo with `-j $(nproc)`, offline, from a tmpfs, with the
   toolchain the test was built with (Rust 1.101.0) copied into the
   guest: 1 + 10 builds, the first discarded, each from an empty target.
2. **Warm:** 1 + 10 rounds of both ways, the first discarded.
3. **Cold:** 3 rounds of both ways.
4. **The remount:** the hierarchy remounted with the option, then with
   every option it showed before but that one, and what the kernel shows
   after each.

**Boots:** alternated, with the word and without, one at a time on
build5, each a fresh guest of a fresh image.

## Command lines

Each boot, the tree laid with or without the word, on atomos-build5,
[as a QEMU test is run](README.md#running-a-records-commands):

```
cargo test --locked -p atomos-cli --features qemu --test qemu -- \
  --ignored --exact desktop_session::the_start_of_an_app_is_measured_stage_by_stage --nocapture
```

Runs, in order, each exit 0 unless said (the QEMU runs' names):

| Boot | Word | Wait | Run | Note |
|---|---|---|---|---|
| W1 | with | pause | `20261227T223923` | |
| O1 | without | pause | `20261227T231509` | red at the build price's round 2 (rustc failed; the cause was cut off); its fork prices stand |
| W2 | with | pause | `20261227T234654` | red at the build price's round 1, as O1; its fork prices stand |
| O2 | without | pause | `20261227T235511` | the harness now copies only the toolchain's libraries and says a failed build's log |
| W3 | with | pause | `20261228T002335` | |
| O3 | without | pause | `20261228T003420` | |
| W4 | with | wait | `20261228T044203` | the landed harness |
| O4 | without | wait | `20261228T045343` | |
| W5 | with | wait | `20261228T052039` | |
| O5 | without | wait | `20261228T060103` | |

## Results

Milliseconds after the request: medians, with p90 (linear
interpolation) in brackets; n = 10 warm and 3 cold a way and boot.

| Boot | Series | → job | → fork | → first Wayland message | → toplevel | → first commit | → frame used | fork → first message |
|---|---|---|---|---|---|---|---|---|
| W1, with | spawned, warm (10) | -- | -- | 72.0 (87.9) | 270.5 | 375.8 | 1310.9 (1899.6) | -- |
| W1, with | spawned, cold (3) | -- | -- | 202.2 (214.6) | 447.4 | 537.8 | 1771.6 (1956.4) | -- |
| W1, with | unit, warm (10) | 24.0 | 19.6 (25.4) | 101.0 (110.6) | 515.9 | 631.1 | 1852.0 (2478.6) | 77.2 |
| W1, with | unit, cold (3) | 33.5 | 31.9 (36.3) | 262.7 (270.2) | 1013.4 | 1245.3 | 2022.0 (2282.2) | 234.1 |
| O2, without | spawned, warm (10) | -- | -- | 65.6 (85.6) | 248.9 | 346.1 | 1395.2 (1692.9) | -- |
| O2, without | spawned, cold (3) | -- | -- | 199.6 (237.8) | 423.2 | 513.8 | 1185.5 (1529.7) | -- |
| O2, without | unit, warm (10) | 27.7 | 25.9 (37.0) | 118.0 (186.1) | 348.3 | 468.6 | 1486.7 (2685.4) | 91.4 |
| O2, without | unit, cold (3) | 30.2 | 29.1 (31.6) | 268.1 (281.0) | 913.4 | 1013.6 | 1795.5 (2143.4) | 239.3 |
| W3, with | spawned, warm (10) | -- | -- | 75.2 (95.7) | 266.2 | 364.0 | 1268.6 (1620.1) | -- |
| W3, with | spawned, cold (3) | -- | -- | 219.4 (228.4) | 520.0 | 628.8 | 1260.2 (1958.6) | -- |
| W3, with | unit, warm (10) | 27.1 | 25.2 (31.3) | 120.2 (140.7) | 474.6 | 733.8 | 1476.0 (1861.7) | 91.6 |
| W3, with | unit, cold (3) | 33.6 | 31.8 (32.3) | 233.7 (246.3) | 568.7 | 698.3 | 1502.7 (1742.9) | 201.9 |
| O3, without | spawned, warm (10) | -- | -- | 84.3 (100.2) | 358.6 | 487.2 | 1201.3 (1329.2) | -- |
| O3, without | spawned, cold (3) | -- | -- | 246.2 (263.3) | 605.3 | 723.6 | 1500.8 (1564.7) | -- |
| O3, without | unit, warm (10) | 27.1 | 25.3 (29.9) | 139.3 (163.1) | 735.5 | 1022.8 | 2083.4 (2342.3) | 113.7 |
| O3, without | unit, cold (3) | 36.3 | 34.8 (44.4) | 331.2 (339.9) | 703.8 | 827.2 | 1519.1 (1603.6) | 295.3 |
| W4, with | spawned, warm (10) | -- | -- | 51.7 (73.4) | 205.0 | 269.8 | 769.6 (1366.5) | -- |
| W4, with | spawned, cold (3) | -- | -- | 142.7 (266.1) | 307.5 | 372.2 | 1261.7 (1346.5) | -- |
| W4, with | unit, warm (10) | 12.4 | 11.9 (24.0) | 60.7 (125.0) | 289.9 | 402.6 | 1109.2 (1936.7) | 50.1 |
| W4, with | unit, cold (3) | 38.4 | 35.1 (39.5) | 351.6 (379.1) | 865.7 | 988.5 | 1901.1 (2053.0) | 316.5 |
| O4, without | spawned, warm (10) | -- | -- | 57.0 (106.1) | 238.6 | 351.1 | 1088.7 (1440.7) | -- |
| O4, without | spawned, cold (3) | -- | -- | 183.5 (356.8) | 400.2 | 507.9 | 1144.8 (1478.1) | -- |
| O4, without | unit, warm (10) | 18.6 | 17.7 (35.1) | 115.8 (146.4) | 592.0 | 719.9 | 1406.5 (2363.8) | 92.2 |
| O4, without | unit, cold (3) | 34.5 | 31.8 (33.4) | 307.1 (371.1) | 757.1 | 873.7 | 1549.8 (2084.4) | 273.3 |
| W5, with | spawned, warm (10) | -- | -- | 37.9 (60.1) | 155.8 | 222.4 | 904.7 (1279.7) | -- |
| W5, with | spawned, cold (3) | -- | -- | 329.6 (648.1) | 668.5 | 789.7 | 2259.5 (2676.1) | -- |
| W5, with | unit, warm (10) | 11.6 | 11.1 (18.3) | 67.5 (109.3) | 344.3 | 565.5 | 1201.9 (2125.4) | 56.4 |
| W5, with | unit, cold (3) | 28.6 | 26.9 (34.8) | 326.7 (361.3) | 713.0 | 852.3 | 2166.8 (2324.6) | 299.8 |
| O5, without | spawned, warm (10) | -- | -- | 59.5 (125.2) | 282.9 | 396.1 | 987.2 (2243.1) | -- |
| O5, without | spawned, cold (3) | -- | -- | 317.7 (341.0) | 638.9 | 771.9 | 1465.9 (2088.5) | -- |
| O5, without | unit, warm (10) | 22.9 | 19.2 (23.1) | 133.4 (171.1) | 723.2 | 1098.8 | 1989.9 (2713.4) | 109.8 |
| O5, without | unit, cold (3) | 22.2 | 21.2 (22.7) | 195.5 (212.9) | 356.1 | 432.7 | 972.0 (1417.2) | 174.3 |

**The unit's share, paired** (the unit's first message less the
spawned one of the same round):

| Boot | Word | Wait | warm (10 pairs) | unit later in | cold (3 pairs) |
|---|---|---|---|---|---|
| W1 | with | pause | 23.8 | 9 of 10 | 60.5 |
| O2 | without | pause | 41.3 | 10 of 10 | 62.9 |
| W3 | with | pause | 51.4 | 9 of 10 | 30.1 |
| O3 | without | pause | 49.0 | 10 of 10 | 74.5 |
| W4 | with | wait | 15.5 | 7 of 10 | 230.5 |
| O4 | without | wait | 49.1 | 9 of 10 | 12.3 |
| W5 | with | wait | 25.9 | 10 of 10 | 40.4 |
| O5 | without | wait | 69.8 | 9 of 10 | -126.2 |
| all four | with | | 27.6 (40) | | |
| all four | without | | 52.8 (40) | | |

**The prices** (microseconds a round: 2,000 forks, or 4 × 2,000 at
once; or one build; medians of 10 rounds):

| Boot | Word | serial | parallel | parallel / serial | build |
|---|---|---|---|---|---|
| W1 | with | 2,825,274 | 2,766,604 | 0.98 | 1,364,466 |
| O1 | without | 3,314,794 | 2,859,148 | 0.86 | -- |
| W2 | with | 1,819,693 | 1,997,924 | 1.10 | -- |
| O2 | without | 3,554,220 | 2,995,582 | 0.84 | 1,389,074 |
| W3 | with | 3,725,439 | 2,943,862 | 0.79 | 1,699,714 |
| O3 | without | 3,071,495 | 2,732,220 | 0.89 | 1,645,077 |
| W4 | with | 3,176,633 | 1,882,442 | 0.59 | 957,684 |
| O4 | without | 3,568,359 | 2,931,758 | 0.82 | 978,928 |
| W5 | with | 2,923,508 | 2,167,154 | 0.74 | 1,736,264 |
| O5 | without | 1,822,402 | 2,100,930 | 1.15 | 1,349,072 |

A serial round is about 0.9-1.9 ms a fork, exec and exit of
`/bin/true`.

**The remount.** In every boot that reached it (W1, O2 to O5), after
the remount with the option, the remount without it still showed it:
`rw,nsdelegate,favordynmods,memory_recursiveprot` both times, also in
the boots booted without the word. The kernel's
`apply_cgroup_root_flags` takes the flag away on a reconfiguration that
lacks it; that `mount(8)` hands back the options the mount table shows
on a remount is the likely reason, and is not traced here. On a machine
booted with the word no reconfiguration can take it away:
`cgroup_init_fs_context` adds it to every context, a remount's too.

## The kernel and systemd

- **The documentation**, `Documentation/admin-guide/cgroup-v2.rst` of
  Debian's linux-source 6.12.122 (lines 187-193): "favordynmods --
  Reduce the latencies of dynamic cgroup modifications such as task
  migrations and controller on/offs at the cost of making hot path
  operations such as forks and exits more expensive. The static usage
  pattern of creating a cgroup, enabling controllers, and then seeding
  it with `CLONE_INTO_CGROUP` is not affected by this option."
- **The source** (`kernel/cgroup/cgroup.c`, same version):
  `cgroup_favordynmods=` sets `have_favordynmods`; `cgroup_init_fs_context`
  adds `CGRP_ROOT_FAVOR_DYNMODS` to every mount and remount; the flag's
  switch (`cgroup_favor_dynmods`) holds `cgroup_threadgroup_rwsem`'s
  `rcu_sync` entered, so that the read side every fork and exit takes is
  the slow one, and the write side a migration takes needs no grace
  period; `cgroup_show_options` prints `,favordynmods`.
- **How systemd places a unit's process:** systemd 257.13's
  `libsystemd-shared-257.so` imports `pidfd_spawn` and
  `posix_spawnattr_setcgroup_np` (glibc 2.39), so the unit's main process
  is seeded into its control group with `CLONE_INTO_CGROUP`, the static
  pattern the second sentence names. What the word can change for an
  app is therefore the rest of what its start does to the hierarchy --
  the control group made, its controllers turned on; which part of the
  ~25 ms is which is not traced here.

## Conclusion

- **The word halves a unit's share of a warm start here.** Over 40
  pairs a side, the unit's share is 27.6 ms with the word and 52.8 ms
  without, as the first take (2026-12-23) saw with the flag set by a
  remount. Three of four boots with the word lie below every boot
  without; W3 lies within their range.
  The first message comes 33 ms earlier, the fork 2.8 ms: the word's
  gain falls after the fork, which systemd seeds with
  `CLONE_INTO_CGROUP`.
- **The price did not show, and its strongest case was looked for.**
  Every processor doing nothing but fork, exec and exit at once is
  where the documented price would show first: the night's boots
  hinted at it, the morning's contradicted it, and over five boots a
  side the ratio to the same boot's serial rounds overlaps whole
  (0.59-1.10 against 0.82-1.15). **The stop condition rests on the
  build**, the session's real parallel work: four pairs of boots,
  1.36/1.39, 1.70/1.65, 0.96/0.98 and 1.74/1.35 s, three within 4 %
  and the last the host's (W5 against O5, whose serial forks also moved
  by a factor of 1.6). The price does not outweigh the gain; rule
  R22.51 stands (D-20261227-0040).
- **The host's load is the measurement's limit.** build5 ran other
  lanes' work at 0.8-5.3 times its 64 processors; a serial round moved
  by a factor of two between boots, with the word and without alike.
  Only comparisons within one boot are read as the word's. Ratios of
  this record hold for QEMU on build5, not for a laptop.
- **SP-5 is not met in this guest by any way of starting**: the plain
  spawn takes 0.8-1.4 s to its first used frame warm. The unit is not
  the reason; the app's initialisation and the compositor's first frame
  under the software rasteriser are.
- **Rule R22.51 stands**: the image of a desktop session boots with
  `cgroup_favordynmods=true`
  (`atomos_config::expectations::DESKTOP_COMMAND_LINE`), and the claim
  `desktop:cgroup/favordynmods` says on every running desktop that it
  is in force.

## For the laptop (QA's next round)

The figures this record cannot give, for QA to take by the hardware
harness on the test laptop, in boots with and without the word:

- each app's start from the press to its `execve` and to its first used
  frame, cold and warm, 20 starts each;
- the price where it would show first: as many loops of 2,000 fork,
  exec and exit of `/bin/true` at once as the laptop has processors,
  against one loop at a time, 10 rounds each after one discarded, and a
  build of one crate with `-j` the processor count -- the harness's
  `forks` and `builds`, on the laptop's own processors, where QEMU's
  guest on a shared host cannot say it.
