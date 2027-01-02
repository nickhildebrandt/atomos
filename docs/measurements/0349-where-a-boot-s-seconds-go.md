# 0349 -- Where a desktop machine's boot spends its seconds

**Date:** 2026-12-24
**Question:** Measurement 0208 put a desktop machine's time from the
kernel's start to the compositor serving at about 7.8 s and the firmware's
time before it at "about 2 s", and split neither. The study of old
technology (D-20261224-0545-5; its §2.12) named seven candidates that need
numbers before anything is chosen. Where do a boot's seconds go -- before
the kernel, in the kernel and `atomos-init`, in systemd's units up to the
session, and in the compositor -- started the first time and again; which
units lie on the session's critical chain; and what do four changes buy,
each against the boot as it is: no zram swap (`systemd.zram=0`), one
processor instead of two, the journal no longer forwarded to the serial
console, and on a 4K screen whose console is the kernel's and systemd's,
`loglevel=4 systemd.show_status=error`? And what does `swtpm_setup` cost a
test machine?
**Answer:**
On the build VMs (round 1), a desktop machine on two processors started for
the first time served 7.07 s after its kernel's start at the median on a
quiet host, and 7.48 s when started again. Before the kernel's clock
starts, the machine spends another 2.6 to 2.9 s in QEMU's setup, the
firmware, systemd-boot and the stub together; on these machines they
cannot be split. The phases' own medians are 2.31 s in the kernel and
`atomos-init`, 3.37 s from systemd's start to the session's start, and
1.12 s from the session's start to the compositor serving; medians of
parts do not add up to the median of the whole.

On a first start the session's critical chain runs through zram's swap,
`tmp.mount`, `systemd-tmpfiles-setup`, `ldconfig.service` (0.47 s, the
whole of it on the chain) and `sysinit.target` at 4.83 s, then D-Bus and
NetworkManager (0.33 s) to the session at 5.63 s. On every start after the
first, the chain runs instead through `atomos-ssh-host-key-open.service`,
which opens the SSH host key that the TPM keeps. That unit took 2.18 s at
the median on a quiet host, and no less than 1.89 s on any of the 36
such starts (section 3). It moved `sysinit.target` to 5.59 s.

The four changes, each against the boot as it is, on a quiet host:

- **One processor instead of two:** +2.04 s on a first start (95 %: +1.61
  to +3.06) and +3.08 s on a start again (+2.40 to +4.15). All of it is in
  the units and the compositor; before and in the kernel no difference
  showed (every interval holds 0).
- **Journal forwarding to the serial console off:** −0.79 s on a first
  start (−1.13 to −0.02, at the edge), and in the compositor −0.24 s and
  −0.22 s on both starts (each interval below 0).
- **zram off:** no difference shown in 72 boots against 72, 36 of each
  start (served on any host −0.03 s first, −1.27 to +1.20; +0.56 s again,
  −1.50 to +2.26), on a host too busy for intervals narrower than a
  second. The chain bounds what it could win: without the swap,
  `local-fs.target` comes 0.14 s sooner, as the chain then waits for the
  other mounts (section 3).
- **`loglevel=4 systemd.show_status=error` on a 4K screen:** no
  difference shown. `multi-user.target` came 0.22 s sooner on a first
  start on a quiet host (−0.72 to +0.21) in the round that compared the
  arms in the harness, and 0.33 s sooner (−0.80 to −0.01) in the first
  round: a third of a second at most, its sign alone consistent.

`swtpm_setup`, timed where it runs at the machine's start, took 0.31 s at
the median for a new machine on a quiet host (0.40 s on any; 0.20 to
0.91 s over all 36) and 0.01 s when its state was already there. Debian's OVMF writes no debug
log and has no performance table, and systemd-boot leaves no `LoaderTime*`
on these machines. So the firmware's share is measured only as part of
the span before the kernel.

## 1. What was measured

**The harness.** Measurement 0208's ignored test,
`desktop_session::the_desktop_s_time_from_the_kernel_s_start_to_the_compositor_serving`
(`crates/atomos-cli/tests/qemu/desktop_session.rs`), extended, with a twin
on one processor, `desktop_session::the_desktop_s_time_to_serve_on_one_processor`.
Both build the desktop test's image once -- the bounded fixture with
`ada`'s desktop session and `socat`, the atomos Manual and the atomos
Desktop beside the release programs -- and start 36 machines from copies of
its disk, each the first time and again, as 0208 does: KVM, 3 GiB, a VGA
screen of 1280 by 800, an HDA card, Secure Boot on Debian's OVMF with the
project's db key enrolled, `swtpm`, one virtio card on QEMU's user network;
two processors, or one in the twin. For each boot the test says:

- when the compositor served, by the stamp of its line on the console --
  journald's, in the kernel's monotonic clock, as it forwards the line
  (0208's measure) -- its slowest stretch, and the load the host met
  (`atomos_testkit::contention`);
- how long `swtpm_setup` took at the machine's start, read from the TPM's
  log: the testkit times its one run where it makes it and writes the time
  there (`atomos_testkit::qemu::MANUFACTURING_TOOK`, read by
  `manufacturing_took`) -- the first start's manufacture, and on a start
  again the run that finds the state there and makes nothing
  (`--not-overwrite`). The first round timed a run of its own before each
  start instead, which made the start's own run the second; its figures
  are kept, said as such (section 2);
- the span before the kernel's clock, from the kernel's own line
  `kvm-clock: using sched offset of <n> cycles` (`before_the_kernel` in
  `boot_phases.rs`, below);
- once the machine's daemon said its claims (`TESTD summary`), read as
  root over SSH: systemd's start (`UserspaceTimestampMonotonic`), the
  session unit's start (`atomos-desktop.service`'s
  `InactiveExitTimestampMonotonic`), and every loaded unit's `After=`,
  `InactiveExitTimestampMonotonic`, `ActiveEnterTimestampMonotonic` and
  `InactiveEnterTimestampMonotonic` (`systemctl show '*'`), from which the
  session's critical chain and every unit's start time are worked out
  (`crates/atomos-cli/tests/acceptance/boot_phases.rs`).

The phases of a boot, then, by the kernel's monotonic clock:

| Phase | From | To |
| --- | --- | --- |
| before the kernel | KVM's making of the virtual machine | the kernel's clock's zero |
| kernel and `atomos-init` | the kernel's clock's zero | systemd's start |
| systemd to the session | systemd's start | `atomos-desktop.service` started |
| compositor to serving | `atomos-desktop.service` started | "serving wayland-1 on Virtual-1" |

"Served" is the sum of the last three. The span before the kernel is not
part of it, as it is not part of 0208's.

**Why not `systemd-analyze`.** `systemd-analyze critical-chain`, `blame`
and `time` answer only a finished boot ("Bootup is not yet finished
(org.freedesktop.systemd1.Manager.FinishTimestampMonotonic=0)"). A test
image's boot never finishes: `atomos-testd.service`'s start job runs for
the machine's whole life (`systemctl list-jobs`: `atomos-testd.service
start running`, the only job, on every machine read; `atomos-testd`'s
`read_cost.rs` says the same of `is-system-running --wait`). The harness
works the chain and the times out itself, by `systemd-analyze`'s own rules
where they apply: a unit's time is from its start to its becoming active,
or, for a unit run once and left inactive, to its becoming inactive
(blame's rule); the chain steps from a unit to the unit it is ordered after
that became active the latest -- bounded, since the boot has no end, by the
unit's own start rather than the boot's end, and without the branches of
units as late (`chain_from`'s documentation).

**Why the span before the kernel is the kernel's line.** The brief asked
for OVMF's debug log and systemd-boot's `LoaderTime*`. Neither exists on
these machines:

- Debian's `OVMF_CODE_4M.secboot.fd` (2025.02-8+deb13u1) is a release
  build: 25 s of it on QEMU's debug port (`-debugcon stdio -global
  isa-debugcon.iobase=0x402`, atomos-build13) wrote nothing.
- The firmware has no performance table (ACPI tables: APIC BGRT DSDT FACP
  FACS HPET MCFG TPM2 WAET), which systemd would prefer.
- systemd-boot leaves no `LoaderTimeInitUSec` or `LoaderTimeExecUSec` on
  them. It leaves `LoaderDevicePartUUID`, `LoaderEntries`,
  `LoaderEntrySelected`, `LoaderFeatures`, `LoaderFirmwareInfo`,
  `LoaderFirmwareType`, `LoaderImageIdentifier`, `LoaderInfo` and
  `LoaderSystemToken`, and the stub its `Stub*` variables; so systemd's
  `FirmwareTimestampMonotonic` and `LoaderTimestampMonotonic` are 0 and
  `systemd-analyze time` would name no firmware and no loader. That
  systemd-boot reads no time stamp counter under a hypervisor is the likely
  reason, not checked against its source here.

KVM's clock for a guest counts from KVM's making of the virtual machine,
and Linux takes its reading when it starts that clock as its own clock's
zero, and says it (`kvm-clock: using sched offset of <n> cycles`, in
nanoseconds). That span holds QEMU's making of the machine's devices, OVMF,
systemd-boot, the firmware's check of the UKI's signature, the stub and the
kernel's decompression, together. It cannot be split further on these
machines. Where systemd-boot does leave `LoaderTimeInitUSec` and
`LoaderTimeExecUSec`, the harness reads them into the firmware's and the
loader's phases.

**The four changes.** Each is a lab: a tree of its own with the change
below, never committed -- decision 0102 keeps the image's command line its
own, and a test's fitting is fixed in the engine
(`crates/atomos-engine/src/deliver.rs`, `TEST_FITTING`, today
`" console=ttyS0 systemd.journald.forward_to_console=1 atomos.rescue"`).
Each change, verbatim:

- **zram off**, run with the two-processor test. In
  `crates/atomos-engine/src/deliver.rs`:

  ```rust
  const TEST_FITTING: &str = " systemd.zram=0 console=ttyS0 systemd.journald.forward_to_console=1 atomos.rescue";
  ```

  and in `crates/atomos-config/src/expectations/memory.rs`'s `derive`,
  after the list of the device's claims, so that no boot waits out the
  deadline of claims about a device the lab removed (the first round, which
  kept them, took about 1.7 minutes a boot for it):

  ```rust
  out.retain(|expectation| !format!("{expectation:?}").contains("zram"));
  ```

- **Forwarding off**, run with the two-processor test. In
  `deliver.rs`:

  ```rust
  const TEST_FITTING: &str = " console=ttyS0 atomos.rescue";
  ```

  and in `desktop_session.rs`'s `one_boot`, the serving line read from the
  journal over SSH -- the same entry's stamp -- instead of from the console:

  ```rust
  let _said = machine.until(&["TESTD summary"], Timeout::Boot.duration());
  let line = acceptance::pooled::as_root(
      port,
      &root,
      "journalctl -b -o short-monotonic --no-pager | grep -m1 'serving wayland-1 on'",
  );
  let took = atomos_testkit::timed::kernel_time(&line)
      .unwrap_or_else(|| panic!("no stamped serving line: {line}"));
  ```

- **One processor**: no change; the committed twin.
- **The screen's console**, two arms, each run with the committed
  `screen_console::the_boot_s_time_on_a_screen_console`
  (`crates/atomos-cli/tests/qemu/screen_console.rs`): the bounded fixture
  without a session on a virtio GPU, booted on 36 machines the first time
  and again; once SSH answers, each waits for `multi-user.target`
  (`systemd-run --wait -p After=multi-user.target true`) and reads
  systemd's start and the activation of `sysinit.target` and
  `multi-user.target`, its rows written where `ATOMOS_MEASUREMENT_ROWS`
  names; `screen_console::two_arms_of_the_boot_on_a_screen_console_compared`
  then compares the two files (`ATOMOS_MEASUREMENT_BASE`,
  `ATOMOS_MEASUREMENT_OTHER`). Both arms make the screen 3840 by 2160, in
  `crates/atomos-qemu/src/machine/mod.rs`:

  ```rust
  Self::VirtioVga => Some("virtio-vga,xres=3840,yres=2160"),
  ```

  and the console the screen alone, as on a router with a monitor -- the
  base arm, loglevel 7 as today:

  ```rust
  const TEST_FITTING: &str = " console=tty0 atomos.rescue";
  ```

  the other arm:

  ```rust
  const TEST_FITTING: &str = " console=tty0 loglevel=4 systemd.show_status=error atomos.rescue";
  ```

  The screen's arms are a server's, not a desktop's: a desktop maps no
  console to its screen (`fbcon=map:9`, decision 0269), so its line has
  nothing to gain there. Every boot's framebuffer was 3840 by 2160
  (`/sys/class/graphics/fb0/virtual_size`, said with each boot).

**Where and when.** Two rounds, each with all its runs side by side on one
build VM, VM_HOST named for it, so that every arm met the same host at the
same time; other lanes' work came and went on both. Both VMs are
Standard_D64ads_v7 (64 vCPU, AMD EPYC 9V45, 251 GiB; kernel
6.12.122+deb13-cloud-amd64; QEMU 10.0.13, swtpm 0.7.1, OVMF
2025.02-8+deb13u1). A comparison is only ever within a round: a round on
six different VMs at once, before the first, showed the screen's arms 1.5 s
apart where one VM showed 0.33 s, the VMs' loads alone; it is not used.

| Round | VM, start | Runs (36 machines each, started the first time and again) |
| --- | --- | --- |
| 1 | atomos-build13, 16:02 CET | two processors; one processor; forwarding off; zram off and the screen's arms, both superseded by round 2 |
| 2 | atomos-build20, 18:33 CET | two processors; zram off; the screen's two arms, compared in the harness |

Round 1's zram arm was stopped at 37 boots (its boots waited out the claims
on the device it removed) and its screen arms were compared outside the
harness; round 2 ran both again. Round 1 timed `swtpm_setup` by a run of
its own before each start; round 2 reads the start's own run from the
TPM's log (section 1).

The tree of round 1 was develop at 247899385a with this block's change;
round 2's was plancomplete's 9e5fb236b8 with it. The command lines, on
the round's VM, from a checkout of its tree (the third from the arm's); the
first three run [as a QEMU test is run](README.md#running-a-records-commands),
which builds the release programs, the Manual and the Desktop as the effect
stage does (0208), the fourth as it stands:

```sh
cargo test --locked -p atomos-cli --features qemu \
    --test qemu -- --ignored --nocapture --exact \
    desktop_session::the_desktop_s_time_from_the_kernel_s_start_to_the_compositor_serving
cargo test --locked -p atomos-cli --features qemu \
    --test qemu -- --ignored --nocapture --exact \
    desktop_session::the_desktop_s_time_to_serve_on_one_processor
ATOMOS_MEASUREMENT_ROWS=<arm's rows> cargo test --locked \
    -p atomos-cli --features qemu --test qemu -- --ignored --nocapture --exact \
    screen_console::the_boot_s_time_on_a_screen_console
ATOMOS_MEASUREMENT_BASE=<loglevel 7's rows> ATOMOS_MEASUREMENT_OTHER=<loglevel 4's rows> \
    cargo test --locked -p atomos-cli --features qemu \
    --test qemu -- --ignored --nocapture --exact \
    screen_console::two_arms_of_the_boot_on_a_screen_console_compared
```

The labs ran the first of them in their trees.

**The analysis.** A boot is on a quiet host where the host's processors
were wanted less than 5 % of the ten seconds before its time was read
(0208's line, `QUIET_PRESSURE`); spreads are the nearest rank's (the
median the lower middle value of an even count). Every difference of
medians in this record, and its interval at 95 %, is one method, written
once in the harness (`acceptance::boot_phases::shift_of_medians`): the
percentile bootstrap (Efron and Tibshirani, *An Introduction to the
Bootstrap*, section 13.3) -- the samples in whole microseconds; both drawn
again with replacement, each its own size, 4,000 times, by SplitMix64
(Steele, Lea and Flood, 2014) seeded with 349, the base's draw before the
other's, an index the draw modulo the sample's size (since 2026-12-29 the
workspace's one seeded stream, `Seeded`, each index its multiply-shift
draw up to the sample's last place, roadmap M3.248: the intervals below
are the modulo's, and a run of the same samples now draws others); the difference of
each pair's medians; the interval their 25th and 975th thousandth by the
nearest rank. The screen's arms are compared by the harness itself. The
desktop runs' comparisons were read from the runs' logs -- each boot's
line of `one_boot` and `split_of` -- and worked by the same method in a
script of the lane, which gives the harness's own numbers for the same
samples (the test
`the_shift_s_interval_is_the_bootstrap_s_and_its_seed_decides_the_draws`
holds the method to an independent implementation); the chains and the
slowest units are the units the boots said, taken across boots as
`units_across` takes them, with a unit counted on the chain where a quarter
of the boots or more had it there.

## 2. The phases

Medians and 90th percentiles, in seconds. Round 1 (atomos-build13):

| Run | Started | Host | n | served | before the kernel | kernel and atomos-init | systemd to the session | compositor to serving | TPM manufacture |
| --- | --- | --- | ---: | --- | --- | --- | --- | --- | --- |
| two processors | first | quiet | 21 | 7.07 / 7.56 | 2.67 / 3.35 | 2.31 / 2.79 | 3.37 / 3.85 | 1.12 / 1.55 | 0.27 / 0.48 |
| two processors | first | any | 36 | 7.42 / 12.19 | 2.93 / 4.76 | 2.51 / 4.27 | 3.60 / 5.71 | 1.20 / 2.09 | 0.32 / 0.62 |
| two processors | again | quiet | 20 | 7.48 / 8.86 | 2.61 / 3.43 | 2.37 / 3.03 | 4.04 / 4.71 | 1.03 / 1.71 | 0.01 / 0.01 |
| two processors | again | any | 36 | 7.99 / 14.57 | 2.80 / 5.30 | 2.50 / 5.04 | 4.24 / 7.23 | 1.09 / 1.82 | 0.01 / 0.02 |
| one processor | first | quiet | 17 | 9.11 / 10.71 | 2.49 / 3.10 | 2.27 / 2.91 | 4.67 / 5.90 | 2.08 / 2.65 | 0.32 / 0.52 |
| one processor | first | any | 36 | 11.22 / 17.67 | 3.10 / 4.85 | 3.00 / 6.61 | 5.97 / 8.10 | 2.38 / 3.89 | 0.42 / 0.59 |
| one processor | again | quiet | 19 | 10.56 / 12.55 | 2.60 / 3.19 | 2.27 / 2.51 | 6.23 / 7.41 | 1.99 / 2.62 | 0.01 / 0.01 |
| one processor | again | any | 36 | 12.23 / 16.94 | 3.18 / 4.76 | 2.48 / 4.25 | 6.93 / 9.35 | 2.18 / 3.69 | 0.01 / 0.02 |
| forwarding off | first | quiet | 24 | 6.28 / 7.73 | 2.82 / 3.70 | 2.34 / 3.13 | 3.02 / 3.61 | 0.88 / 1.06 | 0.27 / 0.45 |
| forwarding off | first | any | 36 | 6.70 / 10.71 | 3.07 / 5.18 | 2.43 / 4.81 | 3.08 / 4.67 | 0.95 / 1.65 | 0.29 / 0.56 |
| forwarding off | again | quiet | 24 | 7.19 / 10.37 | 2.89 / 4.36 | 2.47 / 3.76 | 3.71 / 5.36 | 0.81 / 1.12 | 0.01 / 0.01 |
| forwarding off | again | any | 36 | 7.44 / 12.53 | 3.05 / 4.75 | 2.78 / 6.09 | 4.04 / 6.24 | 0.86 / 1.46 | 0.01 / 0.02 |

Round 2 (atomos-build20, busier: fewer boots met a quiet host):

| Run | Started | Host | n | served | before the kernel | kernel and atomos-init | systemd to the session | compositor to serving | TPM manufacture |
| --- | --- | --- | ---: | --- | --- | --- | --- | --- | --- |
| two processors | first | quiet | 13 | 7.20 / 9.99 | 2.74 / 3.56 | 2.41 / 4.73 | 3.69 / 4.54 | 1.24 / 1.47 | 0.31 / 0.45 |
| two processors | first | any | 36 | 9.72 / 13.88 | 3.76 / 5.18 | 3.06 / 6.16 | 4.54 / 6.04 | 1.60 / 2.09 | 0.40 / 0.72 |
| two processors | again | quiet | 9 | 7.65 / 10.26 | 2.90 / 3.99 | 2.46 / 5.40 | 4.08 / 5.56 | 1.03 / 2.00 | 0.01 / 0.02 |
| two processors | again | any | 36 | 10.32 / 14.52 | 3.99 / 5.51 | 3.14 / 5.74 | 5.68 / 7.45 | 1.58 / 2.05 | 0.01 / 0.02 |
| zram off | first | quiet | 10 | 6.75 / 8.07 | 2.77 / 3.50 | 2.36 / 2.99 | 3.36 / 3.99 | 1.14 / 1.21 | 0.25 / 0.43 |
| zram off | first | any | 36 | 9.70 / 14.11 | 4.03 / 5.27 | 3.34 / 6.99 | 4.68 / 5.80 | 1.56 / 2.15 | 0.35 / 0.51 |
| zram off | again | quiet | 13 | 7.97 / 9.67 | 2.79 / 3.21 | 2.33 / 3.10 | 4.54 / 5.06 | 1.15 / 1.32 | 0.01 / 0.01 |
| zram off | again | any | 36 | 10.88 / 15.65 | 3.63 / 5.13 | 3.34 / 6.80 | 5.60 / 7.14 | 1.40 / 2.13 | 0.01 / 0.02 |

## 3. The critical chain and the slowest units

Round 1's two-processor run, its boots on a quiet host. Started the first
time, the
units on the session's chain (those on a quarter of the chains or more):

| Unit | On chains (of 21) | Active at, median (s) | Took, median (s) |
| --- | ---: | ---: | ---: |
| `-.mount` | 9 | 2.650 | - |
| `-.slice` | 18 | 2.709 | - |
| `system.slice` | 12 | 2.745 | - |
| `systemd-journald.socket` | 21 | 2.871 | - |
| `systemd-zram-setup@zram0.service` | 21 | 3.688 | 0.05 |
| `dev-zram0.swap` | 21 | 3.757 | 0.05 |
| `swap.target` | 21 | 3.765 | - |
| `tmp.mount` | 21 | 4.217 | 0.03 |
| `local-fs.target` | 21 | 4.219 | - |
| `systemd-tmpfiles-setup.service` | 21 | 4.312 | 0.06 |
| `ldconfig.service` | 21 | 4.794 | 0.47 |
| `systemd-update-done.service` | 21 | 4.825 | 0.02 |
| `sysinit.target` | 21 | 4.826 | - |
| `systemd-pcrphase-sysinit.service` | 21 | 4.890 | 0.04 |
| `basic.target` | 21 | 4.894 | - |
| `dbus.service` | 21 | 5.091 | 0.12 |
| `NetworkManager.service` | 21 | 5.518 | 0.33 |
| `network.target` | 21 | 5.525 | - |
| `systemd-user-sessions.service` | 21 | 5.605 | 0.04 |
| `atomos-desktop.service` | 21 | 5.626 | - |

Without zram -- round 2's zram arm, first starts on a quiet host -- the
chain waits for the other mounts instead (`local-fs-pre.target` to
`local-fs.target`), and `local-fs.target` comes at 4.28 s against 4.42 s
in round 2's two-processor run, where the chain runs through
`systemd-zram-setup@zram0.service`, `dev-zram0.swap` and `swap.target`
(4.02 s) to `tmp.mount` (4.40 s):

| Unit | On chains (of 10) | Active at, median (s) | Took, median (s) |
| --- | ---: | ---: | ---: |
| `-.mount` | 4 | 2.676 | - |
| `-.slice` | 5 | 2.691 | - |
| `system.slice` | 6 | 2.781 | - |
| `systemd-journald.socket` | 10 | 2.884 | - |
| `kmod-static-nodes.service` | 10 | 3.266 | 0.32 |
| `systemd-tmpfiles-setup-dev-early.service` | 10 | 3.550 | 0.06 |
| `systemd-sysusers.service` | 10 | 3.607 | 0.04 |
| `systemd-tmpfiles-setup-dev.service` | 10 | 3.639 | 0.03 |
| `local-fs-pre.target` | 10 | 3.645 | - |
| `local-fs.target` | 10 | 4.279 | - |
| `systemd-tmpfiles-setup.service` | 10 | 4.372 | 0.07 |
| `ldconfig.service` | 10 | 4.862 | 0.48 |
| `systemd-update-done.service` | 10 | 4.889 | 0.02 |
| `sysinit.target` | 10 | 4.892 | - |
| `systemd-pcrphase-sysinit.service` | 10 | 4.981 | 0.04 |
| `basic.target` | 10 | 4.984 | - |
| `dbus.service` | 10 | 5.238 | 0.14 |
| `network.target` | 10 | 5.589 | - |
| `NetworkManager.service` | 10 | 5.589 | 0.33 |
| `systemd-user-sessions.service` | 10 | 5.677 | 0.05 |
| `atomos-desktop.service` | 10 | 5.697 | - |

Round 1, started again:

| Unit | On chains (of 20) | Active at, median (s) | Took, median (s) |
| --- | ---: | ---: | ---: |
| `-.mount` | 12 | 2.675 | - |
| `system.slice` | 8 | 2.829 | - |
| `-.slice` | 14 | 2.829 | - |
| `systemd-journald.socket` | 20 | 2.883 | - |
| `systemd-tpm2-setup-early.service` | 20 | 3.298 | 0.16 |
| `systemd-tpm2-setup.service` | 20 | 3.518 | 0.06 |
| `atomos-ssh-host-key-open.service` | 20 | 5.591 | 2.18 |
| `sysinit.target` | 20 | 5.594 | - |
| `systemd-pcrphase-sysinit.service` | 20 | 5.671 | 0.04 |
| `basic.target` | 20 | 5.676 | - |
| `dbus.service` | 20 | 5.836 | 0.10 |
| `NetworkManager.service` | 20 | 6.101 | 0.30 |
| `network.target` | 20 | 6.122 | - |
| `systemd-user-sessions.service` | 20 | 6.182 | 0.06 |
| `atomos-desktop.service` | 20 | 6.209 | - |

The opening of the SSH host key on every start again, any host, and how
often `TPM_RC_PCR_CHANGED`'s retry (M8.41) was a boot's slowest stretch.
A retry that was not the slowest stretch is not counted, so the record
cannot tell the unseal's own time from the retry's:

| Run | Starts again | Least (s) | Median (s) | 90th percentile (s) | Most (s) | The retry the slowest stretch |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| two processors | 36 | 1.89 | 2.29 | 3.68 | 4.25 | 13 |
| forwarding off | 36 | 1.85 | 2.19 | 3.52 | 3.92 | 28 |
| zram off | 18 | 1.90 | 2.33 | 3.47 | 3.53 | 7 |
| one processor | 36 | 0.94 | 3.39 | 4.95 | 5.53 | 17 |

The slowest units, by the median of their time over the boots in which
they were among a boot's fifteen slowest; started the first time.
`user@0.service` is root's manager, started by the harness's own logins
over SSH, not by the boot:

| Unit | Among the 15 slowest of (of 21) | Took, median (s) |
| --- | ---: | ---: |
| `atomos-ssh-host-key-seal.service` | 21 | 0.993 |
| `nftables.service` | 21 | 0.563 |
| `ldconfig.service` | 21 | 0.471 |
| `atomos-ssh-host-key-agent.service` | 21 | 0.395 |
| `NetworkManager.service` | 21 | 0.329 |
| `dev-mqueue.mount` | 21 | 0.318 |
| `dev-hugepages.mount` | 21 | 0.313 |
| `run-lock.mount` | 21 | 0.310 |
| `sys-kernel-debug.mount` | 21 | 0.306 |
| `user@0.service` | 9 | 0.301 |
| `kmod-static-nodes.service` | 21 | 0.299 |
| `sys-kernel-tracing.mount` | 21 | 0.298 |
| `keyboard-setup.service` | 21 | 0.298 |
| `atomos-ingress.service` | 21 | 0.286 |
| `atomos-ingress-assessment.service` | 1 | 0.277 |

Started again:

| Unit | Among the 15 slowest of (of 20) | Took, median (s) |
| --- | ---: | ---: |
| `atomos-ssh-host-key-open.service` | 20 | 2.182 |
| `ldconfig.service` | 20 | 0.657 |
| `nftables.service` | 20 | 0.568 |
| `atomos-ssh-host-key-agent.service` | 20 | 0.335 |
| `dev-hugepages.mount` | 20 | 0.315 |
| `dev-mqueue.mount` | 20 | 0.310 |
| `systemd-udev-load-credentials.service` | 1 | 0.308 |
| `NetworkManager.service` | 20 | 0.299 |
| `keyboard-setup.service` | 20 | 0.298 |
| `sys-kernel-tracing.mount` | 20 | 0.296 |
| `kmod-static-nodes.service` | 20 | 0.295 |
| `run-lock.mount` | 20 | 0.293 |
| `sys-kernel-debug.mount` | 20 | 0.292 |
| `atomos-ingress.service` | 20 | 0.273 |
| `systemd-udev-trigger.service` | 7 | 0.251 |

## 4. The four changes

Round 1, each run against its two-processor run:

| Run against the two-processor run | Started | Host | Phase | Base median (n) | Run median (n) | Difference | 95 % |
| --- | --- | --- | --- | ---: | ---: | ---: | --- |
| one processor | first | quiet | served | 7.07 (21) | 9.11 (17) | +2.04 | +1.61 to +3.06 |
| one processor | first | any | served | 7.42 (36) | 11.22 (36) | +3.81 | +1.44 to +5.91 |
| one processor | again | quiet | served | 7.48 (20) | 10.56 (19) | +3.08 | +2.40 to +4.15 |
| one processor | again | any | served | 7.99 (36) | 12.23 (36) | +4.23 | +2.34 to +5.14 |
| one processor | first | quiet | before | 2.67 (21) | 2.49 (17) | -0.19 | -0.54 to +0.12 |
| one processor | first | any | before | 2.93 (36) | 3.10 (36) | +0.17 | -0.41 to +1.10 |
| one processor | again | quiet | before | 2.61 (20) | 2.60 (19) | -0.01 | -0.23 to +0.19 |
| one processor | again | any | before | 2.80 (36) | 3.18 (36) | +0.38 | -0.95 to +0.88 |
| one processor | first | quiet | kernel | 2.31 (21) | 2.27 (17) | -0.04 | -0.23 to +0.34 |
| one processor | first | any | kernel | 2.51 (36) | 3.00 (36) | +0.50 | -0.35 to +0.74 |
| one processor | again | quiet | kernel | 2.37 (20) | 2.27 (19) | -0.09 | -0.26 to +0.12 |
| one processor | again | any | kernel | 2.50 (36) | 2.48 (36) | -0.01 | -0.42 to +0.67 |
| one processor | first | quiet | units | 3.37 (21) | 4.67 (17) | +1.30 | +0.96 to +1.74 |
| one processor | first | any | units | 3.60 (36) | 5.97 (36) | +2.36 | +1.22 to +3.30 |
| one processor | again | quiet | units | 4.04 (20) | 6.23 (19) | +2.19 | +1.82 to +2.92 |
| one processor | again | any | units | 4.24 (36) | 6.93 (36) | +2.70 | +1.84 to +3.23 |
| one processor | first | quiet | compositor | 1.12 (21) | 2.08 (17) | +0.96 | +0.84 to +1.12 |
| one processor | first | any | compositor | 1.20 (36) | 2.38 (36) | +1.18 | +0.63 to +1.91 |
| one processor | again | quiet | compositor | 1.03 (20) | 1.99 (19) | +0.97 | +0.82 to +1.12 |
| one processor | again | any | compositor | 1.09 (36) | 2.18 (36) | +1.09 | +0.77 to +1.48 |
| forwarding off | first | quiet | served | 7.07 (21) | 6.28 (24) | -0.79 | -1.13 to -0.02 |
| forwarding off | first | any | served | 7.42 (36) | 6.70 (36) | -0.72 | -2.58 to +0.17 |
| forwarding off | again | quiet | served | 7.48 (20) | 7.19 (24) | -0.29 | -1.08 to +0.11 |
| forwarding off | again | any | served | 7.99 (36) | 7.44 (36) | -0.55 | -1.73 to +1.12 |
| forwarding off | first | quiet | before | 2.67 (21) | 2.82 (24) | +0.15 | -0.21 to +0.51 |
| forwarding off | first | any | before | 2.93 (36) | 3.07 (36) | +0.14 | -0.35 to +0.43 |
| forwarding off | again | quiet | before | 2.61 (20) | 2.89 (24) | +0.28 | -0.09 to +0.72 |
| forwarding off | again | any | before | 2.80 (36) | 3.05 (36) | +0.25 | -0.88 to +0.64 |
| forwarding off | first | quiet | kernel | 2.31 (21) | 2.34 (24) | +0.04 | -0.13 to +0.22 |
| forwarding off | first | any | kernel | 2.51 (36) | 2.43 (36) | -0.07 | -0.73 to +0.34 |
| forwarding off | again | quiet | kernel | 2.37 (20) | 2.47 (24) | +0.10 | -0.16 to +0.56 |
| forwarding off | again | any | kernel | 2.50 (36) | 2.78 (36) | +0.28 | -0.33 to +0.71 |
| forwarding off | first | quiet | units | 3.37 (21) | 3.02 (24) | -0.35 | -0.62 to -0.16 |
| forwarding off | first | any | units | 3.60 (36) | 3.08 (36) | -0.53 | -1.34 to -0.03 |
| forwarding off | again | quiet | units | 4.04 (20) | 3.71 (24) | -0.33 | -0.72 to +0.08 |
| forwarding off | again | any | units | 4.24 (36) | 4.04 (36) | -0.20 | -0.93 to +0.31 |
| forwarding off | first | quiet | compositor | 1.12 (21) | 0.88 (24) | -0.24 | -0.32 to -0.16 |
| forwarding off | first | any | compositor | 1.20 (36) | 0.95 (36) | -0.25 | -0.74 to -0.12 |
| forwarding off | again | quiet | compositor | 1.03 (20) | 0.81 (24) | -0.22 | -0.30 to -0.15 |
| forwarding off | again | any | compositor | 1.09 (36) | 0.86 (36) | -0.23 | -0.55 to -0.08 |

Round 2, zram off against its two-processor run:

| Run against the two-processor run | Started | Host | Phase | Base median (n) | Run median (n) | Difference | 95 % |
| --- | --- | --- | --- | ---: | ---: | ---: | --- |
| zram off | first | quiet | served | 7.20 (13) | 6.75 (10) | -0.45 | -2.02 to +0.79 |
| zram off | first | any | served | 9.72 (36) | 9.70 (36) | -0.03 | -1.27 to +1.20 |
| zram off | again | quiet | served | 7.65 (9) | 7.97 (13) | +0.32 | -1.94 to +1.13 |
| zram off | again | any | served | 10.32 (36) | 10.88 (36) | +0.56 | -1.50 to +2.26 |
| zram off | first | quiet | before | 2.74 (13) | 2.77 (10) | +0.02 | -0.74 to +0.70 |
| zram off | first | any | before | 3.76 (36) | 4.03 (36) | +0.27 | -0.39 to +0.90 |
| zram off | again | quiet | before | 2.90 (9) | 2.79 (13) | -0.11 | -0.33 to +0.17 |
| zram off | again | any | before | 3.99 (36) | 3.63 (36) | -0.36 | -1.05 to +0.66 |
| zram off | first | quiet | kernel | 2.41 (13) | 2.36 (10) | -0.05 | -0.39 to +0.23 |
| zram off | first | any | kernel | 3.06 (36) | 3.34 (36) | +0.27 | -0.55 to +0.74 |
| zram off | again | quiet | kernel | 2.46 (9) | 2.33 (13) | -0.13 | -0.43 to +0.26 |
| zram off | again | any | kernel | 3.14 (36) | 3.34 (36) | +0.20 | -0.67 to +1.20 |
| zram off | first | quiet | units | 3.69 (13) | 3.36 (10) | -0.33 | -0.64 to +0.23 |
| zram off | first | any | units | 4.54 (36) | 4.68 (36) | +0.14 | -0.78 to +0.75 |
| zram off | again | quiet | units | 4.08 (9) | 4.54 (13) | +0.46 | -0.42 to +0.78 |
| zram off | again | any | units | 5.68 (36) | 5.60 (36) | -0.07 | -0.84 to +0.74 |
| zram off | first | quiet | compositor | 1.24 (13) | 1.14 (10) | -0.11 | -0.23 to +0.11 |
| zram off | first | any | compositor | 1.60 (36) | 1.56 (36) | -0.04 | -0.31 to +0.33 |
| zram off | again | quiet | compositor | 1.03 (9) | 1.15 (13) | +0.12 | +0.03 to +0.32 |
| zram off | again | any | compositor | 1.58 (36) | 1.40 (36) | -0.18 | -0.44 to +0.33 |

The screen's arms, `loglevel=4 systemd.show_status=error` against
loglevel 7 as today, each point by the kernel's clock, as
`screen_console::two_arms_of_the_boot_on_a_screen_console_compared` said
them (medians in seconds with their counts):

```text
  systemd, started first, any host: 2.21 (36) -> 1.99 (36): -0.22 s, 95 % -0.72 to +0.33 s
  systemd, started first, quiet host: 1.81 (15) -> 1.75 (17): -0.06 s, 95 % -0.23 to +0.20 s
  systemd, started again, any host: 2.16 (36) -> 2.33 (36): +0.17 s, 95 % -0.76 to +0.56 s
  systemd, started again, quiet host: 1.81 (17) -> 1.76 (17): -0.05 s, 95 % -0.33 to +0.20 s
  sysinit.target, started first, any host: 4.41 (36) -> 4.19 (36): -0.22 s, 95 % -1.32 to +0.46 s
  sysinit.target, started first, quiet host: 3.69 (15) -> 3.66 (17): -0.04 s, 95 % -0.45 to +0.24 s
  sysinit.target, started again, any host: 5.59 (36) -> 5.61 (36): +0.02 s, 95 % -1.56 to +1.20 s
  sysinit.target, started again, quiet host: 4.83 (17) -> 4.54 (17): -0.29 s, 95 % -0.52 to +0.42 s
  multi-user.target, started first, any host: 5.14 (36) -> 4.85 (36): -0.28 s, 95 % -1.59 to +0.43 s
  multi-user.target, started first, quiet host: 4.35 (15) -> 4.13 (17): -0.22 s, 95 % -0.72 to +0.21 s
  multi-user.target, started again, any host: 6.51 (36) -> 6.18 (36): -0.32 s, 95 % -1.74 to +1.32 s
  multi-user.target, started again, quiet host: 5.37 (17) -> 5.01 (17): -0.36 s, 95 % -0.68 to +0.40 s
```

Round 1's arms, compared by the same method outside the harness, had
`multi-user.target` 0.33 s sooner on a first start on a quiet host (−0.80
to −0.01) and 0.11 s sooner started again (−0.62 to +0.30).

## 5. What each stretch decides

| Stretch | Measured (quiet host, median) | Finding it decides | Carrier |
| --- | --- | --- | --- |
| Before the kernel: QEMU, OVMF, systemd-boot, the stub | 2.67 s first, 2.61 s again; not split further | 0208's "about 2 s" of firmware is 2.6 to 2.9 s and holds QEMU's own setup as well. The firmware is fixed by decisions 0062 and 0063, and nothing here argues against them. A split would need a debug build of OVMF, which no build VM has and which this block did not install. | none; nothing to change |
| Kernel and `atomos-init` | 2.31 s first, 2.37 s again; the same on one processor | Not split here. The memory the kernel clears (`init_on_free=1`) is M0.207's subject. | M0.207 |
| zram's swap on the chain (`tmp.mount` is `After=swap.target`) | round 2: `swap.target` at 4.02 s and `tmp.mount` at 4.40 s; without zram, `local-fs.target` at 4.28 s against 4.42 s; served −0.03 s first and +0.56 s again on any host (intervals −1.27 to +1.20 and −1.50 to +2.26), 36 boots of each start in each arm | **No gain shown.** Without the swap the chain waits for the other mounts: 0.14 s at the chain's medians. Building zram into the kernel or ordering the swap out of the gate can win no more than that, which is below what this busy host's runs could show. No block for it unless a later measurement shows more. The shares (0193) stay. | none |
| `ldconfig.service` before `sysinit.target` | 0.47 s on every first start's chain; 0.66 s again, off the chain | It confirms 0208: the linker's cache, built at every boot, is the slowest unit on a first start's chain. | M15.102 |
| `atomos-ssh-host-key-open.service` before `sysinit.target`, on every start after the first | 2.18 s on every such start's chain on a quiet host; over all 36, no less than 1.89 s, 90th percentile 3.68 s; 3.39 s at the median on one processor | **New in size.** 0208 put the retry at 0.26 to 0.80 s; the whole unit takes 2.2 s, all of it on the chain. The record cannot split the unseal's own time from the retry's: the retry was the slowest stretch in 13 of the 36 starts again, and a retry that was not is not counted. The unit sits before `sysinit.target` by design (`crates/atomos-modules/src/ssh.rs`, `opening`), so every unit after it waits. M8.41's fix will show what is left. | M8.41; what remains after it has no carrier (report) |
| `atomos-ssh-host-key-seal.service`, first start | 0.99 s, off the chain | Costs processor time, not waiting. | none |
| `nftables.service` | 0.56 s, off the chain | As above. | none |
| NetworkManager before the session | 0.33 s on the chain | `systemd-user-sessions` is ordered after `network.target`. | none in this block |
| Compositor's start to serving | 1.12 s; forwarding off −0.24 s | The journal forwarded to the 115200-baud UART costs the compositor about 0.2 s and the units about 0.35 s on a first start. | decided ([the test foundation](../planning/decided.md#the-test-foundation) (Q-146, Q-184), the journal forwarded to it by archreview-r9 §8); for the owner |
| One processor | +2.04 s first, +3.08 s again | Over the 1 s line of the owner's question Q3, so it goes to the owner. | owner, Q3 |
| `loglevel=4 systemd.show_status=error` on a 4K console | `multi-user.target` −0.22 s first on a quiet host (−0.72 to +0.21), in the harness's comparison; −0.33 s (−0.80 to −0.01) in round 1 | Q5's option (a) buys a third of a second at most on a first start on a 4K screen; neither round shows it beyond doubt. Nothing broke. | owner, Q5 |
| `swtpm_setup` per machine | round 2, timed at the start: 0.31 s new (0.40 s on any host), 0.01 s again | **No change.** About a third of a second, once per machine. | none |
| systemd-analyze on a test image | refuses: "Bootup is not yet finished" | **New.** A test image's boot never finishes, because `atomos-testd.service`'s start job runs for the machine's whole life. So `systemd-analyze` and `is-system-running --wait` cannot serve a test machine. | report |

## 6. For the owner

- **Q3, test machines on two processors.** Decision 0099 makes one
  processor the minimum, and the desktop's tests run on two. On one
  processor the desktop machine served 2.04 s later on a first start and
  3.08 s later on a start again: 29 % and 41 % of its boot. The answers:
  (a) keep one as the minimum and test on it where a test asks for it; or
  (b) two for every test machine, with the one-processor runs in a named
  tier. Two processors book twice the host's virtual processors for each
  machine. The number is the desktop machine's alone -- 3 GiB, a
  compositor that draws in software, a session's units -- and Q3 is about
  every machine `atomos test` and the testkit start on one processor
  (`crates/atomos-cli/src/testing/qemu.rs`, `crates/atomos-testkit/src/qemu/mod.rs`),
  most of them no desktop: what one processor costs them was not measured,
  and a desktop's compositor may make the desktop's number the larger.
- **Q5, what a screen shows at boot on routers, servers and kiosks.** On a
  3840 by 2160 console, `loglevel=4 systemd.show_status=error` brought
  `multi-user.target` 0.22 s sooner on a first start on a quiet host
  (95 %: −0.72 to +0.21) where the harness compared the arms, and 0.33 s
  sooner (−0.80 to −0.01) in the first round; started again, neither round
  showed a difference. So it buys a third of a second at most, and is no
  reason by speed alone. The journal keeps every line either way. The
  answers: (a) `loglevel=4 systemd.show_status=error`, as recommended;
  (b) loglevel 7, as today; or (c) `quiet` and loglevel 3.
- **The serial console's number.** It is decided that test images forward
  the journal to the serial console: a console on the serial line is
  [the test foundation](../planning/decided.md#the-test-foundation) (Q-146, Q-184), the journal forwarded to it by archreview-r9 §8.
  Without it, a desktop machine served 0.79 s sooner on a first start (95 %:
  −1.13 to −0.02, at the edge) and showed no difference started again
  (−0.29 s, −1.08 to +0.11). Its compositor served 0.22 to 0.24 s sooner
  on both starts (both intervals below 0).

## 7. Limits

- **Shared hosts.** Every run was on a shared build VM with other lanes'
  work on it; round 2's host was the busier, so fewer of its boots met a
  quiet host (9 to 17 of 36). The quiet host is 0208's line, so
  quiet-host boots of the arms of one round met comparable hosts, but not
  one host's idle state, and the busier the host the wider the intervals.
- **The zram arm.** Round 2's, 36 boots of each start, and the device's
  claims dropped with the device so that no boot waits out their deadline
  (section 1). Its intervals are a second wide or more, so its comparison
  rules out no difference below that; the finding rests on the chain,
  which bounds the swap's share to about a seventh of a second.
- **The forwarding run's stamp.** With forwarding off, the serving line was
  read from the journal and not from the console. Both are journald's
  monotonic time for the same line: on receipt in the journal, on
  forwarding on the console.
- **The chain is worked out from stamps.** `systemd-analyze` refuses an
  unfinished boot, so the chain comes from unit stamps. It follows
  `After=` only to the unit that became active the latest before each
  start, and does not draw branches (section 1).
- **Not split.** The span before the kernel is not split into QEMU,
  firmware, loader and stub. The kernel and `atomos-init` are not split
  either.
- **The screen's arms.** They are the bounded fixture without a session,
  on two processors and 3 GiB: a server's boot, not a desktop's. A 4K
  console on hardware draws its text in the kernel as well, so the sign
  should carry over to hardware, but its size was not measured there.
- **One processor, a desktop's.** The one-processor run is the desktop
  machine's. Machines without a session -- most of those Q3 is about --
  were not started on one processor, and the compositor's drawing in
  software is part of the desktop's cost.
- **Each interval stands alone.** Every interval is at 95 % for its own
  comparison, with no correction for the many compared: of the scores of
  intervals in section 4, a few would leave out 0 by chance alone. Those
  that only just leave it out -- the serial console's on a first start,
  round 1's screen arm -- are a direction rather than a size, and are said
  so in section 6.
- **QEMU only.** Every boot was of QEMU machines on KVM with `swtpm`.
  A hardware TPM, real firmware and a hardware console have other costs.

## 8. To take it again

Run the command lines of section 1 on a build VM reserved for them, never
the release lane's: the desktop's arms in their trees -- the committed
tree for two processors and for one, each lab's tree with its change of
section 1 -- and the screen's two arms, each in its tree, its rows
written to a file of its own, then the comparison on the same VM naming
both. Run every arm of a comparison side by side on one VM, as here: on
different VMs their loads differ by more than most changes buy. The
desktop's comparisons are worked by section 1's method from the lines each
boot says.

## Raw numbers

Each boot of each desktop run: how it was started, when the compositor
served, the host's processor pressure over the ten seconds before, its
phases and its TPM's manufacture (round 1's timed before the start, round
2's at it); and each boot of the screen's arms of round 2.

### b13-two-processors

| Machine | Started | Served (s) | Processors (%) | Before the kernel (s) | Kernel and atomos-init (s) | systemd to the session (s) | Compositor (s) | TPM (s) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | first | 9.424 | 8.62 | 2.93 | 2.692 | 5.081 | 1.651 | 0.258 |
| 1 | again | 7.184 | 9.46 | 5.88 | 2.333 | 3.706 | 1.146 | 0.027 |
| 2 | first | 8.857 | 11.28 | 3.01 | 2.685 | 5.118 | 1.053 | 0.271 |
| 2 | again | 8.850 | 4.47 | 2.99 | 2.740 | 4.394 | 1.716 | 0.014 |
| 3 | first | 10.606 | 35.73 | 4.39 | 3.755 | 4.759 | 2.093 | 0.497 |
| 3 | again | 7.116 | 1.97 | 2.57 | 2.319 | 3.858 | 0.940 | 0.008 |
| 4 | first | 7.415 | 0.09 | 3.16 | 2.793 | 3.630 | 0.992 | 0.273 |
| 4 | again | 7.156 | 0.35 | 2.64 | 2.365 | 3.820 | 0.972 | 0.008 |
| 5 | first | 6.547 | 0.01 | 2.66 | 2.307 | 3.143 | 1.096 | 0.220 |
| 5 | again | 7.680 | 0.00 | 2.80 | 2.386 | 4.236 | 1.059 | 0.009 |
| 6 | first | 9.568 | 1.44 | 3.09 | 3.801 | 3.847 | 1.920 | 0.272 |
| 6 | again | 7.483 | 0.08 | 2.61 | 2.262 | 4.225 | 0.997 | 0.009 |
| 7 | first | 6.535 | 0.41 | 2.55 | 2.269 | 3.261 | 1.005 | 0.233 |
| 7 | again | 9.920 | 7.78 | 2.64 | 2.453 | 6.088 | 1.380 | 0.009 |
| 8 | first | 7.163 | 3.24 | 2.88 | 2.314 | 3.523 | 1.327 | 0.340 |
| 8 | again | 17.352 | 12.23 | 4.90 | 8.915 | 5.909 | 2.528 | 0.015 |
| 9 | first | 11.843 | 15.47 | 4.66 | 3.680 | 5.790 | 2.373 | 0.680 |
| 9 | again | 12.745 | 24.55 | 4.77 | 4.832 | 6.050 | 1.864 | 0.015 |
| 10 | first | 10.271 | 11.02 | 3.27 | 3.361 | 5.123 | 1.786 | 0.232 |
| 10 | again | 8.862 | 1.03 | 2.73 | 3.032 | 4.422 | 1.408 | 0.008 |
| 11 | first | 12.252 | 29.83 | 2.85 | 3.407 | 6.274 | 2.571 | 0.448 |
| 11 | again | 12.195 | 24.04 | 4.76 | 3.554 | 7.135 | 1.506 | 0.017 |
| 12 | first | 7.560 | 2.08 | 3.17 | 2.443 | 3.908 | 1.209 | 0.506 |
| 12 | again | 10.492 | 4.60 | 4.01 | 3.182 | 5.547 | 1.764 | 0.014 |
| 13 | first | 8.098 | 2.64 | 3.53 | 2.499 | 4.473 | 1.125 | 0.206 |
| 13 | again | 7.994 | 3.11 | 3.43 | 2.618 | 4.175 | 1.202 | 0.008 |
| 14 | first | 7.263 | 0.47 | 2.84 | 2.430 | 3.603 | 1.231 | 0.330 |
| 14 | again | 8.276 | 0.31 | 3.06 | 2.499 | 4.710 | 1.067 | 0.012 |
| 15 | first | 7.223 | 0.01 | 2.96 | 2.507 | 3.577 | 1.139 | 0.345 |
| 15 | again | 14.573 | 37.25 | 5.30 | 4.695 | 7.669 | 2.209 | 0.014 |
| 16 | first | 12.517 | 38.09 | 5.15 | 4.428 | 6.256 | 1.833 | 0.353 |
| 16 | again | 13.700 | 23.08 | 5.74 | 4.710 | 7.227 | 1.763 | 0.010 |
| 17 | first | 10.392 | 36.20 | 4.19 | 3.325 | 5.357 | 1.710 | 0.370 |
| 17 | again | 7.196 | 6.76 | 2.57 | 2.239 | 4.064 | 0.894 | 0.009 |
| 18 | first | 7.336 | 0.44 | 2.70 | 3.040 | 3.224 | 1.072 | 0.480 |
| 18 | again | 7.385 | 0.03 | 2.49 | 2.424 | 3.696 | 1.265 | 0.008 |
| 19 | first | 6.428 | 0.23 | 2.59 | 2.197 | 3.271 | 0.960 | 0.202 |
| 19 | again | 7.179 | 0.16 | 2.65 | 2.194 | 3.962 | 1.023 | 0.009 |
| 20 | first | 6.432 | 0.01 | 2.55 | 2.160 | 3.244 | 1.028 | 0.192 |
| 20 | again | 9.212 | 6.44 | 3.84 | 3.569 | 4.608 | 1.035 | 0.012 |
| 21 | first | 8.528 | 11.12 | 2.92 | 3.048 | 3.541 | 1.939 | 0.435 |
| 21 | again | 8.972 | 6.17 | 4.02 | 2.760 | 5.069 | 1.144 | 0.017 |
| 22 | first | 7.071 | 0.82 | 2.54 | 2.154 | 3.216 | 1.701 | 0.251 |
| 22 | again | 7.080 | 0.04 | 2.51 | 2.199 | 3.877 | 1.003 | 0.009 |
| 23 | first | 6.608 | 0.00 | 2.52 | 2.151 | 3.371 | 1.085 | 0.168 |
| 23 | again | 7.021 | 0.00 | 2.49 | 2.170 | 3.800 | 1.051 | 0.008 |
| 24 | first | 6.413 | 0.00 | 2.54 | 2.245 | 3.151 | 1.017 | 0.325 |
| 24 | again | 8.515 | 0.68 | 2.53 | 2.597 | 4.913 | 1.004 | 0.008 |
| 25 | first | 7.856 | 5.73 | 2.79 | 3.328 | 3.540 | 0.988 | 0.290 |
| 25 | again | 7.194 | 0.34 | 2.54 | 2.195 | 4.013 | 0.986 | 0.009 |
| 26 | first | 11.444 | 9.79 | 4.50 | 6.776 | 3.560 | 1.107 | 0.552 |
| 26 | again | 6.746 | 0.59 | 2.53 | 2.169 | 3.739 | 0.839 | 0.008 |
| 27 | first | 6.530 | 0.03 | 2.52 | 2.218 | 3.205 | 1.108 | 0.342 |
| 27 | again | 7.573 | 2.71 | 2.50 | 2.129 | 3.734 | 1.710 | 0.008 |
| 28 | first | 6.822 | 0.20 | 2.67 | 2.185 | 3.441 | 1.196 | 0.216 |
| 28 | again | 9.215 | 0.78 | 3.74 | 3.706 | 4.422 | 1.086 | 0.009 |
| 29 | first | 12.194 | 15.35 | 3.45 | 5.532 | 4.802 | 1.859 | 0.219 |
| 29 | again | 7.743 | 6.03 | 3.68 | 2.690 | 4.014 | 1.038 | 0.008 |
| 30 | first | 6.912 | 0.82 | 2.54 | 2.260 | 3.104 | 1.548 | 0.366 |
| 30 | again | 7.220 | 0.10 | 2.43 | 2.156 | 4.039 | 1.026 | 0.007 |
| 31 | first | 7.163 | 3.01 | 3.35 | 2.313 | 3.727 | 1.123 | 0.616 |
| 31 | again | 7.194 | 7.89 | 2.77 | 2.486 | 3.854 | 0.853 | 0.009 |
| 32 | first | 6.293 | 0.47 | 2.47 | 2.145 | 3.050 | 1.099 | 0.322 |
| 32 | again | 14.108 | 38.51 | 4.76 | 5.043 | 7.307 | 1.758 | 0.008 |
| 33 | first | 11.021 | 45.71 | 4.76 | 3.768 | 5.520 | 1.733 | 0.568 |
| 33 | again | 15.096 | 62.26 | 4.51 | 5.896 | 7.481 | 1.720 | 0.011 |
| 34 | first | 11.286 | 43.20 | 5.01 | 3.729 | 5.708 | 1.849 | 0.731 |
| 34 | again | 11.720 | 19.98 | 4.61 | 3.822 | 6.080 | 1.819 | 0.018 |
| 35 | first | 7.267 | 4.62 | 3.65 | 2.433 | 3.703 | 1.132 | 0.236 |
| 35 | again | 7.577 | 0.22 | 2.79 | 2.409 | 4.159 | 1.009 | 0.008 |
| 36 | first | 12.191 | 26.06 | 5.11 | 4.272 | 5.481 | 2.438 | 0.637 |
| 36 | again | 14.945 | 46.55 | 5.51 | 6.200 | 6.972 | 1.773 | 0.015 |

### b13-one-processor

| Machine | Started | Served (s) | Processors (%) | Before the kernel (s) | Kernel and atomos-init (s) | systemd to the session (s) | Compositor (s) | TPM (s) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | first | 9.668 | 3.06 | 2.68 | 2.913 | 4.671 | 2.084 | 0.292 |
| 1 | again | 12.620 | 4.52 | 3.19 | 2.385 | 7.612 | 2.623 | 0.011 |
| 2 | first | 12.200 | 26.51 | 4.37 | 3.142 | 6.931 | 2.127 | 0.587 |
| 2 | again | 10.656 | 0.48 | 2.72 | 2.419 | 6.226 | 2.011 | 0.009 |
| 3 | first | 9.412 | 0.43 | 2.81 | 2.618 | 4.777 | 2.018 | 0.242 |
| 3 | again | 10.132 | 0.00 | 2.56 | 2.240 | 5.973 | 1.919 | 0.007 |
| 4 | first | 10.712 | 0.59 | 2.70 | 2.623 | 5.382 | 2.707 | 0.401 |
| 4 | again | 10.260 | 0.12 | 2.55 | 2.509 | 5.883 | 1.869 | 0.008 |
| 5 | first | 8.804 | 0.18 | 2.55 | 2.268 | 4.610 | 1.927 | 0.358 |
| 5 | again | 12.760 | 8.82 | 4.76 | 3.689 | 6.922 | 2.149 | 0.012 |
| 6 | first | 18.857 | 13.28 | 4.27 | 6.605 | 7.939 | 4.312 | 0.990 |
| 6 | again | 16.173 | 19.20 | 4.46 | 4.505 | 7.886 | 3.782 | 0.015 |
| 7 | first | 17.668 | 12.29 | 4.85 | 7.595 | 6.181 | 3.893 | 0.313 |
| 7 | again | 11.564 | 0.80 | 2.72 | 2.484 | 6.934 | 2.146 | 0.009 |
| 8 | first | 16.073 | 48.67 | 4.85 | 3.812 | 8.388 | 3.872 | 0.561 |
| 8 | again | 11.528 | 2.08 | 3.18 | 2.445 | 6.869 | 2.214 | 0.010 |
| 9 | first | 11.220 | 2.52 | 3.62 | 2.603 | 5.966 | 2.651 | 0.518 |
| 9 | again | 10.377 | 5.40 | 3.49 | 2.765 | 5.458 | 2.154 | 0.009 |
| 10 | first | 9.969 | 0.31 | 2.70 | 2.405 | 5.387 | 2.176 | 0.236 |
| 10 | again | 12.171 | 0.04 | 3.03 | 2.438 | 7.298 | 2.434 | 0.010 |
| 11 | first | 16.538 | 32.56 | 3.83 | 4.461 | 8.391 | 3.685 | 0.576 |
| 11 | again | 16.856 | 42.15 | 5.02 | 4.219 | 9.349 | 3.288 | 0.017 |
| 12 | first | 13.005 | 27.92 | 5.30 | 2.743 | 6.751 | 3.511 | 0.557 |
| 12 | again | 10.100 | 4.45 | 2.56 | 2.193 | 6.056 | 1.852 | 0.009 |
| 13 | first | 8.856 | 0.10 | 2.36 | 2.696 | 4.193 | 1.967 | 0.423 |
| 13 | again | 9.792 | 0.29 | 2.44 | 2.211 | 5.698 | 1.884 | 0.008 |
| 14 | first | 8.989 | 0.05 | 2.39 | 2.132 | 4.480 | 2.377 | 0.337 |
| 14 | again | 12.789 | 6.73 | 2.56 | 4.489 | 6.255 | 2.045 | 0.008 |
| 15 | first | 18.159 | 33.20 | 2.59 | 6.608 | 7.709 | 3.842 | 0.240 |
| 15 | again | 9.704 | 1.03 | 2.38 | 2.197 | 5.661 | 1.847 | 0.008 |
| 16 | first | 8.608 | 0.04 | 2.34 | 2.121 | 4.529 | 1.958 | 0.189 |
| 16 | again | 10.396 | 0.00 | 2.45 | 2.155 | 6.452 | 1.789 | 0.007 |
| 17 | first | 8.832 | 0.00 | 2.36 | 2.135 | 4.539 | 2.158 | 0.289 |
| 17 | again | 11.340 | 0.25 | 3.18 | 2.296 | 7.048 | 1.996 | 0.010 |
| 18 | first | 9.108 | 0.77 | 2.37 | 2.181 | 4.932 | 1.995 | 0.189 |
| 18 | again | 12.745 | 11.96 | 3.66 | 4.046 | 6.522 | 2.177 | 0.009 |
| 19 | first | 8.525 | 0.21 | 2.43 | 2.206 | 4.445 | 1.874 | 0.457 |
| 19 | again | 10.613 | 0.40 | 2.37 | 2.169 | 6.536 | 1.908 | 0.007 |
| 20 | first | 9.352 | 0.13 | 2.49 | 2.183 | 4.920 | 2.250 | 0.289 |
| 20 | again | 10.396 | 0.23 | 2.60 | 2.233 | 6.173 | 1.991 | 0.008 |
| 21 | first | 9.888 | 9.79 | 2.94 | 3.048 | 4.898 | 1.943 | 0.210 |
| 21 | again | 9.619 | 0.56 | 2.38 | 2.132 | 5.552 | 1.935 | 0.008 |
| 22 | first | 8.650 | 0.04 | 2.40 | 2.207 | 4.381 | 2.062 | 0.274 |
| 22 | again | 12.228 | 17.56 | 3.47 | 2.483 | 7.439 | 2.306 | 0.011 |
| 23 | first | 8.296 | 0.39 | 2.33 | 2.127 | 4.352 | 1.818 | 0.325 |
| 23 | again | 17.073 | 39.65 | 5.02 | 4.018 | 9.845 | 3.210 | 0.013 |
| 24 | first | 16.782 | 65.42 | 4.93 | 4.724 | 8.156 | 3.903 | 0.556 |
| 24 | again | 16.937 | 33.75 | 4.54 | 3.347 | 10.145 | 3.444 | 0.016 |
| 25 | first | 16.756 | 18.75 | 4.44 | 7.672 | 6.837 | 2.248 | 0.606 |
| 25 | again | 10.564 | 0.22 | 2.62 | 2.273 | 6.076 | 2.215 | 0.008 |
| 26 | first | 15.040 | 29.76 | 4.38 | 3.756 | 7.865 | 3.420 | 0.508 |
| 26 | again | 15.696 | 50.38 | 4.65 | 3.943 | 8.038 | 3.715 | 0.029 |
| 27 | first | 18.354 | 50.64 | 4.56 | 6.253 | 8.095 | 4.005 | 0.502 |
| 27 | again | 17.261 | 21.91 | 4.21 | 4.251 | 9.319 | 3.691 | 0.020 |
| 28 | first | 13.412 | 8.92 | 4.14 | 3.005 | 6.596 | 3.812 | 0.512 |
| 28 | again | 15.661 | 12.09 | 3.69 | 3.813 | 8.747 | 3.100 | 0.016 |
| 29 | first | 12.816 | 10.57 | 3.81 | 3.078 | 6.914 | 2.824 | 0.399 |
| 29 | again | 27.400 | 73.93 | 4.47 | 14.818 | 8.609 | 3.974 | 0.018 |
| 30 | first | 15.527 | 80.91 | 3.95 | 4.121 | 7.675 | 3.730 | 0.431 |
| 30 | again | 12.701 | 7.82 | 4.05 | 2.994 | 7.408 | 2.299 | 0.010 |
| 31 | first | 11.700 | 18.19 | 3.80 | 3.034 | 6.030 | 2.636 | 0.450 |
| 31 | again | 12.548 | 3.59 | 3.35 | 3.100 | 7.412 | 2.037 | 0.009 |
| 32 | first | 13.068 | 18.78 | 3.93 | 3.143 | 7.117 | 2.808 | 0.432 |
| 32 | again | 14.621 | 27.67 | 4.64 | 3.128 | 7.942 | 3.550 | 0.016 |
| 33 | first | 10.408 | 4.55 | 3.10 | 3.066 | 5.177 | 2.166 | 0.359 |
| 33 | again | 13.480 | 22.15 | 3.94 | 3.094 | 7.068 | 3.318 | 0.015 |
| 34 | first | 16.638 | 13.76 | 4.48 | 6.228 | 7.168 | 3.241 | 0.890 |
| 34 | again | 12.257 | 1.44 | 2.66 | 2.277 | 7.005 | 2.975 | 0.010 |
| 35 | first | 10.704 | 0.27 | 2.80 | 2.426 | 5.902 | 2.376 | 0.550 |
| 35 | again | 9.328 | 4.85 | 2.50 | 2.099 | 5.479 | 1.750 | 0.009 |
| 36 | first | 15.049 | 28.20 | 5.25 | 3.833 | 7.700 | 3.515 | 0.477 |
| 36 | again | 15.645 | 56.40 | 4.92 | 3.153 | 9.510 | 2.982 | 0.015 |

### b13-journal-off

| Machine | Started | Served (s) | Processors (%) | Before the kernel (s) | Kernel and atomos-init (s) | systemd to the session (s) | Compositor (s) | TPM (s) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | first | 6.840 | 4.54 | 2.92 | 2.939 | 3.019 | 0.883 | 0.292 |
| 1 | again | 10.367 | 4.52 | 3.37 | 3.396 | 5.856 | 1.116 | 0.008 |
| 2 | first | 8.418 | 38.02 | 4.23 | 2.595 | 4.174 | 1.649 | 0.283 |
| 2 | again | 7.477 | 4.38 | 4.36 | 3.001 | 3.711 | 0.765 | 0.017 |
| 3 | first | 6.279 | 0.32 | 2.82 | 2.433 | 2.936 | 0.910 | 0.194 |
| 3 | again | 7.076 | 0.31 | 2.89 | 2.608 | 3.708 | 0.759 | 0.009 |
| 4 | first | 6.415 | 0.05 | 2.75 | 2.420 | 3.061 | 0.935 | 0.282 |
| 4 | again | 6.550 | 0.00 | 2.64 | 2.238 | 3.487 | 0.825 | 0.008 |
| 5 | first | 6.175 | 0.18 | 2.78 | 2.314 | 2.982 | 0.878 | 0.191 |
| 5 | again | 7.238 | 0.79 | 3.22 | 2.702 | 3.740 | 0.796 | 0.013 |
| 6 | first | 6.159 | 0.05 | 2.74 | 2.227 | 3.057 | 0.874 | 0.229 |
| 6 | again | 6.924 | 0.34 | 2.76 | 2.466 | 3.506 | 0.952 | 0.008 |
| 7 | first | 6.128 | 5.96 | 2.58 | 2.188 | 2.991 | 0.948 | 0.259 |
| 7 | again | 12.276 | 3.24 | 4.60 | 6.063 | 5.358 | 0.855 | 0.013 |
| 8 | first | 10.707 | 21.79 | 4.42 | 5.531 | 4.213 | 0.963 | 0.427 |
| 8 | again | 8.350 | 19.22 | 3.25 | 3.150 | 4.059 | 1.141 | 0.016 |
| 9 | first | 11.537 | 20.82 | 5.09 | 4.807 | 4.968 | 1.761 | 0.340 |
| 9 | again | 13.779 | 12.57 | 4.77 | 6.124 | 6.073 | 1.583 | 0.014 |
| 10 | first | 7.727 | 1.56 | 4.13 | 3.129 | 3.607 | 0.990 | 0.375 |
| 10 | again | 8.929 | 0.16 | 3.24 | 3.759 | 4.217 | 0.952 | 0.011 |
| 11 | first | 12.832 | 43.30 | 5.23 | 4.776 | 6.217 | 1.839 | 0.994 |
| 11 | again | 8.657 | 4.77 | 4.75 | 3.235 | 4.465 | 0.956 | 0.016 |
| 12 | first | 8.142 | 2.92 | 3.18 | 2.749 | 4.189 | 1.205 | 0.150 |
| 12 | again | 9.663 | 1.69 | 4.16 | 2.970 | 5.542 | 1.150 | 0.013 |
| 13 | first | 7.824 | 7.71 | 2.92 | 3.171 | 3.417 | 1.236 | 0.522 |
| 13 | again | 9.028 | 1.91 | 3.48 | 2.782 | 4.887 | 1.359 | 0.010 |
| 14 | first | 6.530 | 1.57 | 2.73 | 2.345 | 3.125 | 1.061 | 0.345 |
| 14 | again | 7.250 | 0.07 | 3.16 | 2.302 | 4.141 | 0.808 | 0.012 |
| 15 | first | 6.798 | 0.00 | 3.21 | 2.537 | 3.303 | 0.958 | 0.381 |
| 15 | again | 12.213 | 40.33 | 2.97 | 4.303 | 6.576 | 1.335 | 0.008 |
| 16 | first | 10.207 | 39.90 | 5.87 | 4.131 | 4.654 | 1.422 | 0.579 |
| 16 | again | 12.531 | 22.16 | 5.40 | 4.281 | 6.866 | 1.384 | 0.011 |
| 17 | first | 9.172 | 38.77 | 5.67 | 4.095 | 3.834 | 1.244 | 0.413 |
| 17 | again | 8.500 | 6.76 | 4.39 | 3.193 | 4.541 | 0.767 | 0.016 |
| 18 | first | 5.948 | 0.54 | 2.59 | 2.217 | 2.865 | 0.865 | 0.133 |
| 18 | again | 6.517 | 0.03 | 2.47 | 2.328 | 3.462 | 0.727 | 0.008 |
| 19 | first | 6.274 | 0.35 | 3.41 | 2.392 | 3.030 | 0.852 | 0.288 |
| 19 | again | 6.325 | 0.25 | 2.61 | 2.182 | 3.374 | 0.769 | 0.009 |
| 20 | first | 5.977 | 0.01 | 2.46 | 2.201 | 2.864 | 0.912 | 0.251 |
| 20 | again | 6.710 | 10.04 | 2.52 | 2.143 | 3.738 | 0.828 | 0.009 |
| 21 | first | 6.665 | 1.32 | 3.36 | 2.417 | 3.384 | 0.865 | 0.267 |
| 21 | again | 15.965 | 11.24 | 2.96 | 8.558 | 5.919 | 1.488 | 0.009 |
| 22 | first | 6.699 | 1.03 | 3.10 | 2.314 | 3.605 | 0.780 | 0.387 |
| 22 | again | 7.441 | 0.11 | 3.05 | 2.673 | 3.935 | 0.832 | 0.008 |
| 23 | first | 6.037 | 0.00 | 2.70 | 2.231 | 2.965 | 0.841 | 0.232 |
| 23 | again | 6.496 | 0.00 | 2.57 | 2.265 | 3.445 | 0.786 | 0.009 |
| 24 | first | 6.037 | 0.00 | 2.56 | 2.152 | 2.933 | 0.953 | 0.259 |
| 24 | again | 6.172 | 0.00 | 2.60 | 2.203 | 3.245 | 0.724 | 0.008 |
| 25 | first | 7.007 | 1.21 | 3.17 | 2.771 | 3.075 | 1.161 | 0.287 |
| 25 | again | 7.291 | 1.41 | 3.58 | 2.937 | 3.490 | 0.864 | 0.008 |
| 26 | first | 5.958 | 4.87 | 2.56 | 2.213 | 2.891 | 0.854 | 0.476 |
| 26 | again | 11.351 | 2.95 | 3.99 | 6.092 | 4.294 | 0.966 | 0.013 |
| 27 | first | 5.940 | 0.21 | 2.60 | 2.144 | 2.960 | 0.836 | 0.287 |
| 27 | again | 6.220 | 0.01 | 2.55 | 2.141 | 3.292 | 0.787 | 0.009 |
| 28 | first | 5.964 | 1.22 | 2.86 | 2.181 | 3.022 | 0.762 | 0.454 |
| 28 | again | 6.400 | 0.27 | 2.57 | 2.173 | 3.464 | 0.764 | 0.007 |
| 29 | first | 10.081 | 0.35 | 3.70 | 5.351 | 3.685 | 1.045 | 0.618 |
| 29 | again | 8.510 | 13.70 | 2.74 | 2.888 | 4.552 | 1.069 | 0.008 |
| 30 | first | 7.435 | 4.93 | 4.23 | 3.599 | 2.920 | 0.916 | 0.201 |
| 30 | again | 6.653 | 1.22 | 2.45 | 2.211 | 3.687 | 0.755 | 0.009 |
| 31 | first | 5.908 | 0.10 | 2.59 | 2.205 | 2.947 | 0.756 | 0.217 |
| 31 | again | 7.193 | 3.01 | 2.54 | 2.342 | 4.037 | 0.814 | 0.008 |
| 32 | first | 8.156 | 7.89 | 3.18 | 2.627 | 3.937 | 1.592 | 0.375 |
| 32 | again | 6.489 | 0.58 | 2.83 | 2.218 | 3.479 | 0.792 | 0.007 |
| 33 | first | 6.039 | 21.86 | 2.50 | 2.187 | 2.963 | 0.889 | 0.390 |
| 33 | again | 12.120 | 37.96 | 5.41 | 4.399 | 6.550 | 1.172 | 0.011 |
| 34 | first | 10.661 | 65.44 | 5.13 | 4.345 | 4.847 | 1.468 | 0.522 |
| 34 | again | 11.819 | 55.06 | 4.73 | 4.122 | 6.240 | 1.457 | 0.023 |
| 35 | first | 12.530 | 28.90 | 5.18 | 6.191 | 4.673 | 1.666 | 0.563 |
| 35 | again | 14.547 | 12.57 | 4.53 | 6.456 | 6.146 | 1.945 | 0.018 |
| 36 | first | 7.068 | 0.62 | 3.07 | 2.928 | 3.132 | 1.007 | 0.178 |
| 36 | again | 7.299 | 17.26 | 2.64 | 2.362 | 3.985 | 0.951 | 0.008 |

### r2-two-processors

| Machine | Started | Served (s) | Processors (%) | Before the kernel (s) | Kernel and atomos-init (s) | systemd to the session (s) | Compositor (s) | TPM (s) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | first | 11.355 | 4.63 | 3.56 | 6.163 | 3.926 | 1.265 | 0.247 |
| 1 | again | 8.363 | 0.33 | 2.90 | 2.720 | 4.612 | 1.031 | 0.008 |
| 2 | first | 9.966 | 9.64 | 4.36 | 3.061 | 5.250 | 1.655 | 0.293 |
| 2 | again | 15.383 | 21.78 | 3.30 | 7.087 | 6.338 | 1.959 | 0.009 |
| 3 | first | 8.661 | 7.35 | 3.06 | 2.563 | 4.389 | 1.709 | 0.449 |
| 3 | again | 9.905 | 6.77 | 3.35 | 2.971 | 5.392 | 1.541 | 0.013 |
| 4 | first | 8.056 | 3.52 | 3.48 | 2.711 | 3.992 | 1.354 | 0.450 |
| 4 | again | 7.510 | 0.50 | 2.76 | 2.297 | 4.080 | 1.133 | 0.008 |
| 5 | first | 6.956 | 0.65 | 3.11 | 2.410 | 3.272 | 1.274 | 0.368 |
| 5 | again | 14.525 | 43.27 | 5.63 | 4.896 | 7.791 | 1.838 | 0.016 |
| 6 | first | 11.672 | 49.15 | 5.24 | 4.363 | 5.509 | 1.799 | 0.558 |
| 6 | again | 14.252 | 25.86 | 5.71 | 4.516 | 7.673 | 2.064 | 0.011 |
| 7 | first | 10.569 | 29.24 | 3.76 | 3.405 | 5.432 | 1.732 | 0.734 |
| 7 | again | 8.580 | 19.66 | 4.16 | 3.180 | 4.356 | 1.044 | 0.015 |
| 8 | first | 6.483 | 1.19 | 2.53 | 2.315 | 3.217 | 0.951 | 0.210 |
| 8 | again | 6.993 | 0.65 | 3.12 | 2.212 | 3.904 | 0.877 | 0.008 |
| 9 | first | 6.893 | 0.10 | 2.61 | 2.405 | 3.452 | 1.036 | 0.372 |
| 9 | again | 7.303 | 0.40 | 2.88 | 2.456 | 3.876 | 0.971 | 0.008 |
| 10 | first | 6.695 | 0.02 | 2.61 | 2.404 | 3.254 | 1.037 | 0.272 |
| 10 | again | 10.153 | 4.36 | 3.99 | 2.587 | 5.563 | 2.002 | 0.010 |
| 11 | first | 9.993 | 1.19 | 4.12 | 4.727 | 3.970 | 1.297 | 0.254 |
| 11 | again | 14.985 | 43.81 | 4.73 | 5.745 | 7.275 | 1.965 | 0.020 |
| 12 | first | 14.511 | 34.17 | 5.18 | 5.870 | 6.143 | 2.498 | 0.401 |
| 12 | again | 8.859 | 11.87 | 4.07 | 3.273 | 4.432 | 1.155 | 0.016 |
| 13 | first | 8.905 | 2.83 | 2.64 | 2.722 | 4.715 | 1.467 | 0.201 |
| 13 | again | 10.263 | 0.80 | 3.08 | 5.405 | 3.921 | 0.937 | 0.012 |
| 14 | first | 7.132 | 1.67 | 2.59 | 2.288 | 3.703 | 1.141 | 0.433 |
| 14 | again | 10.321 | 6.52 | 2.81 | 2.434 | 6.163 | 1.724 | 0.009 |
| 15 | first | 12.227 | 32.15 | 4.76 | 4.060 | 6.040 | 2.127 | 0.562 |
| 15 | again | 12.674 | 29.47 | 4.85 | 3.932 | 6.645 | 2.096 | 0.016 |
| 16 | first | 12.652 | 37.74 | 4.87 | 4.534 | 6.047 | 2.071 | 0.504 |
| 16 | again | 46.869 | 27.35 | 11.10 | 36.570 | 7.447 | 2.852 | 0.027 |
| 17 | first | 9.751 | 6.05 | 3.72 | 3.537 | 4.613 | 1.601 | 0.299 |
| 17 | again | 9.893 | 6.49 | 3.26 | 2.653 | 5.676 | 1.564 | 0.009 |
| 18 | first | 8.373 | 6.38 | 3.94 | 2.826 | 4.163 | 1.384 | 0.356 |
| 18 | again | 13.592 | 18.15 | 4.48 | 6.461 | 5.843 | 1.288 | 0.013 |
| 19 | first | 9.791 | 14.75 | 3.99 | 3.196 | 5.054 | 1.542 | 0.709 |
| 19 | again | 9.607 | 5.18 | 3.85 | 2.769 | 5.381 | 1.458 | 0.009 |
| 20 | first | 9.724 | 19.66 | 2.67 | 2.430 | 5.491 | 1.803 | 0.419 |
| 20 | again | 12.918 | 40.51 | 4.81 | 4.356 | 6.788 | 1.774 | 0.018 |
| 21 | first | 11.064 | 45.47 | 4.48 | 3.941 | 5.232 | 1.891 | 0.692 |
| 21 | again | 13.793 | 52.98 | 4.55 | 4.356 | 7.384 | 2.053 | 0.017 |
| 22 | first | 10.700 | 26.10 | 4.36 | 3.226 | 5.503 | 1.971 | 0.362 |
| 22 | again | 8.572 | 4.15 | 2.79 | 2.743 | 4.770 | 1.060 | 0.009 |
| 23 | first | 7.066 | 2.14 | 3.50 | 2.389 | 3.434 | 1.243 | 0.307 |
| 23 | again | 11.215 | 25.19 | 2.52 | 2.784 | 6.432 | 2.000 | 0.007 |
| 24 | first | 8.812 | 12.57 | 3.73 | 2.988 | 3.890 | 1.935 | 0.332 |
| 24 | again | 11.614 | 40.29 | 4.41 | 4.264 | 5.737 | 1.614 | 0.010 |
| 25 | first | 8.928 | 6.93 | 2.85 | 2.830 | 4.407 | 1.691 | 0.690 |
| 25 | again | 10.557 | 13.96 | 4.18 | 2.957 | 5.885 | 1.715 | 0.011 |
| 26 | first | 9.176 | 13.85 | 4.18 | 3.683 | 4.144 | 1.349 | 0.505 |
| 26 | again | 10.889 | 21.85 | 4.02 | 3.375 | 5.798 | 1.716 | 0.015 |
| 27 | first | 13.880 | 23.64 | 4.58 | 6.306 | 5.480 | 2.094 | 0.503 |
| 27 | again | 8.419 | 9.17 | 3.50 | 3.139 | 4.217 | 1.062 | 0.017 |
| 28 | first | 11.557 | 38.54 | 4.68 | 4.502 | 5.409 | 1.646 | 0.272 |
| 28 | again | 13.708 | 41.60 | 5.51 | 4.548 | 7.471 | 1.689 | 0.011 |
| 29 | first | 13.724 | 29.31 | 5.87 | 5.707 | 6.169 | 1.848 | 0.346 |
| 29 | again | 11.337 | 21.91 | 4.27 | 3.642 | 5.911 | 1.784 | 0.011 |
| 30 | first | 13.127 | 23.80 | 4.40 | 5.070 | 5.891 | 2.166 | 0.909 |
| 30 | again | 12.611 | 22.40 | 4.95 | 4.333 | 6.284 | 1.994 | 0.015 |
| 31 | first | 14.663 | 34.11 | 4.31 | 7.045 | 5.545 | 2.072 | 0.723 |
| 31 | again | 12.303 | 21.05 | 4.50 | 5.461 | 5.487 | 1.355 | 0.013 |
| 32 | first | 8.768 | 4.58 | 3.22 | 2.722 | 4.539 | 1.507 | 0.739 |
| 32 | again | 9.376 | 6.06 | 3.11 | 2.690 | 5.425 | 1.261 | 0.007 |
| 33 | first | 7.197 | 0.93 | 2.74 | 2.741 | 3.548 | 0.909 | 0.200 |
| 33 | again | 9.053 | 7.06 | 2.73 | 2.240 | 5.233 | 1.581 | 0.009 |
| 34 | first | 17.224 | 11.84 | 5.27 | 11.631 | 4.237 | 1.355 | 0.466 |
| 34 | again | 7.652 | 2.21 | 3.02 | 2.192 | 4.364 | 1.096 | 0.019 |
| 35 | first | 7.264 | 0.23 | 2.45 | 2.365 | 3.695 | 1.204 | 0.313 |
| 35 | again | 7.048 | 0.01 | 2.63 | 2.204 | 4.012 | 0.832 | 0.008 |
| 36 | first | 9.192 | 8.03 | 4.04 | 2.312 | 5.033 | 1.848 | 0.429 |
| 36 | again | 10.407 | 14.40 | 4.10 | 2.758 | 5.726 | 1.923 | 0.014 |

### r2-zram-off

| Machine | Started | Served (s) | Processors (%) | Before the kernel (s) | Kernel and atomos-init (s) | systemd to the session (s) | Compositor (s) | TPM (s) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | first | 7.784 | 8.00 | 3.57 | 2.725 | 3.662 | 1.398 | 0.339 |
| 1 | again | 7.816 | 0.34 | 2.75 | 2.269 | 4.260 | 1.287 | 0.008 |
| 2 | first | 10.064 | 12.81 | 4.46 | 3.516 | 4.758 | 1.790 | 0.483 |
| 2 | again | 8.216 | 2.68 | 3.21 | 2.553 | 4.567 | 1.095 | 0.010 |
| 3 | first | 10.627 | 18.67 | 4.00 | 4.165 | 4.898 | 1.564 | 0.248 |
| 3 | again | 10.840 | 12.70 | 4.73 | 4.045 | 5.603 | 1.192 | 0.021 |
| 4 | first | 8.715 | 7.45 | 4.26 | 2.873 | 4.412 | 1.431 | 0.387 |
| 4 | again | 8.128 | 1.36 | 3.05 | 2.461 | 4.542 | 1.126 | 0.008 |
| 5 | first | 6.744 | 0.30 | 2.75 | 2.349 | 3.189 | 1.207 | 0.182 |
| 5 | again | 13.126 | 29.35 | 2.80 | 3.954 | 7.142 | 2.030 | 0.008 |
| 6 | first | 12.566 | 41.99 | 5.85 | 4.648 | 5.903 | 2.015 | 0.392 |
| 6 | again | 13.555 | 35.48 | 5.47 | 4.330 | 7.607 | 1.618 | 0.011 |
| 7 | first | 9.032 | 10.13 | 5.27 | 4.021 | 3.581 | 1.431 | 0.578 |
| 7 | again | 10.880 | 42.14 | 4.24 | 3.262 | 5.994 | 1.623 | 0.015 |
| 8 | first | 6.680 | 3.97 | 2.68 | 2.358 | 3.338 | 0.983 | 0.245 |
| 8 | again | 7.661 | 0.24 | 2.68 | 2.258 | 4.254 | 1.149 | 0.008 |
| 9 | first | 9.232 | 0.34 | 3.40 | 4.468 | 3.484 | 1.280 | 0.324 |
| 9 | again | 7.973 | 0.01 | 2.56 | 2.299 | 4.540 | 1.134 | 0.007 |
| 10 | first | 6.744 | 0.06 | 2.66 | 2.333 | 3.361 | 1.050 | 0.238 |
| 10 | again | 7.370 | 0.00 | 2.70 | 2.258 | 3.790 | 1.322 | 0.008 |
| 11 | first | 9.695 | 6.92 | 4.03 | 3.917 | 4.313 | 1.466 | 0.306 |
| 11 | again | 11.804 | 11.24 | 3.25 | 3.342 | 6.553 | 1.909 | 0.010 |
| 12 | first | 15.399 | 49.02 | 6.10 | 7.275 | 5.800 | 2.325 | 0.500 |
| 12 | again | 15.729 | 36.96 | 5.31 | 6.797 | 6.788 | 2.144 | 0.014 |
| 13 | first | 7.686 | 3.52 | 3.07 | 2.487 | 3.990 | 1.210 | 0.431 |
| 13 | again | 11.712 | 1.20 | 3.21 | 5.625 | 4.886 | 1.201 | 0.012 |
| 14 | first | 9.920 | 8.31 | 2.93 | 3.268 | 5.345 | 1.308 | 0.211 |
| 14 | again | 7.306 | 0.53 | 2.79 | 2.189 | 3.891 | 1.227 | 0.009 |
| 15 | first | 10.279 | 28.62 | 4.90 | 3.431 | 4.933 | 1.916 | 0.373 |
| 15 | again | 12.161 | 27.54 | 4.83 | 3.936 | 6.165 | 2.061 | 0.021 |
| 16 | first | 14.812 | 33.33 | 4.91 | 7.043 | 5.609 | 2.159 | 0.484 |
| 16 | again | 39.258 | 12.69 | 6.42 | 30.313 | 6.647 | 2.298 | 0.024 |
| 17 | first | 14.115 | 30.56 | 4.48 | 6.991 | 5.292 | 1.831 | 0.404 |
| 17 | again | 15.652 | 5.00 | 3.99 | 8.816 | 5.439 | 1.398 | 0.008 |
| 18 | first | 9.512 | 8.61 | 4.14 | 3.265 | 4.676 | 1.571 | 0.615 |
| 18 | again | 10.625 | 16.59 | 3.45 | 3.009 | 6.027 | 1.590 | 0.009 |
| 19 | first | 9.296 | 13.39 | 4.67 | 3.318 | 4.438 | 1.540 | 0.311 |
| 19 | again | 10.997 | 17.04 | 4.15 | 2.980 | 5.883 | 2.133 | 0.015 |
| 20 | first | 8.028 | 4.75 | 3.50 | 2.637 | 4.242 | 1.149 | 0.349 |
| 20 | again | 13.111 | 25.74 | 2.81 | 4.459 | 6.937 | 1.715 | 0.010 |
| 21 | first | 12.596 | 49.38 | 5.28 | 4.717 | 5.863 | 2.016 | 0.325 |
| 21 | again | 13.072 | 51.78 | 4.97 | 4.559 | 6.641 | 1.871 | 0.016 |
| 22 | first | 11.633 | 52.74 | 4.46 | 3.887 | 5.595 | 2.152 | 0.238 |
| 22 | again | 14.188 | 25.52 | 4.66 | 5.545 | 6.520 | 2.123 | 0.015 |
| 23 | first | 7.090 | 2.43 | 3.31 | 2.318 | 3.635 | 1.138 | 0.392 |
| 23 | again | 8.786 | 2.34 | 2.55 | 2.368 | 5.057 | 1.361 | 0.007 |
| 24 | first | 10.905 | 33.04 | 3.97 | 3.319 | 5.342 | 2.244 | 0.250 |
| 24 | again | 21.343 | 7.42 | 3.63 | 14.849 | 5.311 | 1.183 | 0.011 |
| 25 | first | 9.849 | 14.98 | 4.95 | 3.154 | 4.875 | 1.820 | 0.209 |
| 25 | again | 12.092 | 28.25 | 3.96 | 3.822 | 6.594 | 1.676 | 0.015 |
| 26 | first | 10.271 | 24.61 | 3.75 | 3.431 | 4.946 | 1.893 | 0.316 |
| 26 | again | 10.802 | 17.33 | 3.72 | 2.983 | 5.874 | 1.945 | 0.014 |
| 27 | first | 8.844 | 12.22 | 3.20 | 2.429 | 4.479 | 1.936 | 0.460 |
| 27 | again | 13.792 | 27.70 | 4.54 | 5.222 | 6.314 | 2.256 | 0.013 |
| 28 | first | 11.774 | 36.24 | 5.16 | 4.262 | 5.912 | 1.600 | 0.208 |
| 28 | again | 14.155 | 38.34 | 5.13 | 4.334 | 8.000 | 1.821 | 0.012 |
| 29 | first | 12.872 | 22.82 | 5.15 | 5.115 | 5.709 | 2.048 | 0.473 |
| 29 | again | 10.205 | 9.96 | 4.14 | 4.137 | 5.014 | 1.055 | 0.012 |
| 30 | first | 10.016 | 12.07 | 3.91 | 3.335 | 4.967 | 1.715 | 0.506 |
| 30 | again | 15.440 | 37.14 | 4.73 | 6.028 | 7.288 | 2.124 | 0.029 |
| 31 | first | 16.181 | 19.63 | 5.14 | 9.161 | 5.184 | 1.836 | 0.407 |
| 31 | again | 12.377 | 34.60 | 4.20 | 4.079 | 6.385 | 1.912 | 0.020 |
| 32 | first | 9.240 | 9.44 | 4.07 | 3.462 | 4.457 | 1.322 | 0.421 |
| 32 | again | 8.604 | 1.22 | 2.90 | 2.760 | 4.788 | 1.056 | 0.008 |
| 33 | first | 8.072 | 3.80 | 3.63 | 2.991 | 3.927 | 1.155 | 0.231 |
| 33 | again | 7.606 | 0.33 | 2.74 | 2.293 | 4.190 | 1.123 | 0.009 |
| 34 | first | 10.632 | 21.06 | 4.46 | 3.453 | 5.277 | 1.903 | 0.385 |
| 34 | again | 9.229 | 6.96 | 3.05 | 3.282 | 4.690 | 1.257 | 0.010 |
| 35 | first | 6.748 | 1.21 | 2.77 | 2.370 | 3.255 | 1.123 | 0.508 |
| 35 | again | 7.013 | 0.12 | 2.82 | 2.328 | 3.789 | 0.897 | 0.007 |
| 36 | first | 6.440 | 0.00 | 2.49 | 2.141 | 3.290 | 1.009 | 0.179 |
| 36 | again | 9.671 | 4.86 | 3.64 | 3.097 | 5.259 | 1.315 | 0.008 |

### screen, loglevel 7 (round 2)

| Machine | Started | Processors (%) | systemd (s) | `sysinit.target` (s) | `multi-user.target` (s) |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | first | 26.92 | 6.363 | 9.054 | 10.296 |
| 1 | again | 35.20 | 3.957 | 11.802 | 13.292 |
| 2 | first | 11.48 | 1.758 | 3.841 | 4.637 |
| 2 | again | 2.62 | 3.286 | 6.213 | 6.765 |
| 3 | first | 1.13 | 1.977 | 3.952 | 4.554 |
| 3 | again | 0.41 | 1.654 | 4.517 | 5.050 |
| 4 | first | 5.55 | 1.913 | 3.800 | 4.465 |
| 4 | again | 12.81 | 2.507 | 6.786 | 7.605 |
| 5 | first | 5.23 | 2.209 | 4.505 | 5.287 |
| 5 | again | 2.68 | 1.909 | 5.071 | 5.683 |
| 6 | first | 22.99 | 3.455 | 5.908 | 6.833 |
| 6 | again | 18.67 | 2.860 | 6.865 | 7.431 |
| 7 | first | 7.64 | 1.881 | 4.054 | 4.860 |
| 7 | again | 20.61 | 2.299 | 6.218 | 7.065 |
| 8 | first | 8.53 | 2.306 | 4.589 | 5.292 |
| 8 | again | 12.34 | 2.094 | 5.589 | 6.509 |
| 9 | first | 4.71 | 2.212 | 4.414 | 5.278 |
| 9 | again | 2.47 | 2.109 | 5.371 | 5.986 |
| 10 | first | 1.11 | 1.751 | 3.673 | 4.251 |
| 10 | again | 0.33 | 1.757 | 4.685 | 5.221 |
| 11 | first | 0.24 | 1.726 | 3.551 | 4.260 |
| 11 | again | 0.56 | 1.762 | 4.831 | 5.369 |
| 12 | first | 31.46 | 2.889 | 5.364 | 6.293 |
| 12 | again | 41.77 | 3.052 | 6.983 | 7.714 |
| 13 | first | 41.07 | 2.944 | 5.421 | 6.422 |
| 13 | again | 48.75 | 2.725 | 7.034 | 7.864 |
| 14 | first | 40.88 | 2.839 | 5.361 | 6.508 |
| 14 | again | 28.59 | 3.243 | 7.657 | 8.436 |
| 15 | first | 19.83 | 2.924 | 5.615 | 6.640 |
| 15 | again | 12.70 | 1.699 | 4.979 | 5.550 |
| 16 | first | 38.93 | 2.362 | 4.899 | 5.862 |
| 16 | again | 42.25 | 2.497 | 6.249 | 6.972 |
| 17 | first | 19.66 | 1.651 | 3.557 | 4.155 |
| 17 | again | 7.23 | 1.734 | 4.593 | 5.032 |
| 18 | first | 2.18 | 1.669 | 3.607 | 4.221 |
| 18 | again | 0.80 | 1.669 | 4.560 | 5.029 |
| 19 | first | 0.29 | 1.651 | 3.443 | 4.043 |
| 19 | again | 0.53 | 1.687 | 4.659 | 5.143 |
| 20 | first | 0.28 | 3.558 | 5.463 | 6.071 |
| 20 | again | 0.04 | 1.720 | 4.555 | 5.090 |
| 21 | first | 0.01 | 1.756 | 3.634 | 4.226 |
| 21 | again | 0.18 | 1.698 | 4.541 | 5.041 |
| 22 | first | 0.06 | 1.667 | 3.527 | 4.112 |
| 22 | again | 0.02 | 1.807 | 4.466 | 4.883 |
| 23 | first | 0.00 | 1.703 | 3.538 | 4.066 |
| 23 | again | 1.51 | 1.688 | 5.025 | 5.749 |
| 24 | first | 5.08 | 2.327 | 4.438 | 5.137 |
| 24 | again | 2.67 | 4.086 | 7.529 | 8.086 |
| 25 | first | 0.98 | 1.971 | 4.104 | 4.791 |
| 25 | again | 34.90 | 6.425 | 11.127 | 12.286 |
| 26 | first | 46.72 | 6.561 | 9.241 | 10.496 |
| 26 | again | 43.77 | 6.080 | 10.843 | 11.753 |
| 27 | first | 35.72 | 4.557 | 7.443 | 8.662 |
| 27 | again | 27.06 | 8.031 | 12.571 | 13.483 |
| 28 | first | 4.71 | 1.862 | 3.937 | 4.800 |
| 28 | again | 2.74 | 2.163 | 4.949 | 5.435 |
| 29 | first | 1.58 | 1.954 | 4.004 | 4.761 |
| 29 | again | 1.20 | 1.927 | 4.968 | 5.523 |
| 30 | first | 0.36 | 1.808 | 3.695 | 4.348 |
| 30 | again | 3.05 | 2.135 | 4.970 | 5.502 |
| 31 | first | 1.12 | 1.943 | 3.925 | 4.573 |
| 31 | again | 0.69 | 1.811 | 4.655 | 5.172 |
| 32 | first | 22.71 | 2.726 | 5.351 | 6.349 |
| 32 | again | 24.86 | 2.372 | 6.568 | 7.345 |
| 33 | first | 33.29 | 3.431 | 6.014 | 7.150 |
| 33 | again | 27.54 | 3.070 | 7.212 | 8.184 |
| 34 | first | 31.19 | 2.501 | 5.348 | 6.429 |
| 34 | again | 28.95 | 3.835 | 7.869 | 8.741 |
| 35 | first | 40.30 | 7.944 | 11.109 | 12.338 |
| 35 | again | 33.95 | 14.189 | 18.855 | 19.753 |
| 36 | first | 28.10 | 31.199 | 34.224 | 35.241 |
| 36 | again | 23.00 | 9.200 | 13.031 | 13.979 |

### screen, loglevel 4 (round 2)

| Machine | Started | Processors (%) | systemd (s) | `sysinit.target` (s) | `multi-user.target` (s) |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | first | 24.68 | 3.555 | 6.598 | 7.150 |
| 1 | again | 4.63 | 2.685 | 5.611 | 6.274 |
| 2 | first | 2.15 | 2.008 | 4.035 | 4.566 |
| 2 | again | 0.50 | 2.428 | 5.249 | 5.688 |
| 3 | first | 0.33 | 1.955 | 4.000 | 4.562 |
| 3 | again | 18.79 | 1.701 | 5.018 | 5.944 |
| 4 | first | 9.59 | 2.307 | 4.658 | 5.378 |
| 4 | again | 6.58 | 1.934 | 5.225 | 5.838 |
| 5 | first | 8.55 | 2.390 | 4.515 | 5.211 |
| 5 | again | 18.09 | 9.918 | 13.295 | 13.770 |
| 6 | first | 7.35 | 1.935 | 3.719 | 4.267 |
| 6 | again | 23.21 | 4.588 | 8.742 | 9.473 |
| 7 | first | 8.53 | 2.217 | 4.216 | 4.853 |
| 7 | again | 12.34 | 2.151 | 6.033 | 6.711 |
| 8 | first | 3.86 | 2.222 | 4.441 | 5.065 |
| 8 | again | 2.21 | 1.963 | 5.408 | 5.863 |
| 9 | first | 0.91 | 1.750 | 3.655 | 4.236 |
| 9 | again | 0.33 | 1.699 | 4.453 | 4.923 |
| 10 | first | 0.22 | 1.761 | 3.613 | 4.075 |
| 10 | again | 1.26 | 1.783 | 4.651 | 5.076 |
| 11 | first | 0.46 | 1.857 | 3.706 | 4.224 |
| 11 | again | 34.10 | 3.008 | 7.223 | 7.805 |
| 12 | first | 40.54 | 3.193 | 5.459 | 6.237 |
| 12 | again | 41.98 | 3.146 | 7.786 | 8.588 |
| 13 | first | 48.75 | 2.793 | 5.297 | 6.243 |
| 13 | again | 43.82 | 2.654 | 6.954 | 7.566 |
| 14 | first | 31.48 | 3.450 | 6.386 | 7.151 |
| 14 | again | 25.16 | 3.190 | 7.513 | 8.254 |
| 15 | first | 15.00 | 1.989 | 4.270 | 4.953 |
| 15 | again | 34.10 | 2.350 | 6.122 | 6.789 |
| 16 | first | 41.95 | 2.302 | 4.630 | 5.373 |
| 16 | again | 19.66 | 2.363 | 5.608 | 6.185 |
| 17 | first | 7.23 | 1.681 | 3.418 | 3.925 |
| 17 | again | 2.66 | 1.663 | 4.279 | 4.690 |
| 18 | first | 0.97 | 1.642 | 3.482 | 3.958 |
| 18 | again | 0.35 | 1.723 | 4.539 | 5.006 |
| 19 | first | 0.13 | 1.752 | 3.543 | 4.044 |
| 19 | again | 0.53 | 1.760 | 4.535 | 4.922 |
| 20 | first | 0.28 | 4.219 | 6.014 | 6.563 |
| 20 | again | 0.10 | 1.737 | 4.335 | 4.749 |
| 21 | first | 0.03 | 1.705 | 3.389 | 3.857 |
| 21 | again | 0.01 | 1.727 | 4.502 | 4.922 |
| 22 | first | 0.33 | 1.707 | 3.442 | 3.977 |
| 22 | again | 0.12 | 1.579 | 4.079 | 4.461 |
| 23 | first | 0.04 | 1.678 | 3.485 | 3.960 |
| 23 | again | 0.01 | 1.623 | 4.258 | 4.649 |
| 24 | first | 0.00 | 1.575 | 3.393 | 3.898 |
| 24 | again | 1.78 | 2.329 | 5.990 | 6.466 |
| 25 | first | 9.02 | 1.898 | 4.285 | 5.205 |
| 25 | again | 2.18 | 4.303 | 7.199 | 7.618 |
| 26 | first | 5.12 | 2.712 | 4.830 | 5.758 |
| 26 | again | 38.66 | 10.139 | 14.242 | 15.093 |
| 27 | first | 50.38 | 6.452 | 8.997 | 9.986 |
| 27 | again | 41.27 | 4.286 | 6.902 | 7.779 |
| 28 | first | 36.14 | 5.899 | 8.668 | 9.646 |
| 28 | again | 27.06 | 6.527 | 10.737 | 11.481 |
| 29 | first | 11.87 | 1.748 | 3.731 | 4.282 |
| 29 | again | 2.54 | 1.760 | 4.452 | 4.890 |
| 30 | first | 2.74 | 1.954 | 4.193 | 4.896 |
| 30 | again | 1.47 | 1.940 | 5.035 | 5.545 |
| 31 | first | 0.98 | 2.011 | 3.843 | 4.466 |
| 31 | again | 8.31 | 1.827 | 4.710 | 5.148 |
| 32 | first | 3.05 | 1.714 | 3.391 | 3.892 |
| 32 | again | 0.79 | 1.867 | 4.746 | 5.231 |
| 33 | first | 0.69 | 1.723 | 3.678 | 4.132 |
| 33 | again | 22.71 | 3.158 | 7.218 | 7.894 |
| 34 | first | 24.86 | 2.580 | 4.946 | 5.734 |
| 34 | again | 34.46 | 2.473 | 6.546 | 7.305 |
| 35 | first | 26.33 | 3.425 | 6.160 | 7.042 |
| 35 | again | 30.37 | 2.679 | 7.145 | 7.953 |
| 36 | first | 29.68 | 3.147 | 5.611 | 6.512 |
| 36 | again | 37.32 | 5.172 | 9.570 | 10.472 |
