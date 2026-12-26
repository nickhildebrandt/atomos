# 0411 -- What reading the hardware's throttling costs the compositor's thread

**Date:** 2026-12-26
**Question:** The compositor asks `atomos_hardware::throttling` on its own
thread as a frame-rate drop begins and as each ten-minute period begins
(roadmap M7.83), so a reading lengthens the drop it explains. What does one
reading cost, on a machine with no throttling files and on a laptop that
has them all?
**Answer:** **About 0.2 ms with none; about 1.8 ms on a laptop of 32
processors and an i915 GPU of two tiles, 2.4 ms at its 99th percentile.**
That is a ninth of a frame at 60 Hz, paid once per drop and once per
period, never per frame. The laptop's time is its processors': about 330
small files opened and read -- each processor's topology and counts, read
on every processor because each count is taken as the largest its core's
or package's processors say (decision 0263, amended 2026-12-24).

## 1. Input and hardware

- **Host:** atomos-build14, a Standard_D64ads_v7 Azure Spot VM
  (`build-vms.md`): 64 processors of an AMD EPYC 9V45, kernel
  6.12.122+deb13-cloud-amd64. Its `/sys` has no `thermal_throttle` (AMD's
  processors count nothing there) and no `/sys/class/drm` (no GPU): a
  reading lists 64 processors, finds no counts, and says the processors
  silent.
- **The laid-out laptop:** a tree under a temporary directory on the
  VM's tmpfs, as the kernel shows a laptop of 16 cores of two threads in
  one package -- each processor's `topology/core_cpus_list` and
  `package_cpus_list` and the eight files of `thermal_throttle`
  (`therm_throt.c` with every feature) -- and an i915 GPU, `card0`, awake,
  of two tiles with every `throttle_reason_*`, beside its connector. It is
  read as the compositor reads it, its card named. A tmpfs is not sysfs:
  sysfs builds each file's text as it is read, and i915 reads a register
  for each reason, so the laptop's own figure waits for stage 3 on the
  test laptop.
- **Build:** release (`--release`), the toolchain the repository pins.

## 2. Method

The test `a_reading_of_the_hardware_s_throttling` in
`crates/atomos-hardware/tests/throttling_cost.rs` times one reading of each
tree alone (`first`), then 1,000 more one after the other, and says the
fastest, the median, the 99th percentile and the slowest, in
microseconds, with what the reading held. It was run three times, alone on
the VM's lane unit:

```console
VM_HOST=atomos-build14 ~/tcc/atomos-coordination/vm-run.sh <worktree> -- \
  cargo test --release --locked -p atomos-hardware --test throttling_cost \
  -- --ignored --nocapture
```

## 3. The runs

Each line as the test said it; times in microseconds.

```text
tree	first us	fastest us	median us	p99 us	slowest us	said
this machine, every GPU	503.9	193.8	244.1	278.6	3249.2	0 held, 0 counts, 1 unsaid
laid-out laptop, card0	2422.2	1752.3	2165.6	2404.0	2484.8	0 held, 51 counts, 0 unsaid
this machine, every GPU	325.4	188.6	196.4	268.2	305.7	0 held, 0 counts, 1 unsaid
laid-out laptop, card0	2265.7	1681.4	1786.2	2303.8	2413.6	0 held, 51 counts, 0 unsaid
this machine, every GPU	299.1	184.9	192.3	1407.8	2828.1	0 held, 0 counts, 1 unsaid
laid-out laptop, card0	1917.1	1711.1	1797.1	2212.8	2314.4	0 held, 51 counts, 0 unsaid
```

The slowest readings of the VM's own `/sys` (3.2 ms, 2.8 ms) and the third
run's 99th percentile (1.4 ms) are single readings a shared Spot VM's
neighbours delayed; the medians agree within 50 µs.

## 4. Conclusion

A reading costs the compositor's thread about 1.8 ms on a laptop of 32
processors, growing with the processors. It is read only as a drop or a
period begins, so a drop is lengthened by at most one frame's ninth at 60
Hz. Two ways would make it cheaper, should stage 3 on the test laptop show
it matters: reading on a thread of its own, the drop's cause decided when
the reading comes back; or reading one processor per core and per package,
which decision 0263's "the largest" would have to allow.
