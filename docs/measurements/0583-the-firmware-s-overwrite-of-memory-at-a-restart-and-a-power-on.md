# 0583 -- The firmware's overwrite of memory at a restart and a power-on

**Date:** 2026-12-31
**Question:** What does the firmware's overwrite of memory cost a start
when the TCG Memory Overwrite Request is set, as every kernel atomos
builds or takes sets it at every start (`CONFIG_RESET_ATTACK_MITIGATION`),
against a start whose request was cleared before the stop -- from a
restart's request, and from a power-off to the next power-on, to the
firmware's hand-over to the boot loader? Three starts of each, with the
memory's size (the brief morclear, item 1; roadmap M4.332).
**Answer:** **Under OVMF, nothing: OVMF keeps the request and its lock
but overwrites no memory for it.** With 8 GiB, QEMU's resident memory
when the kernel's first words reached the console was 2.25 to 2.31 GiB
for every start, the request set or cleared, and the same as the first
start, where no request existed yet. An overwrite of 8 GiB writes every
page and leaves all 8 GiB resident. The time before the kernel was 2.27
to 3.72 s with the request set and 2.12 to 3.72 s with it cleared, over
three runs: the shared host's spread, no cost. The firmware's hand-over
to systemd-boot cannot be timed apart on QEMU: systemd-boot leaves no
`LoaderTimeInitUSec` there (as measurement 0349 found). The test
laptop's firmware is not measured yet (see "Not measured").

## Input

The pooled machine of the QEMU acceptance tests (`pooled_built`; the
`ordinary` shape), started with 8192 MiB of memory so that an overwrite
would cost seconds, under the enrolled OVMF with its swtpm TPM and Secure
Boot on. The kernel is the image's own.

Every start was checked before its stop: the request's efivarfs file read
`07 00 00 00 01`, its attributes 7 (non-volatile, seen at boot and at
runtime) and `ClearMemory` set. `DisableAutoDetect` (bit 4) is clear, as
the kernel writes it. Both `MemoryOverwriteRequestControl` and
`MemoryOverwriteRequestControlLock` were listed in efivarfs at every
start.

- **First start**: from the enrolled firmware's fresh store, where no
  request existed yet. Not counted; it gives the baseline.
- **Restarts in place**, three: root's `systemctl reboot` (by a transient
  timer, so that the SSH answer returns first), the request set as the
  kernel left it. Timed from the `RESET` event of QEMU's monitor to the
  next kernel's `Secure boot enabled` on the console, a host clock.
  kvm-clock's offset is not used here: its clock counts on through a
  reset in place.
- **Power-ons**, six, set and cleared in turn: an orderly power-off; the
  store the stop left read on the host by `atomos_qemu::variables`, which
  found the request set (`01`) after every stop; the request written into
  that store, `01` or `00`, attributes 7; a new QEMU started from it. The
  image carries no writer of the variable, and its efivarfs file is
  immutable (no `chattr` on the image), so the cleared case is written on
  the host. To the firmware, a store cleared there is one cleared by the
  stop. Timed by the kernel's own `kvm-clock: using sched offset of N
  cycles` (nanoseconds from the virtual machine's start). QEMU's resident
  memory (`VmRSS` of its process on the host) was read as the kernel said
  `Secure boot enabled`.

The brief asks for the time to the firmware's hand-over to systemd-boot.
On QEMU, that is the kernel's offset less the loader's own time, the
check of the UKI's signature and the stub, and those cannot be split off.
Run 5 read systemd-boot's `LoaderTimeInitUSec` and `LoaderTimeExecUSec`
at every start, by efivarfs and through the hardware harness's own reader
(`claims::memory_overwrite::microseconds`), and found neither at any
start, the first start and the restarts included. Measurement 0349
found the same on these machines. The harness claim reads them where
systemd-boot leaves them, on hardware; on QEMU it would answer `unmet`.

## Versions

- OVMF: Debian `ovmf` 2025.02-8+deb13u1, `OVMF_CODE_4M.secboot.fd` with
  SMM.
- QEMU: Debian `qemu-system-x86` 1:10.0.13+ds-0+deb13u1.
- swtpm: 0.7.1-1.5.
- atomos: 2e09ef8e6bc with this block's change staged.

## Hardware

QEMU/KVM guests on two Azure build VMs, run beside other lanes' work, each
an AMD EPYC 9V45 with 64 cores and 252 GiB under Debian 13: run 3 on
atomos-build17 (kernel 6.12.123+deb13-amd64), run 4 on atomos-build8
(6.12.122+deb13-amd64), and run 5 on atomos-build13, with the same OVMF,
QEMU and swtpm.

## Command lines

`vm-qemu.sh` runs `atomos-morclear-qemu-20261231T162527-629050` (run 3),
`atomos-morclear-qemu-20261231T170114-2418693` (run 4) and
`atomos-morclear-qemu-20261231T211536-1036582` (run 5, with
`--include-ignored --test-threads=1` over `memory_overwrite::`, the
non-ignored test of the request held beside it):

```
cargo test -p atomos-cli --features qemu --test qemu -- \
  memory_overwrite::the_firmware_s_overwrite_of_memory_measured_at_restarts_and_power_ons \
  --exact --ignored --nocapture
```

(`crates/atomos-cli/tests/qemu/memory_overwrite.rs`). Run 4 added the
resident memory, and run 5 the loader's two variables; the test is
otherwise the same. Run 1 failed on an
assertion against the console's plain text, and run 2 on `chattr` missing
from the image. Run 2 is what moved the cleared case to the host. Their
first starts agree with what follows: the request set, 2.99 s and 2.48 s
before the kernel.

## Raw numbers

MemTotal was 8,097,968 to 8,097,984 kB at every start.

First start, from a store with no request:

| Run | Before the kernel | Resident at it (KiB) |
| --- | --- | --- |
| 3 | 4.165 s | -- |
| 4 | 2.393 s | 2,415,316 |
| 5 | 3.701 s | 2,417,272 |

Restarts in place, the request set, from QEMU's `RESET` to the next
kernel's `Secure boot enabled`:

| Run | 1 | 2 | 3 |
| --- | --- | --- | --- |
| 3 | 3.067 s | 2.474 s | 2.742 s |
| 4 | 3.073 s | 2.695 s | 4.140 s |
| 5 | 3.079 s | 2.691 s | 2.776 s |

Power-ons, before the kernel (kvm-clock), and QEMU's resident memory then:

| Run | Order | Request | Before the kernel | Resident at it (KiB) |
| --- | --- | --- | --- | --- |
| 3 | 1 | set | 2.715 s | -- |
| 3 | 2 | cleared | 2.193 s | -- |
| 3 | 3 | set | 2.374 s | -- |
| 3 | 4 | cleared | 3.482 s | -- |
| 3 | 5 | set | 2.598 s | -- |
| 3 | 6 | cleared | 2.140 s | -- |
| 4 | 1 | set | 2.534 s | 2,417,400 |
| 4 | 2 | cleared | 3.721 s | 2,417,332 |
| 4 | 3 | set | 2.266 s | 2,415,316 |
| 4 | 4 | cleared | 2.155 s | 2,415,304 |
| 4 | 5 | set | 2.939 s | 2,415,360 |
| 4 | 6 | cleared | 2.595 s | 2,356,096 |
| 5 | 1 | set | 3.237 s | 2,415,320 |
| 5 | 2 | cleared | 3.612 s | 2,415,536 |
| 5 | 3 | set | 2.869 s | 2,417,660 |
| 5 | 4 | cleared | 2.122 s | 2,356,056 |
| 5 | 5 | set | 3.720 s | 2,357,800 |
| 5 | 6 | cleared | 3.695 s | 2,419,224 |

Medians over the three runs: set 2.715 s (nine starts), cleared 2.595 s
(nine starts). The two ranges overlap almost whole.

Run 6, 2027-01-01, on atomos-build14 (run
`atomos-morclear-qemu-20270101T085746-2339778`), after atomos-init's write
of `0x11` at every start: the store each stop left held `0x11`, and "set"
there is `0x11` left in it, "cleared" `0x00` written on the host. Every
start read `07 00 00 00 11` in efivarfs: both bits stood after it.

| Start | Request | Time | Resident at it (KiB) |
| --- | --- | --- | --- |
| first | none in the store | 3.148 s before the kernel | 2,419,008 |
| restart 1 | set | 2.987 s from the reset | -- |
| restart 2 | set | 3.262 s from the reset | -- |
| restart 3 | set | 2.866 s from the reset | -- |
| power-on 1 | set | 2.488 s before the kernel | 2,418,776 |
| power-on 2 | cleared | 3.276 s before the kernel | 2,419,352 |
| power-on 3 | set | 2.501 s before the kernel | 2,418,860 |
| power-on 4 | cleared | 3.231 s before the kernel | 2,416,972 |
| power-on 5 | set | 2.424 s before the kernel | 2,419,204 |
| power-on 6 | cleared | 2.280 s before the kernel | 2,419,324 |

With `DisableAutoDetect` set too, OVMF overwrote nothing: QEMU's resident
memory at the kernel stayed near 2.3 GiB of the 8 GiB.

## Reading

- **The resident memory decides it.** A new QEMU's guest memory is the
  host's anonymous memory, untouched until written. A firmware that
  overwrites 8 GiB writes every page before the boot loader, and every
  page is then resident: at least 8,388,608 KiB, against 2,356,056 to
  2,419,224 KiB (2.25 to 2.31 GiB) found with the request set, with it
  cleared, and with no request at all. So OVMF overwrites nothing for the
  request. Which of edk2's drivers keeps the variable in this build, and
  whether one clears `ClearMemory` before the kernel sets it again, was
  not looked into: the kernel's own write makes every start read `01`.
- **The time agrees.** The times are spread by the shared hosts, about a
  second between the fastest and slowest start of one case. There is no
  difference between set and cleared within that spread. The overwrite
  of 8 GiB by the host's memory bandwidth, with the page faults that
  first fill it, would take a second or more.
- **Page faults would have counted.** On a firmware that does overwrite
  under KVM, the cost measured this way would include the host's first
  fault on every page. On a real machine, the cost would be the memory's
  write bandwidth alone. A QEMU figure is not a bound for hardware either
  way.
- **The restarts** took 2.47 to 4.14 s from the reset to the kernel. They
  are timed by a host clock across a reset in place, on a guest whose
  memory is already resident, and they show nothing more about the
  overwrite.
- **What follows for morclear.** Under the brief, "no firmware here
  clears memory" holds for OVMF. The test laptop's firmware is the other
  firmware here, and it is not measured yet. On QEMU, the request costs
  nothing, so clearing it at an orderly stop would save nothing there.
  atomos clears it at no stop, a departure from section 4.1.3 recorded in
  decision 0250 (the coordinator's ruling of 2026-12-31, 20:4x). It
  writes `0x11` at every start, `DisableAutoDetect` set (the ruling of
  21:1x), through atomos-uefi-variables; the runs above were taken before
  that write, the kernel's `0x01` in every start.

## Not measured

- **The overwrite's time on a real machine.** Under decision 0250's
  `0x11`, a firmware that honours the request overwrites memory after
  every reset, an orderly stop's included. This measurement takes that
  cost on OVMF alone, and OVMF overwrites nothing. On the test laptop the
  request is read only: its kernel sets `0x01`, atomos-init `0x11` once
  its image carries the write, and nothing writes it there by hand or by
  a claim. Section 3.3 of the
  specification (informative) also lets a firmware skip the overwrite
  where `DisableAutoDetect` is clear. So the time an overwrite adds to a
  real machine's start is measured nowhere.
- **The test laptop's time.** The coordinator read the laptop's request
  over SSH on 2027-01-01, writing nothing: after its start of 2026-12-31
  11:48, `MemoryOverwriteRequestControl` held `0x01` and
  `MemoryOverwriteRequestControlLock` `0x00`, both under the attributes
  `0x07`. Its firmware keeps the request and leaves it unlocked. The
  hardware harness's claim `memory-overwrite` reads systemd-boot's
  `LoaderTimeInitUSec` and `LoaderTimeExecUSec`, the request and its lock,
  and `MemTotal`, and writes nothing; it is not run on the laptop (the
  coordinator, 2027-01-01 08:2x), so the laptop's firmware time is not
  taken.
- **A restart in place with the request cleared.** Not measured: the
  request's efivarfs file is immutable on the running machine, and its
  one writer, atomos-init, writes `0x11` at the start alone, so nothing
  clears it before a reset in place. The host writes only into the store
  of a stopped machine.
- **The hand-over to systemd-boot on QEMU.** systemd-boot leaves no
  `LoaderTimeInitUSec` there (see "Input").
- **A cleared request on the laptop.** Not measured, and not to be: no
  firmware variable is written on the laptop, and atomos clears the
  request at no stop, so the laptop never starts with it cleared.
