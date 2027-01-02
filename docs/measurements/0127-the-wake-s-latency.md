# 0127 — The wake's latency

**Date:** 2026-12-20
**Question:** The alarm service asks the broker `atomos-wake` to wake a
suspended machine a lead of 30 seconds before an alarm rings or a timer
ends ([decision
0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md)).
How close to the instant asked does the real-time clock wake the machine,
how long does the resume take, and does the service ring on time, with how
much of the lead left?
**Answer:** In QEMU with OVMF and Secure Boot, over seven runs, the
real-time clock woke the machine between 0.38 s before and 0.46 s after
the instant asked for. The resume ended 0.20 to 0.46 s after the wake. The
timer rang 0.09 to 0.14 s after its end, so 29.3 to 30.2 s of the 30 s
lead went unused. The lead holds in QEMU with room to spare. QEMU resumes
far faster than a laptop, so these numbers set no bound for real hardware,
where firmware, devices and the graphics stack can take one to ten seconds.
A run on the test laptop is still owed (below).

## The method

The QEMU acceptance test
`a_desktop_session_s_timer_wakes_the_suspended_machine_at_its_end`
(`crates/atomos-cli/tests/qemu/desktop_session.rs` since 2026-12-22,
`qemu.rs` before), run on its own, one run at a time, on atomos-build3,
[as a QEMU test is run](README.md#running-a-records-commands):

    cargo test --locked -p atomos-cli --features qemu --test qemu -- \
      a_desktop_session_s_timer_wakes_the_suspended_machine_at_its_end --nocapture

The test does the following:

1. It boots a desktop image with one person logged in: a held session,
   which logind lists as `active`.
2. Over the service's D-Bus interface it sets a 90-second timer and starts
   it (`SetTimer`, `StartTimer`). The service asks the broker to wake the
   machine at the timer's end less 30 s.
3. It suspends the guest (`systemctl suspend`) and reads QEMU's own QMP
   events, `SUSPEND` and then `WAKEUP` (R22.55). The host sends no wakeup,
   so only the real-time clock's alarm can wake the guest.
4. The timer must then end: the service's records say it stopped.

Every line the test prints starts with `MEASURED 0127`. The full logs and
the table of raw numbers are kept beside the block's logs, outside the
repository.

What is read, all in seconds:

- **Asked.** The instant named in the broker's journal line ("asks to wake
  the machine at *X* s of the boot clock"). It is turned into the guest's
  wall clock by one reading of both clocks just after the ask.
- **`SUSPEND` and `WAKEUP`.** The time stamps of the QMP events, on the
  host's clock. The guest's wall clock (kvmclock) and the host's clock are
  taken as equal; differences of a few milliseconds are not resolved.
- **Resume done.** The guest's journal line "System returned from sleep
  operation 'suspend'".
- **Ring.** The service's journal line at the timer's end. The test
  session runs no notification server, so the service's "unable to send
  notifications" line marks the moment it rang. The timer's end is the
  instant asked plus 30 s.

## The hardware

- **Host:** atomos-build3, an Azure Spot VM with 64 CPUs (AMD EPYC 9V45),
  kernel 6.12.122+deb13-cloud-amd64, QEMU 10.0.13 (Debian
  1:10.0.13+ds-0+deb13u1), its version read over QMP's `query-version`.
- **Guest:** q35 with KVM, one vCPU and 2048 MiB. OVMF with Secure Boot
  keys enrolled, and S3 enabled (`-global ICH9-LPC.disable_s3=0`). Kernel
  6.12.122+deb13-amd64. ACPI reports S0, S3, S4 and S5, and the kernel
  suspends to "deep", which is S3.

## The results

| Run | `WAKEUP` − asked | Resume done − `WAKEUP` | Broker due − `WAKEUP` | Ring − timer's end | Lead left after the resume |
|---|---|---|---|---|---|
| 3 | +0.197 | +0.208 | +0.200 | +0.098 | 29.595 |
| 4 | −0.278 | +0.456 | +0.449 | +0.135 | 29.821 |
| 5 | +0.462 | +0.205 | +0.192 | +0.092 | 29.333 |
| 6 | −0.376 | +0.206 | +0.370 | +0.092 | 30.170 |
| 7 | −0.367 | +0.201 | +0.368 | +0.089 | 30.166 |
| 8 | −0.329 | +0.205 | +0.322 | +0.090 | 30.124 |
| 9 | +0.266 | +0.205 | +0.196 | +0.093 | 29.529 |

Each run used a slightly different build:

- **Runs 1 and 2** measured nothing. Run 2 found that the hardening
  baseline's `ProtectClock=yes` removes `CAP_WAKE_ALARM` from the bounding
  set, so the broker's timer was refused with `EPERM`. That setting is now
  left out of any service granted that capability.
- **Runs 3 to 8** used the broker from before the review: blocking
  answers, and connections handled before timers in a round.
  - In runs 3 to 5 the service closed its connection when it wanted no
    wake.
  - From run 7 on, the service keeps one connection for as long as it
    runs.
- **Run 9** used the broker with the review's fixes (non-blocking answers,
  timers first, the timer armed before the answer) and the final service.
  The service's second ask, for the timer's end, came in the same resume
  as the old timer's expiry. Both were kept, the case the timer order now
  handles.

## The reading

- **The wake's error is the clock's resolution.** The real-time clock
  woke the guest within half a second of the instant asked, on either
  side. That spread fits the RTC alarm's whole-second resolution: the
  kernel rounds the earliest `alarmtimer` to the clock's second. Nothing
  else woke the guest.
- **The resume costs a fraction of the lead.** In QEMU it took 0.20 to
  0.46 s, and the service rang within 0.14 s of the timer's end. That
  leaves at least 29.3 of the 30 seconds.
- **Waking at the instant itself would ring late.** A lead of zero would
  ring up to half a second late here, and by the length of the resume on
  hardware. The lead is what lets the ring come on time.
- **These numbers do not bound real hardware.** A laptop's firmware and
  devices resume in one to ten seconds, which the 30 s lead covers, but
  that is an estimate until it is measured.

## What is owed

- **A run on the test laptop.** It reads the journal as this test does,
  without QMP: the wake is read from the kernel's `PM: suspend exit`. This
  is stage 3 work, because the laptop is QA's.
- **Re-suspend with the lid closed.** After a resume with the lid still
  closed, logind may suspend again after `HoldoffTimeoutSec=`, by default
  30 s, which is the same length as the lead. QEMU has no lid, so this
  cannot be measured here; Q-540 (e) asks what to do about it.
