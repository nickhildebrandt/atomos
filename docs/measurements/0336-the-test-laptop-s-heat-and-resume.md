# 0336 -- The test laptop's heat and resume, measured again

**Date:** 2026-12-23
**Question:** Why did the hardware harness's `thermal` claim ([decision 0263](../decisions/0263-the-hardware-test-harness.md)) count throttle events on the test laptop at the same 33.8 W that gave none on 2026-12-22 -- the image, the x86-64-v3 build, or the machine -- and where in a resume did the 1.13 and 1.14 s that measurement [0184](0184-the-test-laptop-s-hardware-claims.md) saw go?
**Answer:** **The image and the build did not cause the throttling; the temperature the load started from did, and the claim counted each core's events twice.** The claim's 30 s load ends at the peak of the turbo burst, where the hottest performance core reaches the processor's own regulation point (98 °C) for 0 to 8 ms, or just misses it: **events in all 7 runs that started from a package at 30 °C or more, none in the 4 that started at 27 to 29 °C**. The spin loop is byte for byte the same built for x86-64-v2 and for v3, and v2 throttled as v3 did. The kernel shows a core's count under both of its threads, which the claim summed: one core's 167 events were said as 334. **The slow resume did not come back in 13 traced cycles over two boots** (725 to 762 ms each); their split is the one below, and what grew in the slow cycles is not proven.

---

## Input and hardware

- **Machine:** the test laptop of measurement 0184, an HP EliteBook 650 G10: Intel Core i5-1345U (2 performance and 8 efficient cores, 12 threads), TjMax 100 °C with the firmware's TCC offset of 2, so the processor regulates at 98 °C; PL1 24 W (tau 28 s), PL2 55 W.
- **Image:** the atomos Desktop version 20261223T0819Z, kernel 6.12.122+deb13-amd64; the kernel, the early microcode (revision 0x6134) and the command line but for `kfence.deferrable=1` and `pstore.backend=efi_pstore` the same as in the images of 2026-12-22.
- **The harness:** `atomos-hardware-harness` built from line J (refs/qa/line-j-6bb33c927) twice on a build VM, once with `-C target-cpu=x86-64-v3` and once with `x86-64-v2`, otherwise the release profile; the v2 copy only to compare, since decision 0301 builds everything for v3.
- **Seat:** nobody at the laptop; the keyboard's and the touchpad's interrupt counts were checked before each run, and changed by no more than each resume adds itself.

## Method

- **Thermal:** `cargo xtask hardware run --program <harness> thermal` from the development machine, v3 and v2 in turns, each after at least 300 s idle and once the package read 36 °C or less; a sampler on the laptop beside each run, every 105 ms: the package's and each core's temperature, the cores' frequencies, the package's energy (RAPL) and the thermal-throttle counts. Runs 08 and 10 held the System Monitor with SIGSTOP. Run 12 loaded for 600 s, decision 0263's longest.
- **Disassembly:** `objdump -d` of both builds, the spin loop of `Spinning::begin` read in each.
- **Resume:** a tracefs instance of the measurement's own on the `boot` clock, 16 MiB a CPU, with `power:suspend_resume`, `power:device_pm_callback_start` and `_end`, `power:wakeup_source_activate`, `rtc:rtc_set_alarm`, `rtc:rtc_timer_fired`, `irq:irq_handler_entry` and `drm:drm_vblank_event` enabled, and the wall clock marked before and after (`REALTIME <seconds>.<nanoseconds>` written to `trace_marker`); `suspend` (three cycles a run) and `lid` asked through `cargo xtask hardware run` between the marks.

## Results

### Thermal, the 30 s load

| Run | Build | Package at the start (°C) | Load (s) | Power (W) | Package at the end (°C) | Package throttle events | Throttle time (ms) |
|---|---|---|---|---|---|---|---|
| 01 | v3 | 31 | 30.3 | 33.77 | 96 | 31 | -- |
| 02 | v2 | 31 | 30.2 | 34.01 | 98 | 66 | -- |
| 03 | v3 | 31 | 30.2 | 33.91 | 95 | 13 | -- |
| 04 | v2 | 30 | 30.2 | 34.02 | 95 | 3 | 4 |
| 05 | v3 | 30 | 30.3 | 33.85 | 96 | 1 | 0 |
| 06 | v2 | 30 | 30.3 | 33.96 | 95 | 8 | 8 |
| 07 | v3 | 27 | 30.2 | 33.52 | 93 | 0 | 0 |
| 08 | v3, System Monitor held | 29 | 30.3 | 33.66 | 94 | 0 | 0 |
| 09 | v3 | 29 | 30.2 | 34.02 | 94 | 0 | 0 |
| 10 | v3, System Monitor held | 29 | 30.2 | 33.75 | 94 | 0 | 0 |
| 11 | v3 | 30 | 30.3 | 33.97 | 95 | 12 | 32 |

The sampler recorded the throttle time only from run 04 on. The chassis sensors stood at 23 to 24 °C (SEN1) and 24 to 26 °C (SEN2) for the runs that throttled, 21 to 23 and 23 to 25 °C for those that did not. The cores ran flat at the all-core turbo ratios, 3.8 GHz on the performance and 2.6 GHz on the efficient cores, at 33 to 35 W -- between PL1 and PL2, so no power limit held them -- while the package still heated by 1 to 1.5 K a second as the load ended. The events came in the load's last 1 to 2 s, all on processors 0 and 1, the threads of one performance core, each about 2 ms long. The harness's round 3 on this laptop, its chassis at 25 to 26 °C after other claims, threw 101 to 167 events a run; the claim said its 167 as 334 core events.

### Thermal, 600 s (run 12)

From a package at 29 °C: all 29 events (52 ms) fell 25 to 28 s into the load, at the end of the PL2 window at about 35 W; PL1 then held the package at 24.0 W, 3.1 and 2.3 GHz, 83 to 90 °C, with **no event in the remaining ~560 s**. The ACPI zone `acpitz` reached 88 °C against its trip at 100 °C.

### Disassembly

The spin loop is the same four instructions in both builds, `incq (%rsp); movzbl 0x10(%rdi),%ecx; test %cl,%cl; je` back, then `mov (%rsp),%rax; ret`; the v2 binary holds no VEX instruction, the v3 binary 4,682, none of them in the loop.

### Resume

| Run | Cycles (ms, the wall clock's resume) |
|---|---|
| 11:03, cold | 733, 725, 738 |
| 11:09, right after a thermal load | 729, 762, 728 |
| 11:44, the first suspend after a reboot | 728, 729, 731 |
| 11:48, the lid | 730 |

In every cycle the kernel's timekeeping ran again within the alarm's second (the platform's wake about 0 ms); the devices' noirq resume took 304 to 332 ms, the early resume 5 to 7, the devices' resume 388 to 392 (e1000e's alone 388 to 391), the thaw 1 to 6, and the harness about 20 ms more. The first blank DRM delivered after the thaw came 15 to 26 ms after it in the first boot and 104 to 839 ms after it in the second.

The lid's cycle is kept whole: its trace, as recorded, is [`crates/atomos-hardware-harness/tests/fixtures/resume/lid-capture.txt`](../../crates/atomos-hardware-harness/tests/fixtures/resume/lid-capture.txt), the harness's alarm 1798022883 s and its resume 731,739 µs after it. The harness's own split of it (`tests/resume.rs`, from the fixture `lid.trace` that `make-fixtures.py` makes of the capture) is wake -0.2 ms, platform resume 5.8, noirq 305.2, early 24.4, devices 390.4, complete 1.5, thaw 2.6 and the program 1.8 ms. The wake is below zero by the wall clock's own error: the two marks moved by -24 µs against the boot clock, and the alarm's tick is known to within 2 ms (measurement 0184).

Measurement 0184 found the devices' resume the same in slow and fast cycles, so the slow cycles' 350 to 400 ms more lay before `dpm_resume_noirq`: in the platform's or the firmware's wake, or in the exit from the low-power idle state, which took 5 ms here. Both slow rounds came out of a boot after the boot counting's trial and fallback, which was not repeated (it writes the ESP): a candidate, not a cause.

## Conclusion

- `thermal`'s count must be taken once per physical core and per package, with the time throttled beside it, and its record must keep the temperatures and the fans it started from: without them a red cannot be told from the chassis's warmth (decision 0263, amended 2026-12-24).
- The x86-64 level is not a cause, and the load's instruction mix is pinned by a test, so that it stays so.
- Over 30 s the claim judges the turbo burst at its peak, where regulation by temperature is the processor's normal operation; whether it should judge the state past PL1 instead is the owner's to decide.
- A resume's phases cannot be found after the fact: `suspend` and `lid` record and split each resume themselves, so that the next slow one says which phase grew.
