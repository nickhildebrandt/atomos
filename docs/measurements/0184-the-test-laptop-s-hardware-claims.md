# 0184 -- The test laptop's hardware claims, first measured

**Date:** 2026-12-22
**Question:** What does the test laptop answer to each claim of the hardware test harness ([decision 0263](../decisions/0263-the-hardware-test-harness.md)), and which bounds can each claim hold it to?
**Answer:** **Sleep, the lid, heat, the GPU, the camera, the sound card and the rollback through the laptop's own boot counting hold. The input latencies and the shell's two keyboard animations fail the desktop's own rules, and since the rollback's boot the first resume of each suspend run misses its bound.**

- **The pointer and the touchpad miss FL-8 decisively.** Judged in an idle scene after the review's fixes, the pointer's input to latch is p95 20.20 ms and the touchpad's 19.85 ms, against a budget of 17.66 ms (a refresh and a millisecond). The 95 % intervals' lower ends, 18.96 and 19.40 ms, are above the budget too, so both claims **fail**. The cursor is drawn into the frame, not shown on the cursor plane (R22.28).
- **The overview and the window switcher drop frames on the laptop's panel.** Ten runs of each, judged by the fluidity harness with dropped frames gated: after the review, the overview dropped 17 frames in 5 of 10 runs, the switcher 12 in 6 of 10, so both claims **fail** on the current image (develop's shell, before shellpolish; its switcher draws no popup, so what was measured there is the focus change, not the fade). The run that must pass before M22 is "Feature done" is the one on an image with shellpolish.
- **The idle desktop was not always idle.** In the first round it latched a new frame about every 600 ms with nobody at it (against R22.29), which left both latency claims `unmet` by decision 0225's idle rule. After the reboot and the session's restarts, with the same three apps open, the idle baseline drew no frame at all. The redraw's source is not proven.

Power at idle is recorded with no bound yet; SP-20's bound is GNOME 48's figure, not yet frozen. Wi-Fi is `unmet`: no network is configured on the laptop.

---

## Input and hardware

- **Machine:** the test laptop, an HP EliteBook 650 15.6 inch G10.
  - Processor: Intel Core i5-1345U (Raptor Lake-U, 2 performance and 8 efficient cores, 12 threads), 31 GiB.
  - GPU: Intel Xe, device a7a1, i915 with GuC submission; panel eDP 1920x1080 at 60 Hz (a refresh of 16.6559 ms measured).
  - Camera: **a UVC camera** "HP HD Camera" with an "HP IR Camera" function, USB 0408:534c, on uvcvideo. It is not the IPU6 camera the brief assumed.
  - Sound: SOF, `sof-hda-dsp`. Wi-Fi: iwlwifi, `wlp0s20f3`, down.
  - Battery: BAT0 at 99 %, 198 cycles, "Not charging" on mains power. Its firmware offers no forced discharge (no `charge_behaviour`).
- **Image:** the atomos Desktop built from 42a1ed040, installed beside the runner on the USB SSD (`atomos_20261222T0304Z.efi`, verity root hash `5ad981945bf3…`), kernel 6.12.122+deb13-amd64, `lockdown=integrity`.
  - The GPU hand fix (the runtime drop-in `50-render-node.conf`) was active throughout.
- **The harness:** `atomos-hardware-harness`, release build from this block's tree on atomos-build12, copied by `cargo xtask hardware run` into `/run/atomos-hardware-harness/` and started as a transient root unit.

## Method

Each claim ran once through the controller from the development machine, with `flock` held so that no two claims ran at once. The forks of the block ran each claim earlier while writing it; their runs are the second column where they differ. Every record was also read back from the laptop's journal (`MESSAGE_ID=7d7c86db3e4546c5a5ce95cbb7efa89f`).

- **Sleep** is timed by the wall clock alone (R22.55):
  - the harness finds the RTC's second tick by polling it every millisecond and arms the alarm on an absolute second; the tick is known to within half the gap between the polls on either side of it, at most 1.92 ms on the laptop, whose 1 ms polls come back after up to 3.8 ms -- so a resume is measured to within about 2 ms (`alarm-uncertainty-max`);
  - the resume is the time from the alarm's instant until the write to `/sys/power/state` returns;
  - the deepest-state share is the kernel's `last_hw_sleep` over the time asleep.
- **Latency** uses the fluidity harness's recorder and judgement (decision 0225):
  - 100 uinput motions, each marked in the kernel's trace just before it is written;
  - each motion 50 ms plus a random phase of up to a refresh after the one before;
  - an idle baseline of 2 s first.

## Results

| Claim | Verdict | Numbers | Earlier runs (the forks) |
| --- | --- | --- | --- |
| `suspend`, 3 x 60 s | held | resume 754, 764, 751 ms (p50 755, max 764); deepest state 982, 966, 966 ‰; awake in each sleep at most 2.0 s; the compositor the same process before and after | 3 x 60 s: 745 to 782 ms, 966 to 981 ‰; 3 x 15 s: 874 to 930 ‰ |
| `lid`, 20 s | held (twice more after the review: closed at once, and closed inside logind's 30 s hold-off after the first resume, when logind slept 28.1 s later and the alarm, now armed past the hold-off, still woke it: 729 and 734 ms) | logind took the virtual lid (`/dev/input/event18`), slept on "Lid closed", the RTC woke it; resume 753 ms, deepest state 947 ‰; the lock not asked (M22.11) | the same |
| `power`, 60 s idle | recorded | package 727 mW; 195 interrupts a second; the battery not measured (mains) | 708 mW, 200 a second |
| `thermal`, 30 s all-core load | held | package 33.7 W; hottest TCPU 91.05 °C against its trip at 110.05 °C (least margin 19 K); 0 core and 0 package throttles | 92.05 °C, 18 K |
| `gpu` | held | the compositor's i915 client's render engine ran 72.7 ms more over 60 motions; the compositor holds `/dev/dri/card0`, no render node | 76.2 and 140.7 ms |
| `pointer-latency`, after the review | **failed** | idle baseline 0 frames; 100 of 100 answered by 100 new frames; p50 11.51 ms, p95 20.20 ms (lower end 18.96), p99 20.67, max 20.90; budget 17.65 ms | -- |
| `touchpad-latency`, after the review | **failed** | idle baseline 0 frames; 100 of 100 answered; p50 12.01 ms, p95 19.85 ms (lower end 19.40), p99 20.50, max 20.61; budget 17.66 ms | -- |
| `pointer-latency`, first round | unmet (idle rule) | 100 of 100 answered; p50 14.33 ms, p95 21.81 ms (interval 20.48 to 28.46), p99 27.89, max 28.46; budget 17.66 ms; handler lateness p99 83 µs | p95 21.87 and 20.71 ms |
| `touchpad-latency`, first round | unmet (idle rule) | 100 of 100 answered; p50 14.65 ms, p95 33.86 ms (interval 20.38 to 59.44), max 59.44 | p95 29.66 and 19.90 ms; one run with ~573 ms (see below) |
| `overview`, 10 runs, after the review | **failed** | 10 of 10 runs valid; 17 frames dropped, 5 runs with a drop (1, 2, 3, 4 and 7); first frame p95 19.73 ms against 33.31 ms; slack median 3.97 ms; the run with 7 drops latched at half rate (median slack 19.7 ms) | the first run below |
| `window-switcher`, 10 runs, after the review | **failed** | 10 of 10 runs valid -- the recorder now starts before Tab, so its start no longer lengthens Alt's hold; 12 frames dropped, 6 runs with a drop; first frame p95 20.43 ms; slack median 4.21 ms; the runs with drops latched one refresh late (median slack 12.6 to 17.7 ms) | the first run below |
| `overview`, 10 runs, first | **failed** | refresh 16.655 ms; 10 of 10 runs valid; 33 frames dropped, 8 runs with a drop; frames a run 8, 15, 14, 14, 13, 12, 9, 13, 8, 8 over 14 to 15 blanks; first frame p95 18.60 ms against two refreshes (33.31 ms); slack median 4.24 ms; the runs with 7 drops latched at half rate, median slack 18 to 19.5 ms | -- |
| `window-switcher`, 10 runs, first | **failed** | 8 of 10 runs valid (2 spanned 4 of the 5 blanks FL-21 needs); 6 frames dropped, 4 runs with a drop; first frame p95 19.40 ms; slack median 4.06 ms; on develop's shell the switch raises the window at once, so the frames are the focus change's, not the 100 ms fade | -- |
| `camera` | held | 2 capture nodes of 4, uvcvideo, 0408:534c | the same |
| `sound` | held | card 0 `sof-hda-dsp`: 5 playback and 3 capture devices | the same |
| `wifi` | unmet | no wireless interface under `wpa_supplicant` (asked first over its control socket, which the project had already found to answer no outside client -- `atomos-config`'s network claims ask over D-Bus -- and so moved to D-Bus by the review) | the same |
| `gpu` without the hand fix (the breaker) | **failed** | the drop-in taken away and the session restarted: the render engine ran 0 ns over 60 motions, "the frames are drawn in software"; put back at once, then held again (112.1 ms) | -- |
| `reboot` | **failed** | back in about 90 s on the same image (root hash `5ad98194…`, a new boot id), but with **another host key**: ED25519 `SHA256:GrkXv1yp…` before, `SHA256:0ZDr4TDu…` after; the run refused the changed key, so it restored nothing | -- |
| `rollback` (`reboot --rollback`, the review's fix round) | **held** | the trial armed on the USB disk's own ESP (`sda1`, the root's disk; the internal NVMe's ESP refused by construction), Secure Boot off; the reason logged; the laptop answered SSH 2 min 24 s after the run began (the trial's start, atomos-init's minute, the image's own start; firmware 15.4 s each time). The controller then refused the changed host key (the image's known defect, the `reboot` row above), so the trial was judged by `run rollback`: `atomos-rollback-trial+0-1.conf` -- started once, counted off -- and the laptop on `atomos_20261222t0304z.efi`, uncounted; the entry taken away. The GPU hand fix put back by hand. Run again at 11:54, whose guards also ask the mount's device numbers and the boot loader's own order (`LoaderEntries` first the running UKI, no default named), and at 12:06 with the final program, which also asks the firmware's next boot (`BootCurrent` Boot0003 leads `BootOrder`, no `BootNext`) and that udev knows one partition by the ESP's PARTUUID: each armed, back after 2 min 25 s, the same host-key refusal, and `run rollback` **held** (`+0-1`, back on the running UKI, the entry taken away) | -- |
| `suspend`, after the rollback's boot | **failed** | three runs: the first cycle of each resumed in 1099, 1068 and 1064 ms, the later ones in 747 to 776 ms; the deepest state 940 to 981 per mille. With the kernel's `pm_print_times` on for one run, both cycles spent the same 737 ms from the first device's resume to "suspend exit" (e1000e 387 ms, i915 267 ms, a PCIe port 305 ms), so the first cycle's 310 ms more lie outside the kernel's device resume -- in the platform's wake or after the thaw -- not proven which | 744 to 782 ms on the morning's boot |
| `pointer-latency`, the final program | **failed** | p95 20.07 ms against 17.66 ms, as before | -- |
| `power`, the final program | recorded | package 647 mW, 249 interrupts a second | 727 mW |

### The bounds, and what they rest on

- **Resume at most 1000 ms** (R22.48's 1.0 s on the laptop). The laptop resumes in 745 to 782 ms, about 250 ms under it.
- **The deepest state at least 900 ‰ of each sleep, over 60 s sleeps.** The share grows with the sleep: each sleep spends 1 to 2 s awake before it reaches S0ix, partly the kernel's "Filesystems sync" (0.87 s from the second cycle on, 0.007 s on the first). At 15 s that is 874 to 930 ‰ and fails at random; at 60 s, 966 to 982 ‰. So the default sleep is 60 s, and `awake-in-sleep-max`, which does not depend on the sleep's length, is recorded beside it.
- **Heat: each zone at least 5 K under its lowest hot or critical trip, and no thermal throttle.** 5 K is the gap the firmware leaves between TCPU's last active trip and its critical one. Placeholder trips of -274 °C are not trips.
- **Latency: FL-8's budget** at the 95th percentile, decided by the 95 % interval (decision 0225).

## Findings beyond the claims

- **The first resume of each suspend run is ~310 ms slower since the rollback's boot**, and fails the 1000 ms bound; the kernel's device resume is the same in both cycles (737 ms), so the time is spent before the kernel resumes or after it thaws. The morning's boot showed nothing of it. Not proven; the next measure is the platform's wake (`last_hw_sleep` and the S0ix residency counters around the first cycle).
- **The rollback leaves the ESP as it was found**, but for an empty `loader/entries`, which arming makes where there was none; it was taken away by hand here, and the trial's judgement does not take it, as it cannot know whether the directory was there before.

- **The laptop's host key does not survive a reboot.** Its image is built from 42a1ed040, which predates the host key sealed to the TPM (7d6bda84c, hostkeystable); its `sshd-keygen.service` says so itself ("Make this machine's SSH host key, which lasts until it stops") and ran at 06:52:52 on the new boot. The claim failed as it should: it is the defect the hostkeystable block fixed, and it holds once the laptop runs an image after 7d6bda84c. The change being explained by the image's commit, the coordinator accepted the new key in its `known_hosts` and put the GPU hand fix back by hand (the controller restores nothing over a key it refuses).

- **The idle redraw.** A trace of the idle desktop shows one new frame on the primary plane every 36 vblanks, about 600 ms, from no input. In 6 s the apps' threads barely wake (Text Editor 6 wakeups, Calculator 0, Clocks 1, compositor 20), so the source is the compositor's own frame or a client's frame callback, not proven yet: a caret's blink that never stops (the Text Editor's window) is the likeliest. It costs power at idle (SP-11, R22.29) and makes every motion latency unjudgeable by decision 0225's rule.
- **The overview's half-rate runs.** The overview's runs that dropped 7 frames latched one refresh late throughout, the slack of a frame near a whole refresh: every frame there redraws the whole output (D-36), and a redraw that does not finish inside a refresh fits what was seen. It is not proven; damage tracking (D-36's open half) is where the claim should be asked again.
- **The keyboard is a keyboard only with codes 1 to 31.** udev marks an input device `ID_INPUT_KEYBOARD`, and libinput takes it as one, only where its key bitmap holds the first 31 codes; the harness's virtual keyboard carries them, without key repeat.
- **The composited cursor** costs the pointer most of a refresh: p50 14.3 ms is a whole frame's composition after the motion is read (R22.28, M22.9's cursor plane).
- **The first round's touchpad numbers were the harness's fault.** Its warm-up ended where the first measured step began, so that step sent nothing and its mark was answered by the next motion's flip, at least 50 ms later: the first round's touchpad maximum, 59.44 ms, is that. Its finger also swung 4 mm either side of the centre, which drew a frame of its own beside each motion's. The review found the first; each step now goes to a new position, out and back, and the warm-up is outside the recording.
- **One touchpad run answered at about 573 ms p95**: its motions made no commit and the answers were the 600 ms redraw. It came right after an identical virtual touchpad was destroyed and made again. The record said it itself ("about 44 of the 99 answers may be its frames"). Not reproduced; libinput's handling of a re-made touchpad is the guess, not proven.
- **The GPU fix renders through the card node.** With the hand fix, the compositor holds only `card0`, and Mesa draws on i915 through it. The product fix's render node is not what the laptop runs yet.
- **Every resume logs `nvme nvme0: D3 entry latency set to 10 seconds`** for the internal NVMe, which the harness never touches.
- **chronyd says a forward time jump after each resume**, as it should.
- **The lid's first alarm could strand the laptop.** logind ignores a lid for its 30 s hold-off after a boot or a resume and sleeps the moment it ends. Armed only 20 s ahead, the alarm of a lid closed soon after a resume fired before logind slept, and nothing would have woken the machine. The review found it; the alarm is now armed past the hold-off, and the second lid run above, closed inside it, proves the case.
- **The kernel counts a sleep only after it thaws the processes**, so the harness's first look after a resume can still see the old count; the lid's sleep is placed by the wall clock's widest gap between two looks instead.
- **A controller defect, found by the first full run.** `cargo xtask hardware` first carried a claim's record over the one SSH session it started the claim in. Three 60 s sleeps with 4 s awake between them never answer SSH's keepalives, so the controller gave up (exit 75) while the claim ran on and held. Every claim now runs detached and is polled over new connections (decision 0263).
