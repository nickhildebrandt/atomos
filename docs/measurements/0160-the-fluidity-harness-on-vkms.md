# 0160 -- The fluidity harness on vkms

**Date:** 2026-12-21
**Question:** Does `atomos-frametrace` count a client's missed blanks exactly on a real kernel's trace, with no false drop in a steady flip stream, at 60 and 120 Hz? Do its recorder's tracefs writes work as the kernel takes them? What does the noise of a shared build VM do to its validity rule?
**Answer:** **Yes, on every trace.** Every count matched the lab's own count, made without the harness:

- a steady stream of 179 to 360 frames showed no drop;
- the missed blanks of a stopped client, 5, 11 and 2, were counted exactly;
- each of the program's 44 tracefs calls was taken, and nothing was left behind.

Two of the six 60 Hz runs on the loaded VM were **invalid** by FL-22's p99 ≤ 500 µs, with handlers up to 3.6 ms late. That is the host's noise, not the client's.

---

## Input and hardware

- **Host:** atomos-build7. Azure Spot D64ads_v7, AMD EPYC 9V45, Debian 13, kernel 6.12.122+deb13-cloud-amd64. Gate jobs ran beside the lab, at load average 16 to 28.
- **Guest:** QEMU 10.0.13 with KVM, OVMF, 4 vCPU and 4 GiB, run under `nice -n 19` with `-vga none -display none`, so that vkms was the only KMS device.
  - Debian 13.8 from `debian-13-genericcloud-amd64.qcow2`, checked against its SHA512SUMS, running the generic kernel 6.12.122+deb13-amd64.
  - vkms was built out of tree from `linux-source-6.12` 6.12.122-1 and loaded unsigned with Secure Boot off.
  - `drm.vblankoffdelay=0`.
  - modetest from libdrm 2.4.124: connector 39, CRTC 38, primary plane 32.
- **The modes:** vkms's 1024x768 "60 Hz" mode is 65 MHz over 1344 x 806, which is 16,665,600 ns. The 120.05 Hz CVT mode was added with `video=Virtual-1:1024x768@120`: 139.11 MHz over 1408 x 823, which is 8,329,983 ns.
- **The client:**
  - legacy vsynced page flips: `modetest -M vkms -s 39@38:1024x768 -v`;
  - atomic commits: `-a -P 32@38:1024x768`. These commits block until their flip, carry `ALLOW_MODESET` (0x400), and reuse one framebuffer.
- **A stall** is `kill -STOP`, a sleep, and `kill -CONT` on modetest. The time between STOP and CONT was measured with bash's `$EPOCHREALTIME`.
- **The recording:**
  - The phase 1 traces were made with the recorder's tracefs writes done by shell (`record.sh`, the contract `tracefs::PROBES` and `EVENTS` state).
  - The `e2e-` traces were made by the program itself (`atomos-frametrace start`, `mark`, `stop`), release build, sha256 `7fb52c91a5ae4f294293c98a00cf40154e0e413c353fdbe9eaa259318ccf35b4`.
  - The traces are this crate's fixtures in `crates/atomos-frametrace/tests/fixtures/vkms/`. The tests in `tests/recorded.rs` hold every number below.

## Results

The "lab's count" is the subagent's own analysis script, which ran without the harness.

| Trace | What was done | Lab's count | Harness |
|---|---|---|---|
| steady-60 | flips at every blank, 3 s | 0 missed | 179 new frames, all 1 blank apart; run **invalid**: handlers' p99 833 µs (max 1.40 ms) |
| steady-60-loaded | same, four CPU hogs in the guest | 0 missed | 180 frames at 180 blanks, 0 dropped, valid (p99 30 µs) |
| steady-120 | flips at every blank, 120.05 Hz | 0 missed | 360 frames, all 1 blank apart, valid |
| stall-60 | stopped 101.8 ms, trigger just before the stop | 5 missed | one gap of 6 blanks; dropped 0 inside the animation; first frame 109.4 ms, failing FL-22's two refreshes |
| stall-120 | stopped 101.5 ms | 11 missed | one gap of 12 blanks |
| atomic-stall-60 | atomic, stopped 101.7 ms | 5 missed | the longest flip gap 6 blanks |
| atomic-steady-60 | atomic, blocking | -- | 180 flips; every commit attributed to the flip it waited for (within a refresh); 1 new frame, as one framebuffer was reused |
| e2e-stall-inside-60 | recorded by the program; stopped 51.4 ms, 1 s into the animation | 2 missed | 151 frames at 153 blanks, **2 dropped**: exit 1 gated, 0 recorded |
| e2e-stall-inside-120 | the same at 120 Hz, 26.5 ms | 2 missed | 302 frames at 304 blanks, **2 dropped** |
| idle, e2e-idle | no client | 0 flips | 0 flips; idle exit 0 |
| motion-60 | 20 input marks at 100 to 200 ms | marker to vblank median 22.7 ms | 20 measured, median 22.592 ms; run **invalid**: p99 1.95 ms (max 3.56 ms) |

- **The recorder (e2e).** The program made 44 calls (`start`, `mark`, `stop`), and every one exited 0. After every `stop`:
  - `kprobe_events` was empty and `events/frametrace` was gone;
  - `trace_clock` read `[mono]` and `tracing_on` read 0;
  - the three DRM events were disabled.

  Nothing tracefs was asked was refused, including `+0(%di):x64`, `+0(%si):x32` and the kretprobe's `$retval:s32`.
- **The refresh.** The blanks kept 16,665,600 ns, the mode's actual refresh, to the nanosecond. Held to "60.000 Hz", 16,666,667 ns, the run fails. That is FL-20's rule working as meant.

## Findings that changed the code

1. **A blocking commit returns after its own flip's event.** modetest's atomic commits do this. The prototype's rule, "the sets since the last flip are the next flip's", gave every such commit to the flip after its own. Now a commit is the first flip's after it began. `tests/recorded.rs` holds it: each commit is within a refresh of its flip.
2. **`ALLOW_MODESET` on every commit.** Reading the flag as a mode set failed every atomic run. A mode set is now read from the blanks' timing.
3. **A failed scene was reported as an infrastructure failure.** In a batch with too few valid runs, "too few valid" hid the failed scene. A failed scene now comes first, and exit 75 is kept for noise alone.
4. **`drm_vblank_event_queued` never fired.** It is a vblank wait's alone, not a flip's. The reader uses it only to tell a wait's delivery apart.

## Oddities

- **Lateness on the loaded VM.** The guest's vblank handler lateness was largest when the guest was idle. Waking a halted vCPU on the nested Azure host took up to 3.6 ms. Four CPU hogs in the guest made it smaller: p99 30 µs, max 226 µs. A guest's own load cannot make a run invalid; the host's can. The research's quiet-host figures were p99 50 to 120 µs. Gate jobs at load 16 to 28 beside the lab made two of the six 60 Hz runs of the first phase invalid. FL-22's reservation of the VM for a frame job is needed, not optional.
- **The first flip.** The first flip of each trace has no commit before it, because it was queued before tracing began. It is no new frame, and the harness counts none.
- **Truncated task names.** The kernel cuts the program's task name to `atomos-frametra`, or shows `<...>` once its command-line cache is cold. The harness reads marks by their text, never by their task.
- **Booting the cloud image.** Under SeaBIOS on the nested VM the image reset right after GRUB, in a loop. OVMF booted it.

## The same traces after decision 0225's amendment

The review of the block changed how a run is judged (decision 0225, as
amended the same day), not what the kernel recorded; the traces above are
the tests' fixtures still, judged again:

- **The animation is its duration from the trigger.** The stall-inside
  runs, judged as animations of 2.4 s, are 141 frames at 143 blanks at
  60 Hz and 285 at 287 at 120 Hz: the same **2 dropped** as the lab
  counted. The steady run under load, as one of 2.9 s, is 173 frames at
  173 blanks, none dropped.
- **A plane whose framebuffer never changed is no primary.** modetest's
  atomic run sets one framebuffer at every flip: no new frame is shown,
  where the harness first counted its first flip as one.
- **Motion latency is measured in idle scenes alone** until the cursor's
  position is probed (M22.102): the motion trace, where modetest drew
  213 new frames while the pointer moved, is now its scene's failure, as
  well as invalid by the host's noise.
- The recorder is run as `cargo xtask frametrace start|mark|stop`; the
  program that recorded the `e2e-` traces was the same code under the
  crate's own name.
