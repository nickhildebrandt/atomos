# 0208 -- The desktop's time to serve: what a person waits from the kernel's start

**Date:** 2026-12-22
**Question:** The desktop's QEMU test held "the compositor serves on the
screen within 30 s of the kernel's start" (`SERVED_WITHIN`), a bound drawn
from one sample (7.1 s on atomos-build5, 2026-12-21) times four, on build
VMs it shares with other gates. The architecture review of 2026-12-22
(archreview-r17, R17-2) read 121 times of that day's runs -- median 10.4 s,
90th percentile 21.2 s, most 41.8 s, four at or above 30 s -- and two of
QA's effect runs were red on the bound alone. CONTRIBUTING.md §5d rule 45
makes what a person waits a measurement on a quiet machine, never a gate.
How long does a person wait for the desktop on the test's machine, started
the first time and again, with what spread, and how much of the bound's
reds was the machine's own time and how much the host's?
**Answer:** **The machine's own time is about 8 s; what lies above it was,
likely, the host's: not proven, since no run read the host's compaction
stalls per boot, and the line between a quiet and a loaded host was drawn
from the first run's own boots.**
- **On a quiet host** -- its processors wanted less than 5 % of the ten
  seconds before the time is read -- the compositor serves **7.77 s**
  after the kernel's start at the median when the machine is started the
  first time (95 % between 7.49 and 7.93 s; 90th percentile 8.93 s; 62
  boots), and **8.04 s** when it is started again (7.88 to 8.36 s; 90th
  percentile 9.82 s; 59 boots).
- **On a loaded host** the same machine takes 11.7 to 12.1 s at the median
  and up to 22.76 s. Over all 210 boots the time rises with the host's
  processor pressure, Spearman's rho **0.83**. The gate's 121 times of the
  same day -- taken beside twenty image builds and other gates -- are this
  loaded distribution and beyond: the 30 s bound measured the host.
- **Started again, it is slower** by 0.26, 0.46 and 0.80 s at the median of
  the boots paired on a quiet host in the three runs (again slower in 41 of
  51 pairs). Only the boots started again show, as their slowest stretch,
  `systemd-creds` failing a TPM policy session with `0x128`,
  `TPM_RC_PCR_CHANGED`, and retrying (33 of 105; never a first start).
- **No wall-clock bound on this time can be a gate** (R22.7: a budget's
  noise model): even on a quiet host the slowest boots took 14 to 16 s,
  each slowed in the guest kernel's memory setup, its first seconds, which
  in the run that read it coincided with the host's memory pressure.

All three runs build the desktop test's image once and start 35 machines
from copies of its disk, each twice. The quiet figures stand in for a build
VM reserved for the run: none could be reserved by a lane on 2026-12-22,
and other lanes' gates came and went on both VMs during each run. Left: a
reserved run -- one run of the committed test, 36 machines, on a build VM
reserved for it, which takes this record's figures again without the
other lanes' load.

The line between a quiet and a loaded host, processors wanted less than
5 % of the last 10 s, was drawn from the first run's boots, the run it is
then applied to: there, every quiet boot took 6.97 to 9.15 s and every
loaded one 7.98 to 17.62 s. Taken from run 1 and applied unchanged to
runs 2 and 3, which it was not drawn from, it still parts them: a quiet
boot was faster than a loaded one in 88 and 96 % of the pairs of run 2
(first start and again) and in 100 and 99.7 % of run 3's; the quiet boots
of runs 2 and 3 alone have their median at 7.91 s started the first time
(39 boots) and 8.12 s again (38), against 7.50 and 7.90 s in run 1. It
does not screen everything: 13 of the 77 quiet boots of runs 2 and 3 took
longer than run 1's slowest quiet one, 4 of them through the memory
stretch of section 3, which processor pressure does not see, and the
others at 0.3 to 4.6 % in run 2's loaded middle. The medians hardly move
with the line: at 2 % the quiet boots of runs 2 and 3 have theirs at 7.79
and 7.99 s, at 10 % at 7.92 and 8.36 s.

## 1. What was measured

The ignored test `the_desktop_s_time_from_the_kernel_s_start_to_the_compositor_serving`
(`crates/atomos-cli/tests/qemu/desktop_session.rs`) measures what the desktop test
(`a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`)
waits for. It builds the same image: the bounded fixture with `ada`'s
desktop session and `socat`, built with the atomos Manual and the atomos
Desktop beside the release programs. It starts the same machine
(`acceptance::desktop::a_desktop_started`):
- KVM, 2 processors and 3 GiB;
- a VGA screen of 1280 by 800 and an HDA sound card;
- Secure Boot on Debian's OVMF 2025.02-8+deb13u1, with the project's db
  key enrolled;
- `swtpm` 0.7.1;
- one virtio card on QEMU's user network.

For each of the machines, its own directory gets a copy of the disk not yet
started from. The machine is started the first time, as the desktop test
starts it, powered off by its power button once the compositor serves, and
started again with its disk and TPM as the first start left them. The
firmware's variables are made anew at every start, as for every test
machine. Each start's time is the kernel's stamp on the compositor's line
"serving wayland-1 on DISPLAY-1" on the console
(`atomos_testkit::timed::reached`), so when the test looks, and how loaded
the host is while it looks, are no part of the time.

With each time the test says two more things:
- the boot's slowest stretch: the longest silence of its console by then,
  with the lines around it;
- the load it met (`atomos_testkit::contention::Contention`): the host's
  pressure stall information for processors and disks, `some`, over the
  last 10 and 60 s, and from the third run on, for memory too.

At the end of a run it says each kind's spread: of every boot, and of the
boots on a quiet host, whose processors were wanted less than 5 % of the
last 10 s (`QUIET_PRESSURE`). The spread is given in the nearest rank's
order statistics with their distribution-free 95 % intervals
(`atomos_frametrace::statistics`). An interval side the sample is too
small for is written `-`. A 90th percentile needs 36 values for an upper
bound, since 1 - 0.9^35 = 0.97497 falls short of 97.5 %. The runs started
35 machines each, which is one too few; the test now starts 36, and the
upper bounds below come from the runs taken together.

| | Run 1 | Run 2 | Run 3 |
| --- | --- | --- | --- |
| VM | atomos-build3 | atomos-build2 | atomos-build3 |
| Time (CET) | 21:50-22:15 | 22:22-22:47 | 22:52-23:13 |
| Test's time | 1326 s | 1371 s | 1441 s |
| Memory pressure | not read | not read | read |

Both VMs are the same: Standard_D64ads_v7 (64 vCPU, AMD EPYC 9V45, 251 GiB),
kernel 6.12.122+deb13-cloud-amd64, QEMU 10.0.13 (Debian
1:10.0.13+ds-0+deb13u1). Transparent huge pages are `always`, and their
defragmentation `madvise`. The tree was QA's joint top e596247da with this
block's change, uncommitted. The command line, through the lane's tool,
which builds the release programs, the Manual and the Desktop as the effect
stage does:

```sh
VM_HOST=atomos-build3 vm-qemu.sh <worktree> -- -p atomos-cli --features qemu \
    --test qemu -- --ignored --nocapture --exact \
    desktop_session::the_desktop_s_time_from_the_kernel_s_start_to_the_compositor_serving
```

## 2. The spread

Times in seconds from the kernel's start, each median and 90th percentile
with its 95 % interval:

| Run | Started | Host | n | Least (s) | Median (s), 95 % | 90th percentile (s), 95 % | Most (s) |
| --- | --- | --- | ---: | ---: | --- | --- | ---: |
| run1 | first | any | 35 | 6.97 | 7.93 (7.50 to 9.04) | 13.81 (10.89 to -) | 14.97 |
| run1 | first | quiet: processors < 5 % | 23 | 6.97 | 7.50 (7.43 to 7.93) | 8.48 (7.93 to -) | 9.04 |
| run1 | first | loaded: processors >= 5 % | 12 | 7.98 | 12.01 (10.00 to 14.02) | 14.71 (12.84 to -) | 14.97 |
| run1 | again | any | 35 | 7.35 | 8.45 (8.04 to 10.03) | 13.60 (11.57 to -) | 17.62 |
| run1 | again | quiet: processors < 5 % | 21 | 7.35 | 7.90 (7.69 to 8.36) | 8.65 (8.36 to -) | 9.15 |
| run1 | again | loaded: processors >= 5 % | 14 | 9.40 | 11.57 (10.03 to 14.48) | 15.20 (13.20 to -) | 17.62 |
| run2 | first | any | 35 | 7.03 | 8.54 (7.94 to 10.26) | 12.15 (11.37 to -) | 15.74 |
| run2 | first | quiet: processors < 5 % | 24 | 7.03 | 7.94 (7.79 to 8.61) | 11.01 (8.61 to -) | 15.74 |
| run2 | first | loaded: processors >= 5 % | 11 | 8.54 | 11.37 (10.00 to 13.18) | 13.18 (11.83 to -) | 15.23 |
| run2 | again | any | 35 | 7.42 | 9.54 (8.38 to 10.67) | 12.91 (11.88 to -) | 14.07 |
| run2 | again | quiet: processors < 5 % | 24 | 7.42 | 8.38 (8.04 to 9.54) | 9.96 (9.54 to -) | 14.07 |
| run2 | again | loaded: processors >= 5 % | 11 | 10.67 | 12.15 (10.72 to 13.38) | 13.38 (12.89 to -) | 13.42 |
| run3 | first | any | 35 | 6.80 | 9.87 (8.16 to 10.79) | 12.80 (12.17 to -) | 22.76 |
| run3 | first | quiet: processors < 5 % | 15 | 6.80 | 7.10 (6.87 to 8.16) | 8.43 (7.90 to -) | 8.71 |
| run3 | first | loaded: processors >= 5 % | 20 | 9.35 | 11.03 (9.93 to 12.46) | 13.05 (12.46 to -) | 22.76 |
| run3 | again | any | 35 | 7.34 | 10.75 (8.79 to 12.14) | 14.01 (13.07 to -) | 15.19 |
| run3 | again | quiet: processors < 5 % | 14 | 7.34 | 7.77 (7.61 to 8.79) | 9.22 (7.91 to -) | 10.08 |
| run3 | again | loaded: processors >= 5 % | 21 | 9.73 | 12.50 (10.84 to 13.80) | 14.07 (13.80 to -) | 15.19 |
| together | first | any | 105 | 6.80 | 8.48 (7.98 to 9.89) | 12.84 (12.10 to 14.71) | 22.76 |
| together | first | quiet: processors < 5 % | 62 | 6.80 | 7.77 (7.49 to 7.93) | 8.93 (8.45 to 12.15) | 15.74 |
| together | first | loaded: processors >= 5 % | 43 | 7.98 | 11.73 (10.44 to 12.17) | 14.02 (13.05 to 22.76) | 22.76 |
| together | again | any | 105 | 7.34 | 9.42 (8.45 to 10.29) | 13.60 (12.91 to 14.48) | 17.62 |
| together | again | quiet: processors < 5 % | 59 | 7.34 | 8.04 (7.88 to 8.36) | 9.82 (8.74 to 10.08) | 14.07 |
| together | again | loaded: processors >= 5 % | 46 | 9.40 | 12.14 (11.32 to 12.98) | 14.48 (13.60 to 17.62) | 17.62 |

The quiet boots of the three runs agree: their medians lie between 7.10 and
7.94 s started the first time, and between 7.77 and 8.38 s started again.
The loaded ones do not, since each run met other loads. Run 3 met the most:
its host's processors were wanted 40 to 84 % of the time through its middle,
and only 29 of its 70 boots were on a quiet host.

## 3. What the slowest stretches say

- **The host's processors.** Over the 210 boots, the time and the host's
  processor pressure in the ten seconds before it have Spearman's rho of
  0.83 (run 1: 0.86; run 2: 0.73). The stretches of a loaded boot are
  spread over the whole boot, each a little longer: every step waits for
  a processor.
- **The guest kernel's memory setup.** 18 boots had their slowest stretch
  in the kernel's first two seconds. In 15 it ran from "software IO TLB:
  area num 2" to "SLUB: HWalign=64", and in 2 to "node 0 deferred pages
  initialised": the kernel taking its memory over. The image boots with
  `init_on_free=1` (the claim `hardening:kernel/init_on_free`), so the
  kernel clears every page of its 3 GiB as it frees them to its allocator
  at this point. That is the guest's first touch of its memory, and the
  host must give it pages; it is the stretch CONTRIBUTING.md §10 names
  from the run weights' proof (11.6 s of a 34.2 s boot beside twenty
  image builds). Six of these stretches took 3.0 to 9.4 s. They also gave
  the two slowest boots on a quiet host, both in run 2: 15.74 s and
  14.07 s.
  Run 3 read the host's memory pressure. Of its 8 boots that met any
  memory pressure, 4 had this stretch as their slowest (9.35 s of 22.76 s
  in the worst, at 1.14 % memory pressure); of its 62 that met none, 1 did
  (1.25 s). Between the runs (22:45), the two hosts had 14 and 30 GiB
  free beside 206 and 193 GiB of page cache, with transparent huge pages
  `always`. QEMU asks for huge pages for the guest's memory, so a fault may
  wait while the host compacts memory. That the host's memory, and not its
  processors, slowed the clearing on a quiet host is likely, not proven:
  no run read the host's compaction stalls per boot.
- **The TPM on a second start.** 33 of the 105 boots started again, and
  none started the first time, had as their slowest stretch's first line
  `systemd-creds[...]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)`.
  0x128 is `TPM_RC_PCR_CHANGED`: a PCR was extended while the policy
  session was built, and systemd's unseal tries again on it. The boot goes
  on, and the units that need the credential finish
  (`atomos-ssh-host-key-open.service`, "Open this machine's SSH host key,
  which its TPM keeps"), so the unseal succeeds in the end. This is the likely
  share of the second start's 0.3 to 0.8 s: the first start seals, the
  second unseals, and only an unseal builds the policy session that
  fails. Not proven either, since the console of a boot that does not
  stretch there is not kept.
- **The linker's and the journal's caches.** In 40 boots, 31 of them first
  starts, the slowest stretch began or ended at `ldconfig.service`
  ("Rebuild Dynamic Linker Cache") or
  `systemd-journal-catalog-update.service` finishing, about 0.5 s each. Both run before `sysinit.target`, so every unit after
  them waits. `crates/atomos-engine/src/tooling.rs` says why ldconfig runs
  at every boot: the image's writable `/etc` starts without the stamp that
  would keep it from running.

## 4. Conclusions

- The desktop test waits for the compositor only within `Timeout::Boot`,
  five minutes. That is a liveness bound, which ends a boot that hangs and
  says its whole console, its slowest stretch and the load it met. It says
  the time it saw in the run's log and judges nothing by it.
- On the test's hardware, a person waits about **7.8 s** (started the first
  time) and **8.0 s** (started again) from the kernel's start to the
  desktop. The firmware's time before the kernel is not counted. The 90th
  percentile is about 9 and 10 s.
- The acceptance runs' control-group weights (CONTRIBUTING.md §10, of
  2026-12-22) stay. They do not make the time a fit subject for a
  bound, but they shorten every boot of a run beside the image builds, and
  so every test.
- A budget on this time, if the owner wants one (R22.7), needs a machine
  reserved for it. On these VMs even quiet boots reached 14 to 16 s through
  the host's memory. It also needs the noise model of this record: its
  medians, 90th percentiles and their intervals.
- Three findings for the image's boot itself, each in a row of its own
  ([roadmap](../planning/roadmap.md)):
  - M8.41: the TPM policy session that fails with `TPM_RC_PCR_CHANGED` on
    second starts (seen in 33 of 105) and logs an error line on a good boot;
  - M15.102: `ldconfig.service` and the journal's catalog rebuilt before
    `sysinit.target` at boot, about 0.5 s each;
  - M0.207: the clearing of memory at boot that `init_on_free=1` costs, which
    grows with a machine's memory: decided for security (Q-340 puts
    performance beneath it), so a person's wait on a machine with much
    memory should be measured on real hardware; for the test's machines
    alone, whether their memory should be given at once
    (`-mem-prealloc`) on a host that holds much page cache.

## 5. To take it again

Run the command line of section 1 on a build VM reserved for it, never the
release lane's. The test says every boot, then each kind's spread of every
boot and of the boots on a quiet host. A compositor that never serves fails
it at the desktop test's liveness bound.

## 6. On the test laptop (2027-01-02)

Added 2027-01-02 (roadmap M22.795 item 5, readings B7-61 and B3-629): two
boots of the test laptop -- the HP EliteBook 650 G10, 32 GiB, image
20261230t0048z, Secure Boot on -- each after a `hardware reboot`, read
from the hardware harness's `capture boot` and `capture journal` of each
(QA's runs r1 and r2 of 2027-01-02 09:35 and 09:38, the harness of pin
778857e0a9e1), the kernel's own stamps (microseconds since its start)
and systemd's:

| Boot | Firmware | Loader | Kernel | Userspace | `graphical.target` in userspace | Memory cleared (`mem auto-init`) | `atomos-ssh-host-key-open.service` | `TPM_RC_PCR_CHANGED` |
|---|---|---|---|---|---|---|---|---|
| r1 | 14.618 s | 1.169 s | 4.594 s | 27.143 s | 24.454 s | 1.657 s | 21.859 s | 8 |
| r2 | 16.706 s | 1.168 s | 4.495 s | 29.338 s | 26.613 s | 1.662 s | 24.176 s | 9 |

- **The clearing of memory `init_on_free=1` costs** (M0.207): from "mem
  auto-init: clearing system memory may take some time..." to the
  kernel's "Memory:" line, 1.657 s and 1.662 s for 32,226,440 KiB made
  available -- some 20 GB/s, within 0.3 % boot to boot. B7-61 asks five
  boots; these are two of them, and three are open.
- **The SSH host key's opener** (M8.41, B3-629): on real hardware the
  TPM policy session fails with `TPM_RC_PCR_CHANGED` (0x128) 8 and 9
  times, about 2.35 s apart, while the boot's own measurements extend the
  PCRs, before it opens the key once they stop -- 21.9 s and 24.2 s, the
  longest unit of the boot and on `graphical.target`'s critical chain:
  `sysinit.target` waits for it (reached 27.2 s and 29.3 s after the kernel started), so
  nearly all of userspace's time before the desktop is this wait, where
  the guests of section 3 lost a second. The key was opened in both boots
  (the agent that holds it started), the seal skipped, as its condition
  says, and PCR 12 read all noughts in both. Two boots of the two the
  reading asks; what the opener should do -- bind the session after the
  boot's measurements, or retry at once -- is the seal's owner's (M8.41),
  not this measurement's.
- **Persistent timers** (B4-437): `fstrim.timer` and
  `atomos-time-retain-journal.timer` are persistent and start after
  `time-sync.target` (31.7 s and 33.8 s after the kernel started, in r1
  and r2),
  `systemd-tmpfiles-clean.timer` is not; neither `fstrim.service` ran in
  either boot. The image has no pool, so the records dataset they are to
  be ordered against does not exist on it: that half is open until an
  image with a pool boots on the laptop.

## Raw numbers

Each boot: the machine, how it was started, the time from the kernel's
start to the compositor serving, the host's pressure over the ten seconds
before the time was read (processors, disks and, in run 3, memory, in per
cent), and the boot's slowest stretch: its length, the console line it
began after and the line that ended it, each by its kernel time and whole,
so that the counts of section 3 can be taken again from these tables.

### Run 1 (atomos-build3)

| Machine | Started | Served (s) | Processors (%) | Disks (%) | Slowest stretch: length, from, to |
| ---: | --- | ---: | ---: | ---: | --- |
| 1 | first | 7.430 | 3.90 | 0.01 | 0.48 s, from `3.751277 s: systemd[1]: Watchdog running with a hardware timeout of 1min.` to `4.231812 s: Console: switching to colour dummy device 80x25` |
| 1 | again | 7.690 | 0.96 | 0.00 | 0.54 s, from `5.375122 s: systemd-creds[287]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `5.919389 s: kvm_amd: TSC scaling supported` |
| 2 | first | 7.610 | 0.31 | 0.00 | 0.58 s, from `3.850413 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `4.425765 s: systemd[1]: Using hardware watchdog 'iTCO_wdt', version 2, device /dev/watchdog0` |
| 2 | again | 7.675 | 0.07 | 0.00 | 0.57 s, from `5.296103 s: systemd[1]: Reached target sound.target - Sound Card.` to `5.865435 s: kvm_amd: TSC scaling supported` |
| 3 | first | 7.450 | 0.01 | 0.09 | 0.47 s, from `3.692156 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `4.157595 s: Adding 1470972k swap on /dev/zram0.  Priority:100 extents:1 across:1470972k SSDsc` |
| 3 | again | 7.516 | 0.05 | 0.02 | 0.72 s, from `5.044469 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `5.764316 s: kvm_amd: TSC scaling supported` |
| 4 | first | 7.172 | 0.01 | 0.00 | 0.48 s, from `3.961153 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `4.444216 s: systemd[1]: Reached target sound.target - Sound Card.` |
| 4 | again | 8.040 | 0.89 | 0.00 | 0.57 s, from `4.344890 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `4.918878 s: AES CTR mode by8 optimization enabled` |
| 5 | first | 7.927 | 3.14 | 0.17 | 0.60 s, from `5.291073 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `5.887953 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 5 | again | 7.879 | 0.77 | 0.44 | 0.64 s, from `5.251531 s: systemd-creds[283]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `5.890618 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 6 | first | 9.038 | 1.52 | 0.40 | 0.54 s, from `3.982282 s: systemd[1]: Reached target tpm2.target - Trusted Platform Module.` to `4.519322 s: zram0: detected capacity change from 0 to 2941952` |
| 6 | again | 12.347 | 31.98 | 0.05 | 0.88 s, from `8.055985 s: systemd-creds[290]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `8.936775 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 7 | first | 10.891 | 34.69 | 0.00 | 1.14 s, from `6.963765 s: systemd[1]: Reached target sound.target - Sound Card.` to `8.104091 s: kvm_amd: TSC scaling supported` |
| 7 | again | 13.199 | 23.95 | 0.26 | 1.03 s, from `0.021217 s: software IO TLB: area num 2.` to `1.048278 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 8 | first | 14.968 | 21.05 | 0.02 | 4.73 s, from `0.263202 s: software IO TLB: area num 2.` to `4.993636 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 8 | again | 9.404 | 7.70 | 0.12 | 0.72 s, from `6.632114 s: systemd[1]: Reached target sound.target - Sound Card.` to `7.352452 s: kvm_amd: TSC scaling supported` |
| 9 | first | 7.976 | 6.69 | 0.52 | 0.54 s, from `4.077812 s: systemd[1]: Reached target swap.target - Swaps.` to `4.613140 s: input: PC Speaker as /devices/platform/pcspkr/input/input3` |
| 9 | again | 10.109 | 24.27 | 0.08 | 0.67 s, from `6.501202 s: systemd-creds[289]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `7.169617 s: systemd[1]: Finished atomos-ssh-host-key-open.service - Open this machine's SSH host key, which its TPM keeps.` |
| 10 | first | 12.097 | 47.86 | 1.03 | 1.46 s, from `8.200245 s: systemd[1]: Starting systemd-update-done.service - Update is Completed...` to `9.664750 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 10 | again | 14.479 | 51.54 | 1.73 | 0.83 s, from `9.596394 s: systemd-creds[283]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `10.421841 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 11 | first | 12.836 | 48.53 | 0.69 | 0.96 s, from `7.075073 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `8.032574 s: lpc_ich 0000:00:1f.0: I/O space for GPIO uninitialized` |
| 11 | again | 15.198 | 42.95 | 0.38 | 1.36 s, from `8.411914 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `9.767280 s: i801_smbus 0000:00:1f.3: Enabling SMBus device` |
| 12 | first | 12.009 | 39.13 | 0.04 | 2.01 s, from `7.474456 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `9.487676 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 12 | again | 11.324 | 11.72 | 0.00 | 1.32 s, from `7.357548 s: systemd-creds[288]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `8.674285 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 13 | first | 9.997 | 7.52 | 0.00 | 0.72 s, from `6.860730 s: systemd[1]: Starting systemd-update-done.service - Update is Completed...` to `7.581769 s: kvm_amd: TSC scaling supported` |
| 13 | again | 11.568 | 9.92 | 0.00 | 0.83 s, from `7.937620 s: systemd-creds[291]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `8.766370 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 14 | first | 10.608 | 13.05 | 0.00 | 1.19 s, from `6.898548 s: systemd[1]: Reached target sound.target - Sound Card.` to `8.091211 s: kvm_amd: TSC scaling supported` |
| 14 | again | 10.034 | 18.33 | 0.15 | 0.89 s, from `5.798673 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` to `6.691878 s: iTCO_wdt iTCO_wdt.1.auto: Found a ICH9 TCO device (Version=2, TCOBASE=0x0660)` |
| 15 | first | 14.710 | 7.60 | 0.01 | 3.03 s, from `0.048312 s: software IO TLB: area num 2.` to `3.077802 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 15 | again | 8.110 | 1.79 | 0.00 | 0.66 s, from `4.580688 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `5.241621 s: AES CTR mode by8 optimization enabled` |
| 16 | first | 7.420 | 0.36 | 0.00 | 0.53 s, from `3.014639 s: systemd-modules-load[212]: Inserted module 'nf_conntrack'` to `3.546292 s: systemd[1]: Started systemd-journald.service - Journal Service.` |
| 16 | again | 8.158 | 0.33 | 0.00 | 0.66 s, from `5.670732 s: systemd[1]: Reached target sound.target - Sound Card.` to `6.333934 s: kvm_amd: TSC scaling supported` |
| 17 | first | 7.449 | 0.08 | 0.00 | 0.46 s, from `3.692331 s: systemd[1]: Reached target swap.target - Swaps.` to `4.153365 s: lpc_ich 0000:00:1f.0: I/O space for GPIO uninitialized` |
| 17 | again | 7.897 | 0.01 | 0.00 | 0.58 s, from `3.929559 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `4.513001 s: i801_smbus 0000:00:1f.3: Enabling SMBus device` |
| 18 | first | 7.436 | 0.00 | 0.00 | 0.55 s, from `4.984852 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `5.537034 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 18 | again | 7.641 | 0.00 | 0.00 | 0.62 s, from `5.181448 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `5.800747 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 19 | first | 7.408 | 0.00 | 0.00 | 0.50 s, from `4.957370 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `5.460405 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 19 | again | 7.352 | 0.00 | 0.00 | 0.55 s, from `5.153573 s: systemd[1]: Reached target sound.target - Sound Card.` to `5.704413 s: kvm_amd: TSC scaling supported` |
| 20 | first | 7.508 | 0.00 | 0.18 | 0.53 s, from `4.904353 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `5.436708 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 20 | again | 7.904 | 1.34 | 0.12 | 0.58 s, from `5.483102 s: systemd-creds[288]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `6.063701 s: kvm_amd: TSC scaling supported` |
| 21 | first | 7.491 | 0.33 | 0.03 | 0.51 s, from `4.985602 s: systemd[1]: Finished console-setup.service - Set console font and keymap.` to `5.499072 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 21 | again | 8.653 | 2.47 | 0.00 | 0.52 s, from `4.838986 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `5.358535 s: virtio_net virtio1 lan: renamed from eth0` |
| 22 | first | 7.499 | 0.71 | 0.00 | 0.59 s, from `3.817304 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `4.404588 s: Adding 1470972k swap on /dev/zram0.  Priority:100 extents:1 across:1470972k SSDsc` |
| 22 | again | 7.754 | 0.14 | 0.00 | 0.63 s, from `5.079272 s: systemd-creds[271]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `5.709974 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 23 | first | 6.970 | 0.04 | 0.00 | 0.85 s, from `3.909460 s: systemd[1]: Reached target sound.target - Sound Card.` to `4.757207 s: iTCO_wdt iTCO_wdt.1.auto: initialized. heartbeat=30 sec (nowayout=0)` |
| 23 | again | 8.380 | 1.68 | 0.00 | 0.71 s, from `5.551292 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `6.261881 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 24 | first | 8.481 | 2.08 | 0.00 | 0.67 s, from `5.277481 s: systemd[1]: Finished console-setup.service - Set console font and keymap.` to `5.945695 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 24 | again | 8.740 | 1.08 | 0.00 | 0.66 s, from `4.844210 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `5.507223 s: AES CTR mode by8 optimization enabled` |
| 25 | first | 7.816 | 0.58 | 0.00 | 0.54 s, from `4.096896 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `4.639261 s: [drm] Found EDID data blob.` |
| 25 | again | 7.575 | 0.22 | 0.00 | 0.59 s, from `5.295783 s: systemd[1]: Reached target sound.target - Sound Card.` to `5.890209 s: kvm_amd: TSC scaling supported` |
| 26 | first | 9.967 | 26.55 | 0.04 | 0.63 s, from `5.208808 s: systemd[1]: Reached target sound.target - Sound Card.` to `5.838201 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 26 | again | 13.597 | 48.73 | 0.82 | 2.09 s, from `8.146413 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `10.239661 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 27 | first | 13.806 | 45.58 | 1.51 | 1.60 s, from `7.778587 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `9.373926 s: Adding 1470972k swap on /dev/zram0.  Priority:100 extents:1 across:1470972k SSDsc` |
| 27 | again | 17.624 | 53.99 | 0.82 | 0.98 s, from `10.958604 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `11.942529 s: AES CTR mode by8 optimization enabled` |
| 28 | first | 14.024 | 17.38 | 0.10 | 1.69 s, from `9.422325 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` to `11.117191 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 28 | again | 11.916 | 6.01 | 0.00 | 1.74 s, from `8.353126 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `10.090005 s: AES CTR mode by8 optimization enabled` |
| 29 | first | 8.959 | 3.40 | 0.00 | 0.83 s, from `1.191387 s: smpboot: Total of 2 processors activated (10384.48 BogoMIPS)` to `2.025965 s: node 0 deferred pages initialised in 832ms` |
| 29 | again | 7.867 | 0.83 | 0.00 | 0.69 s, from `5.240773 s: systemd[1]: Reached target sound.target - Sound Card.` to `5.930970 s: kvm_amd: TSC scaling supported` |
| 30 | first | 7.336 | 0.20 | 0.00 | 0.52 s, from `4.960798 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `5.481772 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 30 | again | 8.104 | 0.04 | 0.00 | 0.67 s, from `5.737704 s: systemd[1]: Reached target sound.target - Sound Card.` to `6.411500 s: kvm_amd: TSC scaling supported` |
| 31 | first | 7.928 | 0.00 | 0.13 | 0.52 s, from `6.403819 s: systemd[1]: Starting systemd-hostnamed.service - Hostname Service...` to `6.926346 s: virtio_net virtio1 lan: XDP request 3 queues but max is 1. XDP_TX and XDP_REDIRECT will operate in a slower locked tx mode.` |
| 31 | again | 9.421 | 6.49 | 0.35 | 0.49 s, from `7.246690 s: systemd[1]: Starting systemd-hostnamed.service - Hostname Service...` to `7.735905 s: virtio_net virtio1 lan: XDP request 3 queues but max is 1. XDP_TX and XDP_REDIRECT will operate in a slower locked tx mode.` |
| 32 | first | 7.324 | 1.60 | 0.18 | 0.51 s, from `3.968761 s: systemd[1]: Using hardware watchdog 'iTCO_wdt', version 2, device /dev/watchdog0` to `4.476140 s: systemd[1]: Watchdog running with a hardware timeout of 1min.` |
| 32 | again | 9.150 | 0.32 | 0.31 | 0.64 s, from `6.012872 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `6.651899 s: iTCO_wdt iTCO_wdt.1.auto: Found a ICH9 TCO device (Version=2, TCOBASE=0x0660)` |
| 33 | first | 7.524 | 0.06 | 0.06 | 0.51 s, from `5.301993 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `5.814920 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 33 | again | 10.606 | 7.98 | 0.27 | 1.10 s, from `0.908195 s: smpboot: Total of 2 processors activated (10384.48 BogoMIPS)` to `2.007671 s: node 0 deferred pages initialised in 1096ms` |
| 34 | first | 8.207 | 1.61 | 0.05 | 1.24 s, from `0.034389 s: software IO TLB: area num 2.` to `1.273291 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 34 | again | 8.361 | 0.32 | 0.20 | 0.60 s, from `5.397089 s: systemd[1]: Starting systemd-update-done.service - Update is Completed...` to `5.994396 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 35 | first | 8.341 | 4.62 | 0.04 | 0.56 s, from `4.349759 s: systemd[1]: Reached target swap.target - Swaps.` to `4.910865 s: cryptd: max_cpu_qlen set to 1000` |
| 35 | again | 8.451 | 1.13 | 0.00 | 0.81 s, from `0.014217 s: software IO TLB: area num 2.` to `0.825481 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |

### Run 2 (atomos-build2)

| Machine | Started | Served (s) | Processors (%) | Disks (%) | Slowest stretch: length, from, to |
| ---: | --- | ---: | ---: | ---: | --- |
| 1 | first | 7.032 | 1.95 | 0.00 | 0.46 s, from `3.490828 s: systemd[1]: Reached target swap.target - Swaps.` to `3.949862 s: input: PC Speaker as /devices/platform/pcspkr/input/input3` |
| 1 | again | 7.709 | 0.48 | 0.00 | 0.59 s, from `5.133734 s: systemd-creds[270]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `5.728262 s: kvm_amd: TSC scaling supported` |
| 2 | first | 7.925 | 0.11 | 0.06 | 0.59 s, from `5.340077 s: systemd[1]: Finished console-setup.service - Set console font and keymap.` to `5.929379 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 2 | again | 8.349 | 0.02 | 0.01 | 0.65 s, from `5.820549 s: systemd[1]: Reached target sound.target - Sound Card.` to `6.468342 s: kvm_amd: TSC scaling supported` |
| 3 | first | 7.489 | 0.00 | 0.54 | 0.52 s, from `3.762876 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `4.286445 s: Adding 1470972k swap on /dev/zram0.  Priority:100 extents:1 across:1470972k SSDsc` |
| 3 | again | 7.536 | 0.00 | 2.48 | 0.67 s, from `5.151821 s: systemd[1]: Reached target sound.target - Sound Card.` to `5.819076 s: kvm_amd: TSC scaling supported` |
| 4 | first | 7.864 | 0.00 | 0.66 | 0.57 s, from `5.324937 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `5.899613 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 4 | again | 8.299 | 0.09 | 0.13 | 0.76 s, from `5.751103 s: systemd[1]: Reached target sound.target - Sound Card.` to `6.513264 s: kvm_amd: TSC scaling supported` |
| 5 | first | 8.617 | 0.18 | 0.02 | 0.60 s, from `4.260705 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `4.863203 s: Adding 1470972k swap on /dev/zram0.  Priority:100 extents:1 across:1470972k SSDsc` |
| 5 | again | 8.558 | 0.04 | 0.00 | 0.64 s, from `5.668277 s: systemd-creds[294]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `6.310235 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 6 | first | 7.921 | 0.00 | 0.00 | 0.53 s, from `3.904508 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `4.434556 s: Adding 1470972k swap on /dev/zram0.  Priority:100 extents:1 across:1470972k SSDsc` |
| 6 | again | 8.377 | 0.00 | 0.14 | 0.67 s, from `5.813201 s: systemd[1]: Reached target sound.target - Sound Card.` to `6.481393 s: kvm_amd: TSC scaling supported` |
| 7 | first | 8.446 | 0.00 | 1.48 | 0.57 s, from `4.310987 s: systemd[1]: Reached target swap.target - Swaps.` to `4.884684 s: input: PC Speaker as /devices/platform/pcspkr/input/input3` |
| 7 | again | 13.376 | 34.47 | 0.36 | 1.13 s, from `9.045374 s: systemd-creds[291]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `10.173420 s: kvm_amd: TSC scaling supported` |
| 8 | first | 8.535 | 6.36 | 0.15 | 0.60 s, from `4.224146 s: systemd[1]: Reached target swap.target - Swaps.` to `4.825329 s: input: VirtualPS/2 VMware VMMouse as /devices/platform/i8042/serio1/input/input4` |
| 8 | again | 8.385 | 1.38 | 0.17 | 0.70 s, from `5.814267 s: systemd[1]: Reached target sound.target - Sound Card.` to `6.514491 s: kvm_amd: TSC scaling supported` |
| 9 | first | 12.147 | 3.49 | 0.07 | 1.61 s, from `0.023196 s: software IO TLB: area num 2.` to `1.633331 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 9 | again | 11.866 | 5.91 | 0.00 | 0.93 s, from `8.392558 s: systemd[1]: Reached target sound.target - Sound Card.` to `9.318224 s: kvm_amd: TSC scaling supported` |
| 10 | first | 11.014 | 4.61 | 0.00 | 1.10 s, from `6.919870 s: systemd[1]: Reached target sound.target - Sound Card.` to `8.016392 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 10 | again | 10.720 | 10.39 | 0.00 | 0.86 s, from `7.167626 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` to `8.025423 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 11 | first | 10.262 | 2.62 | 0.00 | 0.76 s, from `6.769107 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `7.532207 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 11 | again | 12.148 | 27.67 | 0.60 | 1.07 s, from `7.775542 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `8.841858 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 12 | first | 9.998 | 10.11 | 0.09 | 0.89 s, from `6.860099 s: systemd[1]: Reached target sound.target - Sound Card.` to `7.748845 s: kvm_amd: TSC scaling supported` |
| 12 | again | 11.410 | 5.28 | 0.04 | 0.83 s, from `7.656691 s: systemd[1]: Reached target sound.target - Sound Card.` to `8.489255 s: kvm_amd: TSC scaling supported` |
| 13 | first | 10.047 | 6.79 | 0.00 | 0.86 s, from `6.234846 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `7.092124 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 13 | again | 10.673 | 5.16 | 0.08 | 1.18 s, from `7.224177 s: systemd[1]: Reached target sound.target - Sound Card.` to `8.405011 s: kvm_amd: TSC scaling supported` |
| 14 | first | 10.440 | 21.36 | 0.01 | 0.95 s, from `5.797038 s: systemd[1]: Activated swap dev-zram0.swap - Compressed Swap on /dev/zram0.` to `6.744499 s: lpc_ich 0000:00:1f.0: I/O space for GPIO uninitialized` |
| 14 | again | 11.879 | 26.44 | 0.48 | 0.75 s, from `7.170879 s: systemd-creds[292]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `7.921820 s: kvm_amd: TSC scaling supported` |
| 15 | first | 13.181 | 45.58 | 0.39 | 1.73 s, from `8.182083 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `9.915221 s: iTCO_wdt iTCO_wdt.1.auto: Found a ICH9 TCO device (Version=2, TCOBASE=0x0660)` |
| 15 | again | 12.843 | 66.05 | 0.97 | 1.26 s, from `8.826362 s: systemd[1]: Reached target sound.target - Sound Card.` to `10.090670 s: kvm_amd: TSC scaling supported` |
| 16 | first | 11.369 | 68.53 | 0.81 | 1.22 s, from `6.095762 s: systemd[1]: Reached target swap.target - Swaps.` to `7.320068 s: lpc_ich 0000:00:1f.0: I/O space for GPIO uninitialized` |
| 16 | again | 12.907 | 73.76 | 0.95 | 1.03 s, from `8.978991 s: systemd-creds[283]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `10.012857 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 17 | first | 11.776 | 72.62 | 0.91 | 1.01 s, from `6.994839 s: systemd[1]: Starting systemd-boot-random-seed.service - Update Boot Loader Random Seed...` to `8.003816 s: AES CTR mode by8 optimization enabled` |
| 17 | again | 13.423 | 70.78 | 1.10 | 1.42 s, from `9.520201 s: systemd[1]: Reached target sound.target - Sound Card.` to `10.941694 s: kvm_amd: TSC scaling supported` |
| 18 | first | 11.961 | 70.02 | 0.58 | 1.16 s, from `7.923641 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `9.081600 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 18 | again | 12.892 | 36.65 | 0.17 | 1.07 s, from `8.858570 s: systemd[1]: Reached target sound.target - Sound Card.` to `9.925548 s: kvm_amd: TSC scaling supported` |
| 19 | first | 11.827 | 16.82 | 0.01 | 1.27 s, from `6.846276 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `8.113763 s: input: VirtualPS/2 VMware VMMouse as /devices/platform/i8042/serio1/input/input3` |
| 19 | again | 8.036 | 3.58 | 0.00 | 0.55 s, from `5.255992 s: systemd[1]: Finished systemd-boot-random-seed.service - Update Boot Loader Random Seed.` to `5.803050 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 20 | first | 7.788 | 0.88 | 0.00 | 0.57 s, from `3.996740 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `4.567080 s: input: Power Button as /devices/LNXSYSTM:00/LNXPWRBN:00/input/input2` |
| 20 | again | 8.544 | 1.40 | 0.00 | 0.43 s, from `0.183925 s: printk: legacy console [ttyS0] enabled` to `0.614418 s: ACPI: Core revision 20240827` |
| 21 | first | 8.074 | 0.40 | 0.00 | 0.53 s, from `4.454644 s: systemd[1]: Using hardware watchdog 'iTCO_wdt', version 2, device /dev/watchdog0` to `4.984036 s: systemd[1]: Watchdog running with a hardware timeout of 1min.` |
| 21 | again | 14.067 | 0.04 | 0.00 | 4.23 s, from `0.055797 s: software IO TLB: area num 2.` to `4.286329 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 22 | first | 8.422 | 0.00 | 0.00 | 0.52 s, from `5.865259 s: systemd[1]: Finished console-setup.service - Set console font and keymap.` to `6.384462 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 22 | again | 9.815 | 0.72 | 0.00 | 0.82 s, from `5.622379 s: systemd-creds[293]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `6.443480 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 23 | first | 15.226 | 12.77 | 0.47 | 3.11 s, from `0.020725 s: software IO TLB: area num 2.` to `3.130659 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 23 | again | 9.960 | 4.52 | 0.09 | 0.62 s, from `5.990987 s: systemd-creds[293]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `6.615127 s: kvm_amd: TSC scaling supported` |
| 24 | first | 7.938 | 2.41 | 0.01 | 0.57 s, from `4.313856 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `4.879730 s: systemd[1]: Using hardware watchdog 'iTCO_wdt', version 2, device /dev/watchdog0` |
| 24 | again | 8.503 | 0.59 | 0.00 | 0.67 s, from `5.083752 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` to `5.749115 s: iTCO_wdt iTCO_wdt.1.auto: Found a ICH9 TCO device (Version=2, TCOBASE=0x0660)` |
| 25 | first | 7.775 | 0.11 | 0.12 | 0.51 s, from `6.272166 s: systemd[1]: Starting systemd-hostnamed.service - Hostname Service...` to `6.783459 s: virtio_net virtio1 lan: XDP request 3 queues but max is 1. XDP_TX and XDP_REDIRECT will operate in a slower locked tx mode.` |
| 25 | again | 7.620 | 0.03 | 0.03 | 0.55 s, from `5.313985 s: systemd-creds[279]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `5.861387 s: kvm_amd: TSC scaling supported` |
| 26 | first | 7.576 | 0.00 | 0.00 | 0.49 s, from `6.065731 s: systemd[1]: Starting systemd-hostnamed.service - Hostname Service...` to `6.559861 s: virtio_net virtio1 lan: XDP request 3 queues but max is 1. XDP_TX and XDP_REDIRECT will operate in a slower locked tx mode.` |
| 26 | again | 8.078 | 0.00 | 0.00 | 0.59 s, from `5.598028 s: systemd[1]: Reached target sound.target - Sound Card.` to `6.187515 s: kvm_amd: TSC scaling supported` |
| 27 | first | 15.741 | 3.76 | 0.00 | 4.57 s, from `0.033256 s: software IO TLB: area num 2.` to `4.606905 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 27 | again | 8.719 | 2.06 | 0.00 | 0.70 s, from `5.754936 s: systemd-creds[288]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `6.457975 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 28 | first | 8.933 | 0.49 | 0.00 | 0.55 s, from `4.977742 s: systemd[1]: Mounting tmp.mount - Temporary Directory /tmp...` to `5.524822 s: systemd[1]: Using hardware watchdog 'iTCO_wdt', version 2, device /dev/watchdog0` |
| 28 | again | 9.927 | 0.91 | 0.00 | 0.83 s, from `6.717540 s: systemd[1]: Reached target sound.target - Sound Card.` to `7.548225 s: kvm_amd: TSC scaling supported` |
| 29 | first | 8.613 | 0.18 | 0.00 | 0.75 s, from `4.742483 s: systemd[1]: Starting systemd-tmpfiles-setup.service - Create System Files and Directories...` to `5.493699 s: bootctl[462]: Random seed file /efi/loader/random-seed successfully written (32 bytes).` |
| 29 | again | 9.711 | 2.20 | 0.12 | 0.88 s, from `6.648112 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `7.528293 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 30 | first | 7.773 | 1.15 | 0.02 | 0.55 s, from `3.835711 s: systemd[1]: Reached target swap.target - Swaps.` to `4.382353 s: input: PC Speaker as /devices/platform/pcspkr/input/input3` |
| 30 | again | 9.540 | 0.28 | 0.00 | 1.30 s, from `0.115108 s: software IO TLB: area num 2.` to `1.417391 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 31 | first | 7.910 | 0.06 | 0.00 | 0.57 s, from `4.037281 s: systemd[1]: Reached target swap.target - Swaps.` to `4.606169 s: lpc_ich 0000:00:1f.0: I/O space for GPIO uninitialized` |
| 31 | again | 10.033 | 1.36 | 0.00 | 1.05 s, from `5.589782 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `6.643015 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 32 | first | 10.709 | 11.83 | 0.18 | 1.02 s, from `6.185685 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `7.201664 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 32 | again | 7.873 | 3.64 | 0.08 | 0.67 s, from `5.045336 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `5.716702 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 33 | first | 7.660 | 2.13 | 0.01 | 0.52 s, from `3.830633 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `4.355090 s: i801_smbus 0000:00:1f.3: Enabling SMBus device` |
| 33 | again | 7.902 | 0.52 | 0.00 | 0.54 s, from `4.433475 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `4.974636 s: AES CTR mode by8 optimization enabled` |
| 34 | first | 8.054 | 0.10 | 0.00 | 0.56 s, from `4.059911 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `4.616618 s: Adding 1470972k swap on /dev/zram0.  Priority:100 extents:1 across:1470972k SSDsc` |
| 34 | again | 7.415 | 0.02 | 0.28 | 0.56 s, from `3.890773 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `4.447235 s: Adding 1470972k swap on /dev/zram0.  Priority:100 extents:1 across:1470972k SSDsc` |
| 35 | first | 8.111 | 0.00 | 0.07 | 0.56 s, from `6.615607 s: systemd[1]: Starting systemd-hostnamed.service - Hostname Service...` to `7.172154 s: virtio_net virtio1 lan: XDP request 3 queues but max is 1. XDP_TX and XDP_REDIRECT will operate in a slower locked tx mode.` |
| 35 | again | 8.153 | 0.08 | 0.01 | 0.69 s, from `4.600521 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `5.293930 s: AES CTR mode by8 optimization enabled` |

### Run 3 (atomos-build3)

| Machine | Started | Served (s) | Processors (%) | Disks (%) | Memory (%) | Slowest stretch: length, from, to |
| ---: | --- | ---: | ---: | ---: | ---: | --- |
| 1 | first | 12.232 | 65.26 | 0.29 | 0.00 | 1.59 s, from `8.202637 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `9.795170 s: kvm_amd: TSC scaling supported` |
| 1 | again | 12.144 | 64.27 | 0.16 | 0.00 | 1.21 s, from `7.679149 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `8.887849 s: AES CTR mode by8 optimization enabled` |
| 2 | first | 12.796 | 55.08 | 0.62 | 0.00 | 1.25 s, from `7.915473 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `9.164201 s: virtio_net virtio1 lan: renamed from eth0` |
| 2 | again | 15.194 | 21.37 | 0.17 | 0.00 | 1.81 s, from `10.036233 s: systemd-creds[290]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `11.848586 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 3 | first | 10.789 | 17.47 | 0.25 | 0.00 | 1.42 s, from `9.040870 s: systemd[1]: Started chrony.service - chrony, an NTP client/server.` to `10.462384 s: virtio_net virtio1 lan: XDP request 3 queues but max is 1. XDP_TX and XDP_REDIRECT will operate in a slower locked tx mode.` |
| 3 | again | 7.981 | 4.33 | 0.15 | 0.00 | 0.66 s, from `5.066770 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `5.731744 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 4 | first | 6.846 | 1.30 | 0.04 | 0.00 | 0.50 s, from `5.625367 s: systemd[1]: Starting systemd-hostnamed.service - Hostname Service...` to `6.127774 s: virtio_net virtio1 lan: XDP request 3 queues but max is 1. XDP_TX and XDP_REDIRECT will operate in a slower locked tx mode.` |
| 4 | again | 7.644 | 0.32 | 0.11 | 0.00 | 0.66 s, from `5.223149 s: systemd-creds[280]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `5.881728 s: kvm_amd: TSC scaling supported` |
| 5 | first | 6.851 | 0.09 | 0.03 | 0.00 | 0.49 s, from `3.505829 s: systemd[1]: Reached target swap.target - Swaps.` to `3.997900 s: cryptd: max_cpu_qlen set to 1000` |
| 5 | again | 7.877 | 0.02 | 0.00 | 0.00 | 0.59 s, from `5.249291 s: systemd-creds[283]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `5.840918 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 6 | first | 7.142 | 0.00 | 0.00 | 0.00 | 0.52 s, from `3.900361 s: systemd[1]: Reached target sound.target - Sound Card.` to `4.417070 s: systemd[1]: Mounting run-atomos\\x2dingress-bpf.mount - The XDP ingress program's pins...` |
| 6 | again | 7.722 | 0.00 | 0.62 | 0.00 | 0.61 s, from `5.147640 s: systemd[1]: Reached target sound.target - Sound Card.` to `5.754763 s: kvm_amd: TSC scaling supported` |
| 7 | first | 8.160 | 0.39 | 0.37 | 0.00 | 0.51 s, from `5.555731 s: systemd[1]: Finished console-setup.service - Set console font and keymap.` to `6.065158 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 7 | again | 10.707 | 5.94 | 0.06 | 0.00 | 0.83 s, from `6.942069 s: systemd-creds[288]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `7.772553 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 8 | first | 8.433 | 1.85 | 0.00 | 0.00 | 0.61 s, from `4.383658 s: systemd[1]: Reached target swap.target - Swaps.` to `4.993766 s: input: VirtualPS/2 VMware VMMouse as /devices/platform/i8042/serio1/input/input5` |
| 8 | again | 13.073 | 30.09 | 1.76 | 0.00 | 0.85 s, from `9.092212 s: systemd[1]: Reached target sound.target - Sound Card.` to `9.943769 s: kvm_amd: TSC scaling supported` |
| 9 | first | 12.458 | 40.00 | 0.26 | 0.00 | 1.99 s, from `8.225883 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `10.214120 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 9 | again | 14.013 | 43.69 | 0.69 | 0.00 | 0.91 s, from `7.430179 s: systemd-creds[273]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `8.339234 s: virtio_net virtio1 lan: renamed from eth0` |
| 10 | first | 13.802 | 44.26 | 0.47 | 0.00 | 1.50 s, from `7.771183 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `9.269958 s: Adding 1470972k swap on /dev/zram0.  Priority:100 extents:1 across:1470972k SSDsc` |
| 10 | again | 15.034 | 15.49 | 0.02 | 0.00 | 1.53 s, from `9.224895 s: systemd-creds[292]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `10.759332 s: i801_smbus 0000:00:1f.3: Enabling SMBus device` |
| 11 | first | 9.933 | 16.46 | 0.10 | 0.00 | 0.78 s, from `6.307690 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `7.084742 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 11 | again | 10.987 | 12.15 | 0.01 | 0.00 | 1.01 s, from `6.096580 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `7.111393 s: AES CTR mode by8 optimization enabled` |
| 12 | first | 9.891 | 14.49 | 0.00 | 0.00 | 0.73 s, from `6.325946 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `7.060207 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 12 | again | 10.288 | 6.58 | 0.00 | 0.00 | 1.05 s, from `7.081294 s: systemd-creds[295]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `8.127765 s: kvm_amd: TSC scaling supported` |
| 13 | first | 9.932 | 18.70 | 0.00 | 0.00 | 0.77 s, from `6.900105 s: systemd[1]: Starting systemd-update-done.service - Update is Completed...` to `7.673807 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 13 | again | 11.840 | 27.43 | 0.00 | 0.00 | 0.81 s, from `8.096146 s: systemd[1]: Reached target sound.target - Sound Card.` to `8.906093 s: kvm_amd: TSC scaling supported` |
| 14 | first | 9.869 | 27.22 | 0.00 | 0.00 | 0.73 s, from `5.975764 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `6.702220 s: [drm] Found bochs VGA, ID 0xb0c5.` |
| 14 | again | 11.204 | 9.93 | 0.00 | 0.00 | 1.25 s, from `0.044778 s: software IO TLB: area num 2.` to `1.290124 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 15 | first | 13.054 | 30.69 | 0.24 | 0.00 | 1.06 s, from `8.223799 s: systemd[1]: Finished systemd-boot-random-seed.service - Update Boot Loader Random Seed.` to `9.286332 s: bochs-drm 0000:00:01.0: vgaarb: deactivate vga console` |
| 15 | again | 13.802 | 42.86 | 0.35 | 0.00 | 1.58 s, from `7.434385 s: systemd-creds[286]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)[    8.880861] iTCO_vendor_support: vendor-support=0` to `9.016164 s: AES CTR mode by8 optimization enabled` |
| 16 | first | 11.966 | 49.81 | 1.21 | 0.00 | 1.41 s, from `6.484212 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `7.897211 s: cryptd: max_cpu_qlen set to 1000` |
| 16 | again | 13.958 | 20.91 | 0.22 | 0.00 | 1.35 s, from `9.428986 s: systemd-creds[288]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `10.782236 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 17 | first | 11.034 | 6.19 | 0.01 | 0.00 | 1.45 s, from `6.689841 s: systemd[1]: Mounting tmp.mount - Temporary Directory /tmp...` to `8.136173 s: Console: switching to colour dummy device 80x25` |
| 17 | again | 10.080 | 3.55 | 0.00 | 0.00 | 0.68 s, from `6.452104 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `7.133723 s: AES CTR mode by8 optimization enabled` |
| 18 | first | 6.969 | 1.07 | 0.00 | 0.00 | 0.48 s, from `4.656473 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `5.134098 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 18 | again | 7.909 | 0.38 | 0.08 | 0.00 | 0.71 s, from `5.416187 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `6.124492 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 19 | first | 6.869 | 0.09 | 0.20 | 0.00 | 0.47 s, from `3.533749 s: systemd[1]: Reached target swap.target - Swaps.` to `3.999025 s: i801_smbus 0000:00:1f.3: Enabling SMBus device` |
| 19 | again | 7.650 | 0.02 | 0.04 | 0.00 | 0.62 s, from `4.887103 s: systemd-creds[284]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `5.508174 s: iTCO_wdt iTCO_wdt.1.auto: Found a ICH9 TCO device (Version=2, TCOBASE=0x0660)` |
| 20 | first | 6.968 | 0.00 | 0.01 | 0.00 | 0.49 s, from `5.528201 s: systemd[1]: Starting atomos-ingress@lan.service - Protect lan by the XDP ingress program...` to `6.014238 s: virtio_net virtio1 lan: XDP request 3 queues but max is 1. XDP_TX and XDP_REDIRECT will operate in a slower locked tx mode.` |
| 20 | again | 7.340 | 0.16 | 0.00 | 0.00 | 0.52 s, from `5.212756 s: systemd[1]: Reached target sound.target - Sound Card.` to `5.736928 s: kvm_amd: TSC scaling supported` |
| 21 | first | 6.946 | 0.04 | 0.00 | 0.00 | 0.48 s, from `3.988133 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `4.465088 s: systemd[1]: Using hardware watchdog 'iTCO_wdt', version 2, device /dev/watchdog0` |
| 21 | again | 7.774 | 0.36 | 0.00 | 0.00 | 0.59 s, from `5.369110 s: systemd[1]: Reached target sound.target - Sound Card.` to `5.963948 s: kvm_amd: TSC scaling supported` |
| 22 | first | 7.200 | 0.10 | 0.00 | 0.00 | 0.59 s, from `3.848073 s: systemd[1]: Found device sys-subsystem-net-devices-lan.device - Virtio network device.` to `4.433249 s: systemd[1]: Using hardware watchdog 'iTCO_wdt', version 2, device /dev/watchdog0` |
| 22 | again | 8.792 | 0.10 | 0.00 | 0.00 | 1.04 s, from `5.959372 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `7.003368 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 23 | first | 6.802 | 0.03 | 0.52 | 0.00 | 0.47 s, from `3.418714 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `3.884009 s: input: Power Button as /devices/LNXSYSTM:00/LNXPWRBN:00/input/input2` |
| 23 | again | 7.864 | 0.08 | 0.28 | 0.00 | 0.70 s, from `5.503286 s: systemd[1]: Reached target sound.target - Sound Card.` to `6.208058 s: kvm_amd: TSC scaling supported` |
| 24 | first | 9.823 | 6.40 | 0.20 | 0.00 | 0.85 s, from `5.523476 s: systemd[1]: Reached target sound.target - Sound Card.` to `6.371686 s: kvm_amd: TSC scaling supported` |
| 24 | again | 12.500 | 31.87 | 0.01 | 0.00 | 0.84 s, from `8.308330 s: systemd-creds[292]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `9.147588 s: kvm_amd: TSC scaling supported` |
| 25 | first | 9.352 | 12.42 | 0.21 | 0.32 | 1.57 s, from `0.020101 s: software IO TLB: area num 2.` to `1.594725 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 25 | again | 9.731 | 14.74 | 1.18 | 0.06 | 0.63 s, from `3.987812 s: systemd-creds[295]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `4.619275 s: lpc_ich 0000:00:1f.0: I/O space for GPIO uninitialized` |
| 26 | first | 8.708 | 3.02 | 0.32 | 0.01 | 0.79 s, from `0.014458 s: software IO TLB: area num 2.` to `0.807123 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 26 | again | 7.608 | 0.74 | 0.07 | 0.00 | 0.57 s, from `5.253265 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `5.824113 s: kvm_amd: TSC scaling supported` |
| 27 | first | 7.899 | 0.14 | 0.01 | 0.00 | 0.56 s, from `5.365813 s: systemd[1]: Finished console-setup.service - Set console font and keymap.` to `5.924840 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 27 | again | 7.403 | 0.04 | 0.00 | 0.00 | 0.49 s, from `4.202758 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `4.696090 s: Console: switching to colour dummy device 80x25` |
| 28 | first | 7.097 | 0.00 | 0.28 | 0.00 | 0.46 s, from `5.706989 s: systemd[1]: Starting systemd-hostnamed.service - Hostname Service...` to `6.170140 s: virtio_net virtio1 lan: XDP request 3 queues but max is 1. XDP_TX and XDP_REDIRECT will operate in a slower locked tx mode.` |
| 28 | again | 12.898 | 42.03 | 0.20 | 0.36 | 0.86 s, from `6.841661 s: systemd-creds[286]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `7.703748 s: i801_smbus 0000:00:1f.3: Enabling SMBus device` |
| 29 | first | 22.765 | 79.57 | 0.00 | 1.14 | 9.35 s, from `0.092469 s: software IO TLB: area num 2.` to `9.446279 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 29 | again | 12.984 | 84.38 | 0.00 | 0.19 | 1.52 s, from `0.041269 s: software IO TLB: area num 2.` to `1.560575 s: SLUB: HWalign=64, Order=0-3, MinObjects=0, CPUs=2, Nodes=1` |
| 30 | first | 11.728 | 83.25 | 0.00 | 0.08 | 0.90 s, from `7.304589 s: systemd-tmpfiles[338]: /usr/lib/tmpfiles.d/legacy.conf:14: Duplicate line for path \"/run/lock\", ignoring.` to `8.199752 s: kvm_amd: TSC scaling supported` |
| 30 | again | 10.791 | 83.86 | 0.00 | 0.01 | 0.81 s, from `5.754773 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `6.562258 s: Adding 1470972k swap on /dev/zram0.  Priority:100 extents:1 across:1470972k SSDsc` |
| 31 | first | 10.384 | 83.72 | 0.00 | 0.00 | 0.79 s, from `6.063550 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `6.857282 s: virtio_net virtio1 lan: renamed from eth0` |
| 31 | again | 10.840 | 42.12 | 0.00 | 0.00 | 0.96 s, from `7.154689 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `8.118706 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 32 | first | 10.353 | 16.27 | 0.00 | 0.00 | 0.72 s, from `6.388255 s: systemd[1]: Reached target sound.target - Sound Card.` to `7.112331 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 32 | again | 9.217 | 2.82 | 0.00 | 0.00 | 0.76 s, from `6.043082 s: systemd[1]: Finished systemd-update-done.service - Update is Completed.` to `6.799884 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 33 | first | 8.371 | 2.35 | 0.14 | 0.00 | 0.60 s, from `5.144727 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `5.742707 s: systemd[1]: Finished ldconfig.service - Rebuild Dynamic Linker Cache.` |
| 33 | again | 10.753 | 23.76 | 0.09 | 0.00 | 0.79 s, from `6.267307 s: systemd-creds[275]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `7.052572 s: systemd[1]: Finished atomos-ssh-host-key-open.service - Open this machine's SSH host key, which its TPM keeps.` |
| 34 | first | 12.170 | 41.13 | 0.37 | 0.00 | 1.50 s, from `7.642889 s: systemd[1]: Finished systemd-journal-catalog-update.service - Rebuild Journal Catalog.` to `9.146715 s: [drm] Initialized bochs-drm 1.0.0 for 0000:00:01.0 on minor 0` |
| 34 | again | 13.121 | 59.94 | 0.26 | 0.00 | 1.81 s, from `8.158326 s: systemd-creds[294]: ERROR:esys:src/tss2-esys/api/Esys_PolicyPCR.c:100:Esys_PolicyPCR() Esys Finish ErrorCode (0x00000128)` to `9.971684 s: snd_hda_codec_generic hdaudioC0D0: autoconfig for Generic: line_outs=1 (0x3/0x0/0x0/0x0/0x0) type:line` |
| 35 | first | 12.650 | 57.21 | 0.02 | 0.00 | 0.85 s, from `7.444287 s: systemd[1]: Activating swap dev-zram0.swap - Compressed Swap on /dev/zram0...` to `8.296113 s: Adding 1470972k swap on /dev/zram0.  Priority:100 extents:1 across:1470972k SSDsc` |
| 35 | again | 14.072 | 40.76 | 0.05 | 0.00 | 2.00 s, from `8.811227 s: systemd[1]: Starting systemd-update-done.service - Update is Completed...` to `10.808135 s: iTCO_wdt iTCO_wdt.1.auto: Found a ICH9 TCO device (Version=2, TCOBASE=0x0660)` |
