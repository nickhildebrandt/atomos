# 0328 -- The scan service in a desktop machine: listing, a cancel, a network lost, its memory

**Date:** 2026-12-23
**Question:** How long does the scan service of the desktop image (roadmap
M22.96, decision 0224) take, in a desktop machine, to:
- list ten scanners (SC-2: 1.5 s);
- tell a scanner to stop a job after the app went (SC-8: 2 s);
- end a scan whose network was lost mid-page (SC-7: 10 s)?

How much memory does it hold at most, beside its unit's `MemoryMax=64M`
(SC-5: 48 MiB of a scan at its largest)?

CONTRIBUTING §5d rule 45 makes a latency on the wall clock a measurement,
recorded here, and never a gate. The acceptance test prints these figures
and asserts only SC-7's bound, which the code keeps on the wall clock and
the test holds by its cause.

**Answer:** Every run is far inside every budget:
- **Listing:** 0.37 s at the 95th percentile, warm; 0.41 to 0.45 s for the
  first listing, which starts the service by its socket.
- **Cancel:** the job's `DELETE` 5 to 20 ms after the app went.
- **Network lost:** the scan ended 8.15 to 8.17 s after the wire went down
  (the user timeout of 8 s, and the time for the next read to see it).
- **Memory:** a peak of 6.6 to 8.0 MiB over every scan of a run, an
  eighth of `MemoryMax=` at most.

These were not measured on a quiet machine. Every run was on a gate VM,
and two runs shared it with five other desktop machines (see the table).
The figures show how far below the budgets the service lies; they are not
a benchmark of it.

## The input

The acceptance test
`atomos-cli/qemu::desktop_session::a_desktop_s_scan_service_finds_ten_scanners_scans_cancels_and_outlives_a_lost_network`
sets up the following:
- **The machine:** a desktop machine of the image the test builds.
- **The scanners:** ten simulated eSCL scanners (`atomos-escl-simulator`,
  each with its own key, UUID and page of 512 KiB). They stand in a
  network namespace behind the machine, on a virtual wire
  (`atomos-testd serve-scanners`).
- **The responders:** each scanner answers DNS-SD from its own address
  after its own delay of 20 to 120 ms (RFC 6762 section 6).
- **The asking:** the person asks through the service
  (`atomos-testd ask-scanner`).

What each figure counts:
- **Listing:** each sample is one `ListScanners`, timed by the app on the
  machine's monotonic clock. There are 20 samples; the first starts the
  service.
- **Cancel:** from the app's going to the scanner's log of the job's
  `DELETE`, both on the machine's monotonic clock.
- **Network lost:** from the wire's far end set down to the app's last
  reply (`Unreachable`).
- **Memory:** systemd's `MemoryPeak` of `atomos-scand.service`, read once
  every step's scans were made: a page scanned whole, a cancel, a page cut
  by the network, and a moved scanner's listing.

## The hardware

Azure Spot VMs, Standard_D64ads_v7: 64 vCPU, 251 GiB, Debian 13
(atomos-build5); the same size on atomos-build8. QEMU with KVM, one desktop
machine a test, as `vm-qemu.sh` runs the acceptance tests.

## The command line

```
VM_HOST=atomos-build5 ~/tcc/atomos-coordination/vm-qemu.sh <worktree> -- \
  -p atomos-cli --test qemu --features atomos-cli/qemu \
  desktop_session::a_desktop_s_scan_service_finds_ten_scanners_scans_cancels_and_outlives_a_lost_network \
  -- --nocapture
```

Run 3 named `desktop` alone, which ran the six desktop tests of the target
at once. The figures are the test's own lines, `MEASURED M22.96 ...`.

## The raw numbers

| Run | VM, beside it | Listed: first / warm p50 / warm p95 / warm max (s) | `DELETE` after the app went (s) | Loss ended after (s), cause | Memory peak / current / max (bytes) |
| --- | --- | --- | --- | --- | --- |
| 1 | build8, alone | 0.435 / 0.366 / 0.374 / 0.374 | 0.0155 | 8.173, `ETIMEDOUT` | not read yet |
| 2 | build5, alone | 0.440 / 0.366 / 0.372 / 0.372 | 0.0202 | 8.153, `ETIMEDOUT` | not read yet |
| 3 | build5, with five other desktop machines | 0.451 / 0.368 / 0.379 / 0.379 | 0.0165 | 8.166, `ETIMEDOUT` | 8384512 / 5861376 / 67108864 |
| 4 | build5, with five other desktop machines | 0.414 / 0.368 / 0.372 / 0.372 | 0.0081 | 8.152, `EHOSTUNREACH` | (the run stopped at the cause, see below) |
| 5 | build5, alone | 0.441 / 0.368 / 0.374 / 0.374 | 0.0053 | 8.160, `EHOSTUNREACH` | 8380416 / 5808128 / 67108864 |
| 6 | build5, others' load not recorded | 0.410 / 0.368 / 0.371 / 0.371 | 0.0080 | 8.154, `ETIMEDOUT` | 6971392 / 5689344 / 67108864 |

In every run, 20 queries were answered 200 times: ten scanners, each
answering each query once.

Run 4's loss ended within the bound, but with "No route to host" as its
cause, where the test then still asked for `ETIMEDOUT`. The kernel ends a
connection at its user timeout with the soft error it recorded meanwhile,
where it has one (`tcp_write_err`). With the wire's far end down, the
scanner's address no longer resolves on it, and that is recorded in some
runs and not in others. The test now takes either, and so does decision
0224's amendment.

## The conclusion

- **SC-2** holds with a margin of four times: 0.37 s at the 95th
  percentile against 1.5 s, the first listing 0.45 s at most.
- **SC-8** holds a hundred times over: 20 ms at most against 2 s.
- **SC-7**'s 10 s holds by the kernel's probes: the end comes at the 8 s
  user timeout and a read later. It is the one figure the test asserts.
- **Memory:** the service peaked at 8.0 MiB at most over every scan of a run,
  against SC-5's 48 MiB for a scan at its largest and `MemoryMax=64M`. The
  run's pages are 512 KiB. A page is never held whole: it is read 64 KiB
  at a time and written into the app's pipe 4 KiB at a time. So a larger
  page should not raise the peak; no larger page was scanned here.
- **To be measured again on a quiet machine reserved for it**, as rule 45
  asks, before a budget is said to be held by a margin finer than these.
