# 0188 -- The realtime threads the sound server holds

**Date:** 2026-12-22
**Question:** How many threads does the desktop's sound server -- PipeWire
and its server of PulseAudio's protocol -- ask the grant of realtime
scheduling (decision 0253) for, so that a person's sound server can be
held to what it uses rather than to RealtimeKit's 25 a person?
**Answer:** **Two: one data loop each of `pipewire` and `pipewire-pulse`,
`data-loop.0`, granted `SCHED_RR` at 20. Every other thread of theirs --
the main thread and `module-rt` -- runs `SCHED_OTHER`, and WirePlumber's
call is refused.** The bound of a person's sound server is 2
(`atomos_realtime::held::SOUND_SERVER`); the compositor's is 1, its KMS
thread (R22.47), which no compositor asks for yet.

---

## Input and hardware

The desktop image of the QEMU claim
`a_desktop_session_s_sound_server_is_granted_realtime_and_nobody_else`
(`crates/atomos-cli/tests/qemu/realtime.rs`), built from the rtgrant block
on Debian 13's PipeWire and WirePlumber as the desktop module installs
them, booted under KVM with 2 processors and 3 GiB on the build VM
atomos-build13 (Azure, 64 processors), 2026-12-22 between 04:33 and 04:36
UTC; the person `ada` at seat0's screen, the session's sound server
started by ada's manager at login, then each unit started again by the
claim.

## Method

For each of `pipewire.service` and `pipewire-pulse.service` of ada's
manager: the grant's journal line naming the process, then every thread of
the unit's main process as `/proc/<pid>/task/<tid>` says it -- its name
(`comm`) and fields 40 and 41 of `stat`, its realtime priority and its
policy -- read by root over SSH, the readout printed under `READ realtime`
in the claim's output. The grant's journal of the whole boot read last.

## Results

| Process | Threads | Realtime | Granted by the journal |
|---|---|---|---|
| `pipewire` (started at login) | -- | 1 | thread 778 of process 747, priority 20 |
| `pipewire-pulse` (started at login) | -- | 1 | thread 776 of process 744, priority 20 |
| `pipewire` (started again) | `pipewire` 0/OTHER, `module-rt` 0/OTHER, `data-loop.0` 20/RR | 1 | thread 1923 of process 1915, priority 20 |
| `pipewire-pulse` (started again) | `pipewire-pulse` 0/OTHER, `module-rt` 0/OTHER, `data-loop.0` 20/RR | 1 | thread 2048 of process 2043, priority 20 |
| `wireplumber` | -- | 0 | refused: neither the compositor nor the sound server |

Each process asked once for its data loop, and each also asked for a
raised nice level, refused as the grant refuses every such call. The
person's sound server held two threads at realtime at any time; the
grant's own process had one task of its limit of two.

## Conclusion

A person's sound server is held to 2 threads at realtime at once, the
number PipeWire asks for on the desktop: a third ask is refused as above
the bound and said. A configuration that gives PipeWire more data loops
(`context.num-data-loops`) would need a higher bound; the desktop sets
none. The QEMU claim asserts one realtime thread for each process, so a
PipeWire that asks for more fails it before a person meets the refusal.
