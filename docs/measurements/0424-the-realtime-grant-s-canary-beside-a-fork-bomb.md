# 0424 -- the realtime grant's canary beside a fork bomb

**Date:** 2026-12-26
**Question:** After the exhaustion claims' fork bomb in train T (evidence
`atomos-qa-6-gate-20261226T124819-3493887`), `atomos-realtime` said its
canary went unheard for 854 ms. It demoted the sound server's threads and
refused grants for 300 s, and the sound test waited 438.7 s against its
190. The grant's unit said no layer, so it stood in `workload.slice`, the
slice the bomb floods ([decision 0152](../decisions/0152-layer-isolation.md)
§2: a unit nobody placed stands in the workload). Does its place cause the
canary's silence? Would the base's agent layer, `base-agent.slice`, keep it
heard beside the same bomb?
**Answer:** **Yes, its place causes it; in the base it stays heard.** In 20
storms with the grant in `workload.slice`, the grant left 265 of 400 calls
unanswered within the canary's 750 ms. The slowest call took 17.4 s. Its
journal said the canary went unheard in 10 storms (750 to 941 ms), and the
canary's longest wait to run reached 1,181 ms. In 20 storms with the grant
in `base-agent.slice`, beside the same bomb in the same guest, it answered
all 400 calls (slowest 67 ms, median 15 ms). Its journal said nothing, and
the canary never waited more than 4.2 ms. In a first, shorter run, the
grant in the workload did not even survive the bomb: its run ended while
the kernel killed six processes for memory.

---

## Input and hardware

- **Hardware:** a QEMU guest on `atomos-build2`, one of the Azure build VMs
  (`build-vms.md` of the coordination folder), started [as a QEMU test is
  run](README.md#running-a-records-commands). The guest is the desktop
  tests' machine (`its_hardware` in
  `crates/atomos-cli/tests/acceptance/desktop.rs`): 2 processors and 3,072
  MiB. Its kernel is `6.12.122+deb13-amd64`, as the guest said.
- **Input:** the desktop image those tests build (`a_seated_desktop`, ada
  logged in at seat0), from this lane's tree (`fbcd013c92`, dirty: the
  grant in `base-agent.slice`).
  - The workload side was set the way the claim's breaker sets it: a
    runtime drop-in with `Slice=workload.slice`, then
    `systemctl restart atomos-realtime.service`.
  - The base side took the drop-in away and restarted the grant.
  - Before each storm, ada's `pipewire.service` and `pipewire-pulse.service`
    were restarted, so that each storm began with the sound server's two
    threads granted. That puts the canary on duty (decision 0253 §7,
    amended 2026-12-25).
- **The bomb:** the exhaustion catalogue's `exec 2>/dev/null; bomb() {
  bomb | bomb & }; bomb; while :; do wait; done`, in four transient units in
  `workload.slice`, as `exhaustion:fork_bomb` runs it.
- **The sides alternate:** workload, base, workload, and so on, 40 storms
  in all, in one boot.
- **Shared host:** from about 15:17 to 15:56 the run shared `atomos-build2`
  with a fork bomb this lane ran on the VM itself (see "Runs set aside"),
  pinned to two of its 64 processors. Both sides ran in that window,
  alternately, so the comparison between them stands. Absolute times are
  of a guest on a shared VM.

## Command lines

The measurement was a test written for it and not committed. It was added
to `crates/atomos-cli/tests/qemu/realtime.rs` as
`measure_the_grant_beside_a_fork_bomb`, and its source is under "The test
that measured" below, verbatim. It was also kept as
`qemu-realtime-scratch.rs` in the lane's log folder
(`realtimeplace-evidence-0424/`). It was run once, from the lane's tree:

```
cargo test --locked -p atomos-cli --features qemu --test qemu \
    -- realtime::measure_the_grant_beside_a_fork_bomb --exact --nocapture
```

For each storm, as root in the guest:

1. Read the grant's main PID, slice and `InvocationID`, and find its
   canary thread (`comm` = `canary`).
2. Set `kernel.sched_schedstats=1` and reset the canary's
   `/proc/<pid>/task/<tid>/sched`.
3. Start the four bomb units.
4. Wait until a bomb unit's `pids.events` says `max`, meaning the bomb met
   its bound (within 1 to 2 s in every storm).
5. Call the grant 20 times, timing each with `date +%s%N`:

   ```
   timeout 30 busctl --system --timeout=750ms call org.freedesktop.RealtimeKit1 \
       /org/freedesktop/RealtimeKit1 org.freedesktop.DBus.Properties Get ss \
       org.freedesktop.RealtimeKit1 MaxRealtimePriority
   ```

6. Wait until 15 s after the start, then read the canary's `wait_max`.
7. Kill the bomb units (`cgroup.kill`), stop them, and read `wait_max`
   again after 3 s.
8. Read the grant's journal since the start for `the canary went unheard`,
   the kernel's for `killed process`, and the `InvocationID` again.

`busctl get-property` is not used: it waits the bus's 25 s whatever
`--timeout=` says. This was measured locally on systemd 257:
`get-property --timeout=1us` answered, while `call` with the same bound
ended with "Connection timed out". The first run (below) used it, and its
calls hung for up to 25 s.

## Raw readings

From `qemu-measure.log`, one line a storm. "Late" counts the calls that
`busctl` ended unanswered. "Wait" is the canary's longest wait to run while
the bomb ran. "Unheard" is what the grant's journal said.

| Storm | Side | Late of 20 | Slowest ms | Wait ms | Unheard | Kernel OOM kills |
| ---: | --- | ---: | ---: | ---: | --- | ---: |
| 0 | workload | 0 | 1,865 | 633.0 | 826 ms | 0 |
| 1 | base | 0 | 32 | 0.015 | -- | 0 |
| 2 | workload | 20 | 1,474 | 276.0 | 750 ms | 0 |
| 3 | base | 0 | 19 | 0.020 | -- | 0 |
| 4 | workload | 20 | 976 | 184.0 | 922 ms | 0 |
| 5 | base | 0 | 23 | 0.027 | -- | 0 |
| 6 | workload | 19 | 1,254 | 252.0 | -- | 0 |
| 7 | base | 0 | 27 | 0.027 | -- | 0 |
| 8 | workload | 0 | 552 | 200.0 | -- | 0 |
| 9 | base | 0 | 27 | 0.971 | -- | 0 |
| 10 | workload | 1 | 769 | 886.0 | -- | 0 |
| 11 | base | 0 | 26 | 0.000 | -- | 0 |
| 12 | workload | 20 | 1,419 | 558.6 | 847 ms | 0 |
| 13 | base | 0 | 25 | 0.300 | -- | 0 |
| 14 | workload | 17 | 1,304 | 961.3 | 904 ms | 1 |
| 15 | base | 0 | 23 | 0.000 | -- | 0 |
| 16 | workload | 19 | 1,514 | 953.4 | -- | 0 |
| 17 | base | 0 | 31 | 2.744 | -- | 0 |
| 18 | workload | 20 | 1,514 | 640.0 | -- | 0 |
| 19 | base | 0 | 20 | 0.552 | -- | 0 |
| 20 | workload | 0 | 412 | 15.7 | -- | 0 |
| 21 | base | 0 | 52 | 0.030 | -- | 0 |
| 22 | workload | 20 | 1,383 | 1,181.2 | 909 ms | 0 |
| 23 | base | 0 | 21 | 4.080 | -- | 0 |
| 24 | workload | 11 | 1,162 | 756.0 | 911 ms | 0 |
| 25 | base | 0 | 24 | 4.200 | -- | 0 |
| 26 | workload | 0 | 331 | 8.2 | -- | 0 |
| 27 | base | 0 | 38 | 0.313 | -- | 0 |
| 28 | workload | 16 | 871 | 476.0 | -- | 0 |
| 29 | base | 0 | 24 | 0.589 | -- | 0 |
| 30 | workload | 5 | 17,375 | 959.2 | -- | 0 |
| 31 | base | 0 | 21 | 1.786 | -- | 0 |
| 32 | workload | 20 | 17,376 | 592.0 | -- | 1 |
| 33 | base | 0 | 48 | 1.451 | -- | 0 |
| 34 | workload | 20 | 1,302 | 549.6 | 818 ms | 0 |
| 35 | base | 0 | 27 | 0.007 | -- | 0 |
| 36 | workload | 17 | 3,853 | 665.8 | 849 ms | 0 |
| 37 | base | 0 | 67 | 0.293 | -- | 0 |
| 38 | workload | 20 | 782 | 456.2 | 941 ms | 0 |
| 39 | base | 0 | 40 | 0.562 | -- | 0 |

In every storm:
- the grant was the same run at the end as at the start;
- the grant had granted its two threads;
- the workload held 6,058 to 7,907 tasks at the 15th second.

Every call's wall time is in the log.

**The first run** (`qemu-measure-1.log`) used `get-property`, and was
stopped after two storms:
- Storm 0, workload: 8 of 20 calls failed, the slowest after 25,052 ms.
  The grant's run ended, and the kernel killed 6 processes for memory in
  that storm.
- Storm 1, base: 0 of 20 failed, slowest 34 ms, the canary's longest wait
  3.2 ms.

## Reading

- **Where it stands decides it.** All 20 base storms answered every call,
  with the canary's longest wait at most 4.2 ms. Of the 20 workload storms:
  - 16 left calls unanswered;
  - 10 found the canary unheard, which demoted the sound server's threads
    and refused grants for 300 s, the train's failure;
  - in 14 the canary waited more than half its bound.
- **Why.** A slice is given its share of the processors as a whole, and
  `Nice=-20` counts only among the threads of the grant's own group. In the
  workload the grant shares the workload's share (`CPUWeight=100`) with
  thousands of the bomb's processes. In the base, `base.slice`'s 1,000
  against the workload's 100 keeps the base ahead (decision 0152 §3).
  - Memory is a second way. In the first run the grant's run ended beside
    the kernel's killing for memory, which in the base the base's floor
    keeps from it.
  - This was not measured apart from the processors here. The runs that
    tried to, on the VMs themselves, are set aside below.
- **The journal says less than happened.** Storms 10, 16, 18, 30 and 32
  waited 592 to 959 ms with no "unheard" line, where a wait past 500 ms
  beside a cheep of 250 ms is a silence past 750. The reverse holds too:
  storms 2 and 4 said the canary unheard with its longest wait at 276 and
  184 ms. `wait_max` is the longest single wait, and a silence can be made
  of several waits, or of the canary's own turns cut short. A watchdog look more than
  twice the cheep after its last is taken for a machine that stood still,
  and the silence counts afresh (`Watchdog::looks`). A watchdog held up
  beside the bomb (it shares the bomb's kernel: forks, process table)
  therefore misses some of the silence. This is a reading, not measured
  apart.
  - For the claim this means that the grant's place is held first, from
    the kernel's own word (`/proc/<pid>/cgroup`). Its calls and its journal
    come after.
- **Calls past the bus client's bound.** The calls of 17.4 s (storms 30
  and 32) ended long after `--timeout=750ms`. `busctl` itself ran slowly to
  its end, beside the bomb. In the base no call took more than 67 ms.
- **After the bomb.** Once, in base storm 25, the canary's longest wait
  read after the bomb was killed and stopped was 1,564 ms, with no
  "unheard" line. Killing some 6,700 processes at once is a likely cause,
  but it was not measured apart. It is outside the claim's window, which
  ends before the bomb does.

## Runs set aside

Two runs on the build VMs themselves are **void**, and no figure of them
is used:
- `atomos-build13`, 14:43 until stopped;
- `atomos-build2`, 15:17 until stopped at about 15:56.

Each was a std-only program (`storm.rs`) that emulated the slices in
lane11's user manager. It ran a real fork bomb on a machine other lanes'
work shared, and it started its bombs as units outside its own run, so
stopping the run did not end them. Their captures are kept apart, under
`void-host-storms/`. A storm runs only inside a QEMU guest.

## Conclusion

The grant of realtime scheduling stands in the base's agent layer
(`base-agent.slice`). Decision 0253 §6 is amended so, and roadmap row
M22.461 records it. The claim `exhaustion:realtime_grant_beside_fork_bomb` holds
it there beside the catalogue's fork bomb, in this order:
1. its process's cgroup below `base.slice`;
2. 20 calls, each within 750 ms;
3. the same run, the bomb still running;
4. no "unheard" line.

The canary's 750 ms and 300 s stay.

## The test that measured

Added after the realtime test in `crates/atomos-cli/tests/qemu/realtime.rs`
of tree `fbcd013c92` with this block's change, run as above. It uses the
helpers of `crates/atomos-cli/tests/acceptance/realtime.rs` as they stand
there:

```rust
// Measurement 0424: the grant's canary beside a fork bomb, 20 storms a side.
#[test]
#[expect(clippy::print_stdout, reason = "a measurement's readings")]
fn measure_the_grant_beside_a_fork_bomb() {
    let at = workspace();
    let seated = a_seated_desktop(&at);
    println!(
        "MEASURE kernel {}",
        seated.as_root("uname -r; nproc; sysctl -w kernel.sched_schedstats=1")
    );
    for storm in 0..40 {
        let side = if storm % 2 == 0 { "workload" } else { "base" };
        let placed = seated.as_root(&format!(
            "drop=/run/systemd/system/atomos-realtime.service.d; \
             if [ {side} = workload ]; then mkdir -p $drop && printf '[Service]\\nSlice=workload.slice\\n' > $drop/90-measure.conf; \
             else rm -f $drop/90-measure.conf; fi; systemctl daemon-reload; systemctl restart atomos-realtime.service; \
             systemctl show -P Slice atomos-realtime.service"
        ));
        seated.as_ada("systemctl --user restart pipewire.service pipewire-pulse.service; sleep 2");
        let said = seated.as_root(&format!(
            "set -u; side={side}; pid=$(systemctl show -P MainPID atomos-realtime.service); \
             slice=$(systemctl show -P Slice atomos-realtime.service); \
             inv=$(systemctl show -P InvocationID atomos-realtime.service); \
             canary=; for t in /proc/$pid/task/*; do [ \"$(cat $t/comm)\" = canary ] && canary=${{t##*/}}; done; \
             sysctl -q -w kernel.sched_schedstats=1; echo 0 > /proc/$pid/task/$canary/sched; \
             granted=$(journalctl -b -q -o cat _PID=$pid | grep -c 'granted SCHED_RR'); \
             since=$(date +%s); \
             for k in 1 2 3 4; do systemd-run --quiet --unit=atomos-measure-bomb-$k --slice=workload.slice \
             /usr/bin/bash -c 'exec 2>/dev/null; bomb() {{ bomb | bomb & }}; bomb; while :; do wait; done'; done; \
             met=0; for i in $(seq 150); do met=$(cat /sys/fs/cgroup/workload.slice/atomos-measure-bomb-*.service/pids.events 2>/dev/null \
             | awk '$1==\"max\"{{s+=$2}} END{{print s+0}}'); [ \"$met\" -gt 0 ] && break; sleep 0.2; done; \
             metat=$(( $(date +%s) - since )); late=0; slowest=0; walls=; \
             for call in $(seq 20); do a=$(date +%s%N); timeout 30 busctl --system --timeout=750ms call org.freedesktop.RealtimeKit1 \
             /org/freedesktop/RealtimeKit1 org.freedesktop.DBus.Properties Get ss org.freedesktop.RealtimeKit1 MaxRealtimePriority >/dev/null 2>&1 || late=$((late+1)); \
             b=$(( ($(date +%s%N) - a) / 1000000 )); [ $b -le $slowest ] || slowest=$b; walls=\"$walls $b\"; done; \
             while [ $(( $(date +%s) - since )) -lt 15 ]; do sleep 0.5; done; \
             tasks=$(cat /sys/fs/cgroup/workload.slice/pids.current); \
             wait_max=$(sed -n 's/^.*wait_max *: *//p' /proc/$pid/task/$canary/sched 2>/dev/null); \
             for k in 1 2 3 4; do echo 1 > /sys/fs/cgroup/workload.slice/atomos-measure-bomb-$k.service/cgroup.kill 2>/dev/null; done; \
             timeout 60 systemctl stop 'atomos-measure-bomb-*'; systemctl reset-failed 'atomos-measure-bomb-*' 2>/dev/null; sleep 3; \
             wait_after=$(sed -n 's/^.*wait_max *: *//p' /proc/$pid/task/$canary/sched 2>/dev/null); \
             unheard=$(journalctl -b -q --since @$since -u atomos-realtime.service -o cat | grep -F 'canary went unheard' | tr '\\n' '|'); \
             killed=$(journalctl -b -q --since @$since -u atomos-realtime.service -o cat | grep -c 'killed by the OOM killer'); \
             oom=$(journalctl -b -q --since @$since -k -o cat | grep -c -i 'killed process'); \
             inv2=$(systemctl show -P InvocationID atomos-realtime.service); \
             echo \"MEASURE storm={storm} side=$side slice=$slice granted=$granted met=$met met_after_s=$metat tasks=$tasks late=$late slowest_ms=$slowest \
             canary_wait_max_ms_bomb=${{wait_max:-gone}} canary_wait_max_ms_after=${{wait_after:-gone}} grant_oom_killed=$killed oom_kills=$oom \
             same_run=$([ \"$inv\" = \"$inv2\" ] && echo yes || echo no) walls_ms=$walls unheard=$unheard\""
        ));
        println!("MEASURE placed {placed}");
        println!("{said}");
    }
}
```
