# 0533 -- The settings daemon's sound client, base against change

**Date:** 2026-12-29
**Question:** What does moving the settings daemon's sound from
`atomos-pulseaudio` (PipeWire's `PulseAudio` server, `pulse/native`) to
`atomos-pipewire` (PipeWire's own protocol, `pipewire-0`) cost or save in
the daemon's memory, its wakeups at rest and its work while a person drags
the volume slider (roadmap M22.732, decision 0241 as amended 2026-12-29;
review of block pipewireonly, finding 5, the coordinator's ruling (a))?
**Answer:** **At rest nothing changes; a drag costs about the same; the
client's code costs about 330 KiB more.** Over 60 s at rest neither
client wakes once (0 rounds, one context switch: the measurement's own
start). A drag of 100 levels in 2 s takes 201 rounds on the change in
each of three runs, 201 to 299 on the base, and 10.1 to 13.8 ms of
processor time on the change against 6.0 to 13.1 ms on the base -- within
each other's spread. Both wake once more ten seconds after the last
change: a level asked is shown at once and held until the server says it
or the answer's bound (the daemon's `ANSWER`) passes, and a server with
no session manager never says it. The process's resident memory once the sound is read is
2,596 to 2,720 KiB on the change against 2,288 to 2,308 KiB on the base
(+300 to +430 KiB), all of it the program's code: the anonymous memory is
the same, 252 to 264 KiB against 256 to 260 KiB, and the release binary
of the measuring program is 877,432 bytes against 545,472 bytes
(+324 KiB) -- `atomos-pipewire` reads every interface of the protocol and
links `atomos-json`, where `atomos-pulseaudio` read one protocol's
packets. PipeWire's `PulseAudio` server, which the base's client needed,
still runs in every session for the programs that link libpulse
(measurement 0186: 3.1 to 3.3 MiB a session); what it would save leaving
is the follow-up browsersound's to measure. The time from a key to the
level heard is the QEMU case's, with WirePlumber, in 03-quicksettingsqemu.

## Input

The block pipewireonly's tree as it stood at fix round 1 (staged on
`fb96b963e00`, the review's mends to the sound graph in), and its base
`fb96b963e00`, laid by `git archive` beside it. One program, built twice
with the workspace's release profile -- once against the base's
`atomos-settingsd` (feature `base`), once against the change's (feature
`change`) -- drives `atomos_settingsd::sound::connection::Connection`, the
daemon's sound connection, exactly as the daemon's loop does: `poll(2)` on
its descriptor until it is ready or its next deadline is due, then
`serve`. The two `Connection`s have the same interface; the base's is
given the `PulseAudio` socket, the change's the runtime directory.

The daemon measured against is PipeWire 1.4.2 (Debian 13's, as
`ci/host-setup.sh` installs it) on a runtime directory of the run's own,
with the configuration of the change's `tests/sound_server.rs` -- two
null sinks, a null source, the `default` metadata in JSON, a dummy driver
-- and PipeWire's `PulseAudio` module besides, so that both clients meet
the same daemon. No session manager runs.

The measuring program, outside the tree (it is no part of atomos):

```rust
// The settings daemon's sound connection measured against PipeWire's own
// daemon: memory once settled, wakeups at rest, and the work of a slider's
// drag. Built twice: against the base's atomos-settingsd (feature `base`,
// atomos-pulseaudio through pipewire-pulse) and against the change's
// (atomos-pipewire on pipewire-0). Arguments: the runtime directory where
// the daemon runs, the seconds at rest.

use std::path::PathBuf;
use std::time::{Duration, Instant};

#[cfg(feature = "base")]
use atomos_pulseaudio::Direction;
#[cfg(not(feature = "base"))]
use atomos_pipewire::sound::Direction;
use atomos_settingsd::sound::Change;
use atomos_settingsd::sound::connection::Connection;
use atomos_syscall::event::{PollFd, poll};
use atomos_syscall::time::Timespec;

fn status(key: &str, file: &str) -> u64 {
    let text = std::fs::read_to_string(file).expect("read");
    text.lines()
        .find_map(|line| line.strip_prefix(key))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

/// Run time in ns and timeslices of the process's one thread.
fn sched() -> (u64, u64) {
    let text = std::fs::read_to_string("/proc/thread-self/schedstat").expect("schedstat");
    let mut words = text.split_whitespace().map(|word| word.parse::<u64>().expect("a number"));
    let run = words.next().expect("run");
    let _wait = words.next();
    (run, words.next().expect("slices"))
}

fn switches() -> u64 {
    status("voluntary_ctxt_switches:", "/proc/thread-self/status")
        + status("nonvoluntary_ctxt_switches:", "/proc/thread-self/status")
}

/// One round: waited on until ready or `until`, then served. Whether the
/// wait ended by the descriptor.
fn round(connection: &mut Connection, until: Instant) -> bool {
    let now = Instant::now();
    let mut wait = until.saturating_duration_since(now);
    if let Some(longest) = connection.longest(now) {
        wait = wait.min(longest);
    }
    let ready = match connection.watched() {
        Some((descriptor, flags)) => {
            let mut fds = [PollFd::new(&descriptor, flags)];
            atomos_syscall::io::retry_on_intr(|| poll(&mut fds, Some(&Timespec::from(wait))))
                .expect("poll")
                > 0
        }
        None => {
            std::thread::sleep(wait);
            false
        }
    };
    connection.serve(Instant::now(), &mut std::io::stdout());
    ready
}

fn main() {
    let mut arguments = std::env::args().skip(1);
    let runtime = PathBuf::from(arguments.next().expect("the runtime directory"));
    let rest = Duration::from_secs(arguments.next().expect("seconds").parse().expect("a number"));
    #[cfg(feature = "base")]
    let place = runtime.join("native");
    #[cfg(not(feature = "base"))]
    let place = runtime;
    let started = Instant::now();
    let mut connection = Connection::start(
        &place,
        (Duration::from_millis(50), Duration::from_secs(1)),
        Duration::from_secs(10),
        started,
        &mut std::io::stdout(),
    );
    // Settled: the sound read, nothing waited for.
    let deadline = started + Duration::from_secs(20);
    let mut rounds = 0;
    while !(connection.snapshot().is_some() && connection.longest(Instant::now()).is_none()) {
        assert!(Instant::now() < deadline, "not settled");
        round(&mut connection, deadline);
        rounds += 1;
    }
    let settled = started.elapsed();
    println!("settle_ms {} settle_rounds {rounds}", settled.as_millis());
    let memory = |phase: &str| {
        println!(
            "{phase} rss_kib {} hwm_kib {} anon_kib {} pss_kib {}",
            status("VmRSS:", "/proc/self/status"),
            status("VmHWM:", "/proc/self/status"),
            status("Anonymous:", "/proc/self/smaps_rollup"),
            status("Pss:", "/proc/self/smaps_rollup"),
        );
    };
    memory("settled");
    // At rest.
    let (run, slices) = sched();
    let switched = switches();
    let end = Instant::now() + rest;
    let mut woke = 0;
    while Instant::now() < end {
        round(&mut connection, end);
        woke += 1;
    }
    let (run_after, slices_after) = sched();
    println!(
        "rest_s {} rounds {} switches {} slices {} cpu_us {}",
        rest.as_secs(),
        woke - 1,
        switches() - switched,
        slices_after - slices,
        (run_after - run) / 1000
    );
    // One change: asked, then until nothing is waited for.
    for level in [40_u8, 60] {
        let asked = Instant::now();
        let refused = connection
            .ask(&Change::Volume(Direction::Output, level), asked, &mut std::io::stdout())
            .is_err();
        let deadline = asked + Duration::from_secs(60);
        let mut rounds = 0;
        while connection.longest(Instant::now()).is_some() && Instant::now() < deadline {
            round(&mut connection, deadline);
            rounds += 1;
        }
        println!(
            "single level {level} refused {refused} rounds {rounds} answered_after_ms {}",
            asked.elapsed().as_millis()
        );
    }
    // A drag: a level asked every 20 ms, a hundred times, then until
    // nothing is waited for.
    let (run, slices) = sched();
    let switched = switches();
    let dragged = Instant::now();
    let mut rounds = 0;
    let mut refused = 0;
    for step in 0..100_u32 {
        let level = u8::try_from(20 + step % 50).expect("a level");
        if connection
            .ask(&Change::Volume(Direction::Output, level), Instant::now(), &mut std::io::stdout())
            .is_err()
        {
            refused += 1;
        }
        let next = dragged + Duration::from_millis(20 * u64::from(step + 1));
        while Instant::now() < next {
            round(&mut connection, next);
            rounds += 1;
        }
    }
    let asked = Instant::now();
    let deadline = asked + Duration::from_secs(60);
    while connection.longest(Instant::now()).is_some() && Instant::now() < deadline {
        round(&mut connection, deadline);
        rounds += 1;
    }
    let (run_after, slices_after) = sched();
    println!(
        "drag_asks 100 refused {refused} rounds {rounds} switches {} slices {} cpu_us {} drag_ms {} answered_after_ms {}",
        switches() - switched,
        slices_after - slices,
        (run_after - run) / 1000,
        asked.duration_since(dragged).as_millis(),
        asked.elapsed().as_millis()
    );
    memory("dragged");
}
```

Its manifest, `TREE` the tree measured:

```toml
[package]
name = "measure-sound"
version = "0.0.0"
edition = "2024"
publish = false

[workspace]

[features]
base = ["dep:atomos-pulseaudio"]
change = ["dep:atomos-pipewire"]

[dependencies]
atomos-settingsd = { path = "TREE/crates/atomos-settingsd" }
atomos-syscall = { path = "TREE/crates/atomos-syscall" }
atomos-pulseaudio = { path = "TREE/crates/atomos-pulseaudio", optional = true }
atomos-pipewire = { path = "TREE/crates/atomos-pipewire", optional = true }

[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
panic = "abort"
overflow-checks = true
```

## Hardware

`atomos-build2`: AMD EPYC 9V45, 64 cores, 252 GiB, Linux
6.12.122+deb13-cloud-amd64; rustc 1.101.0. Load per core at the start
1.59 of 64 (other lanes' work), which the processor times carry.

## Command lines

Run by `vm-run.sh <tree> -- env MEASURE=<the program, tar.gz base64> SCRIPT=<below> bash -c 'eval "$SCRIPT"'`
on 2026-12-29 13:07 (run `atomos-pipewireonly-run-20261229T130715-2925329`):

```sh
set -e
mkdir -p target/measure && cd target/measure
rm -rf base drv-base drv-change src Cargo.toml.in pipewire.conf.in
echo "$MEASURE" | base64 -d | tar xz
mkdir base && git -C ../.. archive fb96b963e00 | tar -x -C base
for v in base change; do
  mkdir drv-$v; cp -r src drv-$v/
  if [ $v = base ]; then tree=$PWD/base; else tree=$(cd ../.. && pwd); fi
  sed "s#TREE#$tree#g" Cargo.toml.in > drv-$v/Cargo.toml
  cp $tree/Cargo.lock drv-$v/Cargo.lock
  (cd drv-$v && CARGO_TARGET_DIR=$PWD/target nice -n 19 timeout 2400 cargo build --release --offline --features $v 2>&1 | tail -3)
  ls -l drv-$v/target/release/measure-sound
done
for i in 1 2 3; do for v in base change; do
  r=$PWD/run-$v-$i; rm -rf $r; mkdir -p $r
  sed "s#RUNTIME#$r#g" pipewire.conf.in > $r/pipewire.conf
  env -u PIPEWIRE_REMOTE -u PULSE_SERVER XDG_RUNTIME_DIR=$r PIPEWIRE_RUNTIME_DIR=$r DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent pipewire -c $r/pipewire.conf > $r/daemon.log 2>&1 &
  pw=$!
  timeout 20 bash -c "until [ -S $r/pipewire-0 ] && [ -S $r/native ]; do sleep 0.1; done"
  echo "== $v $i"
  timeout 200 ./drv-$v/target/release/measure-sound $r 60 || echo "FAILED $?"
  kill $pw; wait $pw || true
done; done
echo MEASUREDONE
```

## Raw numbers

Settled: the sound read, nothing waited for. Rest: 60 s with nothing
changing. Drag: a level asked every 20 ms, 100 times, then until the
answer's deadline has passed. `rounds` are waits that ended; `slices` the
scheduler's timeslices of the one thread; `cpu` its run time.

| Run | RSS settled KiB | Anonymous KiB | PSS KiB | Rest: rounds, switches | Drag: rounds | Drag: cpu ms | Drag: waited after the last, ms |
| --- | --- | --- | --- | --- | --- | --- | --- |
| base 1 | 2,288 | 260 | 618 | 0, 1 | 246 | 11.6 | 10,027 |
| change 1 | 2,684 | 256 | 964 | 0, 1 | 201 | 13.8 | 10,027 |
| base 2 | 2,296 | 260 | 617 | 0, 1 | 299 | 13.1 | 10,027 |
| change 2 | 2,596 | 252 | 965 | 0, 1 | 201 | 10.1 | 10,030 |
| base 3 | 2,308 | 256 | 613 | 0, 1 | 201 | 6.0 | 10,030 |
| change 3 | 2,720 | 256 | 969 | 0, 1 | 201 | 13.2 | 9,986 |

After the drag the resident memory grew by 0 KiB on the base and 8 KiB on
the change; the anonymous memory by 0 and 8 KiB.

A probe of one change at rest (run `atomos-pipewireonly-run-20261229T131814-3713058`,
the same program with each line of the journal printed): each client
takes two rounds for one level asked -- the answer, then the end of the
level's hold ten seconds later -- and neither ends its session.

## Conclusion

- The change keeps the daemon silent at rest (R22.5): no wakeup in 60 s,
  as the base.
- A slider's drag costs the change no more rounds than the base, and a
  processor time within the base's spread.
- The change's client costs about 330 KiB more of code in the daemon. It
  is the one client the owner's ruling D-20261229-0241-2 keeps, which the
  access agent and the portal's camera link already, so the code is shared
  on the system but not within the settings daemon's process. To check:
  a later change that makes `atomos-pipewire` smaller for a client that
  reads the sound alone is measured by the same program.
- Both clients wake once when a level's hold ends, ten seconds after a
  change, where the server never says the level -- here, with no session
  manager. Where WirePlumber applies the level, the server's word ends
  the hold earlier; 03-quicksettingsqemu reads it on a booted machine.
  It is no regression of this change.
