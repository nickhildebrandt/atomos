# 0423 -- Force Quit by the manager or by the kernel, on a flooded bus

**Date:** 2026-12-26
**Question:** Where the person's Force Quit ends an app's whole unit
(roadmap M22.460), which of the two ways a running compositor has without
starting a program empties the unit soonest while the session's bus is
flooded: asking the person's service manager on the connection it holds
(`org.freedesktop.systemd1.Manager.KillUnit`, `all`, `SIGKILL`), or
writing the unit's `cgroup.kill` itself?
**Answer:** **`cgroup.kill`.** On a quiet bus both emptied a unit of a
thousand and one processes in 8.6 to 11.4 ms. Under a flood of the
session's bus by 256 connections, `KillUnit` was answered and the unit
empty after 3.1 to 3.3 s -- its call queued behind the flood --, the
kernel's write after 8.4 to 9.0 ms, unchanged; for a unit whose processes
fork without end, 4.6 to 4.8 s against 8.9 to 17.4 ms. The write needs
neither the bus nor the manager, and no process forked meanwhile escapes
it. The compositor ends an app's unit by `cgroup.kill` alone
(`atomos-compositor`'s `desktop::termination`).

---

## Setup

- atomos-build14 (Azure, 64 processors), Debian 13's systemd 257.13 and
  its session bus, dbus-daemon (`/usr/bin/dbus-daemon`), Linux 6.12.122;
  the lane's own user (lane09) and its service manager, as a person's
  manager runs apps.
- The probe, one program built `--release` with `atomos-dbus` as an
  example of `atomos-compositor` for the run alone, never committed; its
  source and the commands that ran it are in the appendix:
  - the target, a transient unit of the person's manager in `app.slice`
    (`systemd-run --user --slice=app.slice`, `TasksMax=6000`): one process
    that starts a thousand children, all asleep (`storm`), or eight that
    each start one more every millisecond until the unit's tasks are
    bounded (`bomb`, 1,031 to 1,513 processes when killed);
  - its group's `cgroup.procs` read until it holds them all, then the
    kill: `KillUnit` on a connection opened before, its answer awaited,
    or `1` written to the unit's `cgroup.kill`; then `cgroup.events` read
    every 200 microseconds until `populated 0`;
  - the flood, a unit of its own: 256 connections to the session's bus,
    each with 32 calls of the manager's `ListUnits` in flight, read and
    sent again without end -- a storm of an app's processes on the bus.
- Ten rounds of the thousand children and four of the forking unit, the
  two ways alternating, first on the quiet bus, then under the flood
  (load 6.6 quiet, 28.9 under the flood).

## Readings

Milliseconds from the kill's start; "answered" is `KillUnit`'s answer or
the write's return, "empty" `populated 0`. Every unit was empty in every
round.

| Bus | Target | Way | Answered | Empty |
| --- | --- | --- | --- | --- |
| quiet | 1,001 asleep | `KillUnit` | 3.9 to 4.5 | 8.9 to 11.4 |
| quiet | 1,001 asleep | `cgroup.kill` | 3.5 to 4.6 | 8.6 to 10.4 |
| quiet | forking | `KillUnit` | 2.7 to 7.5 | 8.2 to 12.8 |
| quiet | forking | `cgroup.kill` | 2.2 to 2.8 | 8.3 to 29.0 |
| flooded | 1,001 asleep | `KillUnit` | 3,110 to 3,253 | 3,114 to 3,257 |
| flooded | 1,001 asleep | `cgroup.kill` | 3.0 to 3.8 | 8.4 to 9.0 |
| flooded | forking | `KillUnit` | 4,569 to 4,682 | 4,624 to 4,751 |
| flooded | forking | `cgroup.kill` | 1.3 to 2.1 | 8.9 to 17.4 |

## Reading it

- The kernel's write costs the same on either bus: it asks nobody. The
  call costs what the bus's queue in front of it costs, which an app's
  storm on the bus sets: a person who chose Force Quit to end that storm
  would wait for it. A bus whose daemon or manager hangs would answer
  never; the write does not depend on either.
- A unit forking without end is emptied by one write: `cgroup.kill`
  kills every process of the group and its descendants and keeps a
  fork during the kill from escaping it (the kernel's
  `cgroup_kill`, Linux 5.14).
- The person's manager makes each of its units' groups the person's own,
  so the compositor, which runs as the person, may write the file; its
  unit's read-only view of the control groups (`ProtectControlGroups=`)
  is lifted for the person's manager's subtree alone (the desktop
  module's session unit).

## What it does not show

- The figures are a build machine's, not the test laptop's; the times
  that matter to a person are judged as liveness in the tests (rule 45):
  the desktop QEMU machine ends an app's unit of a thousand processes
  through the close dialog and waits for its manager to say it ended; the
  compositor's own tests, which reach nothing of the machine they run on,
  hold that the write goes to the app's group and to no other.
- No test forks without end: the kernel's guarantee that a fork during
  the kill does not escape it is the kernel's, and this measurement's
  forking rounds read it.
- One flood's shape: calls to the manager. A flood that fills the
  daemon's queues with signals or with calls to one another app would
  delay `KillUnit` in its own way; it delays the write in none.

## Appendix: the probe and how it ran

Saved as `crates/atomos-compositor/examples/forcequit_probe.rs` for the
run, then removed. Run on the build machine as the lane's own user, whose
service manager and session bus it used (`P` is the built program):

```sh
cargo build --locked --release -p atomos-compositor --example forcequit_probe
P=$CARGO_TARGET_DIR/release/examples/forcequit_probe
timeout 1200 $P measure 10 both storm
timeout 600 $P measure 4 both bomb
systemd-run --user --quiet --collect --unit=fqp-flood -p RuntimeMaxSec=1500 -- $P flood 256
sleep 10
timeout 1200 $P measure 10 both storm
timeout 600 $P measure 4 both bomb
systemctl --user stop fqp-flood.service
```

```rust
// SPDX-License-Identifier: GPL-3.0-or-later
// Measurement probe of measurement 0423: KillUnit through
// an open connection to the person's manager against the unit's cgroup.kill,
// with and without a flood of the session bus.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;

fn hold() -> ! {
    loop {
        std::thread::park();
    }
}

fn storm(count: usize) -> ! {
    let exe = std::env::current_exe().expect("exe");
    for _ in 0..count {
        Command::new(&exe).arg("hold").spawn().expect("child");
    }
    hold()
}

/// Children that keep forking: each child starts one more after 1 ms, up to
/// the unit's TasksMax.
fn bomb() -> ! {
    let exe = std::env::current_exe().expect("exe");
    for _ in 0..8 {
        let _ = Command::new(&exe).arg("bomb-child").spawn();
    }
    hold()
}

fn bomb_child() -> ! {
    let exe = std::env::current_exe().expect("exe");
    loop {
        std::thread::sleep(Duration::from_millis(1));
        let _ = Command::new(&exe).arg("bomb-child").spawn();
    }
}

fn bus() -> String {
    std::env::var("DBUS_SESSION_BUS_ADDRESS").expect("bus")
}

fn manager_call(member: &str, body: Vec<atomos_dbus::value::Value>) -> Message {
    Message::method_call("/org/freedesktop/systemd1", member)
        .and_then(|m| m.with_interface("org.freedesktop.systemd1.Manager"))
        .and_then(|m| m.with_destination("org.freedesktop.systemd1"))
        .and_then(|m| m.with_body(body))
        .expect("message")
}

/// `threads` connections, each with 32 ListUnits calls in flight, forever.
fn flood(threads: usize) -> ! {
    for _ in 0..threads {
        std::thread::spawn(|| {
            let Ok(mut connection) = Connection::open(&bus(), Duration::from_secs(30)) else {
                return;
            };
            let call = manager_call("ListUnits", Vec::new());
            loop {
                for _ in 0..32 {
                    if connection.send(&call, Duration::from_secs(30)).is_err() {
                        return;
                    }
                }
                for _ in 0..32 {
                    if connection.receive(Duration::from_secs(30)).is_err() {
                        return;
                    }
                }
            }
        });
    }
    hold()
}

fn uid() -> u32 {
    let status = std::fs::read_to_string("/proc/self/status").expect("status");
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|l| l.split_whitespace().next())
        .and_then(|u| u.parse().ok())
        .expect("uid")
}

fn group(unit: &str) -> PathBuf {
    let uid = uid();
    PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}"
    ))
}

fn procs(group: &Path) -> usize {
    std::fs::read_to_string(group.join("cgroup.procs"))
        .map(|t| t.lines().count())
        .unwrap_or(0)
}

fn populated(group: &Path) -> bool {
    std::fs::read_to_string(group.join("cgroup.events"))
        .map(|t| t.lines().any(|l| l == "populated 1"))
        .unwrap_or(false)
}

fn start(unit: &str, mode: &[&str]) {
    let exe = std::env::current_exe().expect("exe");
    let status = Command::new("systemd-run")
        .args([
            "--user",
            "--quiet",
            "--collect",
            &format!("--unit={unit}"),
            "--slice=app.slice",
            "-p",
            "RuntimeMaxSec=600",
            "-p",
            "TasksMax=6000",
            "--",
        ])
        .arg(&exe)
        .args(mode)
        .status()
        .expect("systemd-run");
    assert!(status.success(), "systemd-run {unit}");
}

fn wait_empty(group: &Path, bound: Duration) -> Option<Duration> {
    let start = Instant::now();
    while start.elapsed() < bound {
        if !populated(group) {
            return Some(start.elapsed());
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    None
}

fn measure(rounds: usize, way_filter: &str, target: &str) {
    let mut connection = Connection::open(&bus(), Duration::from_secs(30)).expect("open");
    let mut out = std::io::stdout();
    for round in 0..rounds {
        for way in ["killunit", "cgroupkill"] {
            if way_filter != "both" && way_filter != way {
                continue;
            }
            let unit = format!("fqp-{way}-{round}-{}.service", std::process::id());
            let group = group(&unit);
            match target {
                "storm" => {
                    start(&unit, &["storm", "1000"]);
                    let ready = Instant::now();
                    while procs(&group) < 1001 && ready.elapsed() < Duration::from_secs(120) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                _ => {
                    start(&unit, &["bomb"]);
                    let ready = Instant::now();
                    while procs(&group) < 1000 && ready.elapsed() < Duration::from_secs(120) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            }
            let before = procs(&group);
            let t0 = Instant::now();
            let mut answered = None;
            let mut said = String::new();
            if way == "killunit" {
                let call = manager_call(
                    "KillUnit",
                    vec![unit.as_str().into(), "all".into(), 9_i32.into()],
                );
                match connection.call(&call, Duration::from_secs(60)) {
                    Ok(_) => answered = Some(t0.elapsed()),
                    Err(error) => said = format!("{error:?}"),
                }
            } else {
                match std::fs::write(group.join("cgroup.kill"), "1") {
                    Ok(()) => answered = Some(t0.elapsed()),
                    Err(error) => said = format!("{error}"),
                }
            }
            let empty = wait_empty(&group, Duration::from_secs(60)).map(|_| t0.elapsed());
            let left = procs(&group);
            let _ = writeln!(
                out,
                "{target}\t{way}\t{round}\tbefore={before}\tanswered_ms={}\tempty_ms={}\tleft={left}\t{said}",
                answered.map_or("none".to_owned(), |d| format!("{:.3}", d.as_secs_f64() * 1000.0)),
                empty.map_or("none".to_owned(), |d| format!("{:.3}", d.as_secs_f64() * 1000.0)),
            );
            let _ = out.flush();
            let _ = Command::new("systemctl")
                .args(["--user", "stop", &unit])
                .status();
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("hold") => hold(),
        Some("storm") => storm(args[2].parse().expect("count")),
        Some("bomb") => bomb(),
        Some("bomb-child") => bomb_child(),
        Some("flood") => flood(args[2].parse().expect("threads")),
        Some("measure") => measure(
            args[2].parse().expect("rounds"),
            &args[3],
            &args[4],
        ),
        _ => eprintln!("usage"),
    }
}
```
