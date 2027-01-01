// SPDX-License-Identifier: Apache-2.0

//! The start of an app, measured stage by stage, and what the control
//! group hierarchy's `favordynmods` gains and costs (measurement 0216,
//! rule R22.51; SP-5 of the desktop-quality study: `exec` to the first
//! buffer's `wl_callback.done`, warm at most 220 ms, cold at most 320 ms,
//! by its median).
//!
//! The app is the Clocks. Two ways of starting it are timed, alternating
//! run by run, each with the environment the session gives its apps (read
//! once from the session's own instance of the Clocks, opened as a
//! launcher opens it -- no app runs before its first use -- and then
//! stopped and masked for the boot, so that nothing starts it while the
//! ways are timed):
//!
//! - **spawned**: by a login of the person's, no unit at all -- the floor
//!   the other way is held to;
//! - **unit**: the system's service manager starts a unit of the person's
//!   (`User=`), read from its runtime directory, in the root-owned slice of
//!   the person's apps, `user-<uid>-app.slice`, confined as the image's own
//!   unit of the app is (decision 0239's baseline): the form a person's
//!   programs take once the service manager each person had is gone
//!   (D-20261223-0802, D-20261223-0822; roadmap M22.238) -- an app's unit
//!   in the image, never a transient one (decision 0238).
//!
//! The ways of the person's own service manager -- a unit it starts, and
//! the bus activation the launcher asked it for -- are not timed: they go
//! with that manager.
//!
//! The technique is a paired comparison: both ways run in each round, so
//! that the guest's state is shared within a round. The oracle is SP-5's
//! definition of the start and libwayland's own log of the protocol, never
//! a number this harness produced before.
//!
//! Each run: the instance stopped, three seconds idle (a click follows an
//! idle pause), the wall clock read right before the request (`date`,
//! microseconds), the request, then waits on the guest for each new
//! callback's `done` in the log, each followed by the stages read back,
//! until they hold the frame's: the job's start
//! (`InactiveExitTimestamp`), the main process's fork
//! (`ExecMainStartTimestamp`), and from libwayland's own log
//! (`WAYLAND_DEBUG=client`, stamped with `CLOCK_REALTIME` in microseconds
//! modulo 2^32) the first message, the toplevel, the first commit with a
//! buffer and the `done` of that commit's frame callback -- the perf lab's
//! oracle (`launch.py`), as measurements 0103 to 0168 used it. The
//! spawned app writes its log to a file, the unit's goes to the journal's
//! stream, as each would on the machine: the unit's share holds that
//! route. Cold runs drop the page cache first (root, `drop_caches=3`).
//!
//! **`favordynmods` is a word of the kernel's line**
//! ([`atomos_config::expectations::FAVOURED_DYNAMIC_MODIFICATIONS`]): a
//! boot either has it or not, and the measurement is taken in boots
//! alternated with and without it, each boot saying which it is by what
//! the kernel shows. In each boot the same guest also times the price the
//! kernel's documentation states, forks and exits made dearer: 2,000 fork,
//! exec and exit of `/bin/true` one at a time; as many such loops at once
//! as the guest has processors; and a build of one crate with as many jobs
//! as it has processors, by the toolchain the test was built with, copied
//! into the guest. At the end of each boot the hierarchy is remounted with
//! the option and without it, and what the kernel shows after each is
//! said: whether anything on a running machine takes the word away.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_config::expectations::{FAVOURED_DYNAMIC_MODIFICATIONS, FAVOURED_MOUNT_OPTION};
use atomos_config::schema::Target;
use atomos_qemu::machine;
use atomos_statistics::{Refused, Sample};

use super::alarms::{Desktop, a_desktop_with};
use super::booted::claim_held;
use super::desktop::its_hardware;
use super::desktop_apps::activations;

/// The desktop's claim that the hierarchy favours dynamic modifications.
const CLAIM: &str = "desktop:cgroup/favordynmods";

/// What starts every line of the measurement's output.
pub(crate) const MEASURED: &str = "MEASURED 0216";

/// Warm runs of each way, after one discarded.
const WARM: usize = 10;

/// Cold runs of each way.
const COLD: usize = 3;

/// Rounds of each price, after one discarded.
const ROUNDS: usize = 10;

/// Forks, execs and exits of `/bin/true` in one loop of a round.
const FORKS: u32 = 2000;

/// The crate the build price builds: one of the lock's, with no
/// dependency and no build script, so that the guest needs nothing but the
/// toolchain to build it.
const BUILT: &str = "regex-syntax";

/// The library a build of [`BUILT`] writes, which proves it built.
const BUILT_LIBRARY: &str = "libregex_syntax.rlib";

/// Where root lays what the price's build needs in the guest: a file
/// system of the measurement's own, the only one there programs may be
/// run from that root wrote.
const BENCH: &str = "/run/atomos-measured";

/// 2^32, libwayland's stamps' modulus in microseconds.
pub(crate) const WRAP: i64 = 1 << 32;

/// Keys of an app's environment that are its unit's own, which the
/// system's manager sets for each unit it starts: not carried over from
/// the session's instance.
const UNIT_OWN: [&str; 11] = [
    "INVOCATION_ID",
    "JOURNAL_STREAM",
    "MANAGERPID",
    "MANAGERPIDFDID",
    "SYSTEMD_EXEC_PID",
    "NOTIFY_SOCKET",
    "MEMORY_PRESSURE_WATCH",
    "MEMORY_PRESSURE_WRITE",
    "LISTEN_PID",
    "LISTEN_FDS",
    "LISTEN_FDNAMES",
];

/// How the app is asked to come up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// Spawned by a login of the person's, with the session's environment:
    /// no unit at all, the floor every other way is held to.
    Spawned,
    /// Started by the system's manager as a unit of the person's, in the
    /// root-owned slice of the person's apps.
    Unit,
}

impl Way {
    fn word(self) -> &'static str {
        match self {
            Self::Spawned => "spawned",
            Self::Unit => "unit",
        }
    }
}

/// What both ways need: the program, the environment the session gives an
/// app and the unit's name.
struct TheClocks {
    program: &'static str,
    unit: String,
    pairs: Vec<String>,
}

/// Directives of the image's unit of the app that are its person's
/// manager's alone, which the system's unit says its own way: the unit's
/// type -- the system's manager cannot see a name taken on the person's
/// bus, so its unit is started once the program is executed --, its bus
/// name, its slice, its program and its restarts.
const OF_THE_PERSON_S_MANAGER: [&str; 6] = [
    "Type=",
    "BusName=",
    "Slice=",
    "ExecStart=",
    "Restart=",
    "RestartSec=",
];

impl TheClocks {
    /// The session's own instance of the Clocks, opened as a launcher
    /// opens it ([`activations`]: no app runs before its first use), read
    /// -- its environment, and its unit as the image lays it -- and then
    /// stopped and masked for the boot by the manager that runs it, the
    /// person's, as the desktop's claim of it breaks it; and the unit the
    /// system's manager starts the
    /// app by laid in its runtime directory, as the image's says the app's
    /// confinement, with the person as `User=` and in the root-owned slice
    /// of the person's apps.
    fn read(desktop: &Desktop) -> Self {
        let program = atomos_programs::CLOCKS.path;
        let identifier = atomos_config::schema::desktop::CLOCKS.word();
        let person_s = atomos_app_id::app_unit(identifier);
        let uid: u32 = desktop
            .as_root("id -u ada")
            .trim()
            .parse()
            .expect("ada's uid");
        let unit = atomos_app_id::app_unit_for(identifier, uid);
        desktop.as_ada(&activations(&[identifier]));
        let said = desktop.as_root(&format!(
            "pid=$(systemctl --user --machine=ada@.host show -P MainPID {person_s}) && \
             echo \"pid $pid\" && [ \"$pid\" != 0 ] && \
             tr '\\0' '\\n' < /proc/$pid/environ | sed 's/^/environment /' && \
             sed 's/^/unit /' /usr/lib/systemd/user/{person_s} && \
             systemctl --user --machine=ada@.host mask --runtime --now {person_s}"
        ));
        assert!(
            matches!(said_value(&said, "pid"), Some(pid) if pid > 0),
            "the session runs the Clocks, whose environment is an app's:\n{said}"
        );
        let pairs: Vec<String> = said
            .lines()
            .filter_map(|line| line.strip_prefix("environment "))
            .filter(|pair| {
                let key = pair.split_once('=').map_or(*pair, |(key, _)| key);
                !UNIT_OWN.contains(&key) && !pair.contains(['\'', '"', '\\'])
            })
            .map(str::to_owned)
            .chain(std::iter::once("WAYLAND_DEBUG=client".to_owned()))
            .collect();
        let confined: Vec<&str> = said
            .lines()
            .filter_map(|line| line.strip_prefix("unit "))
            .skip_while(|line| line.trim() != "[Service]")
            .skip(1)
            .take_while(|line| !line.starts_with('['))
            .filter(|line| {
                !line.trim().is_empty()
                    && !line.starts_with('#')
                    && !OF_THE_PERSON_S_MANAGER
                        .iter()
                        .any(|directive| line.starts_with(directive))
            })
            .collect();
        assert!(
            !confined.is_empty(),
            "the image's unit of the app says its confinement:\n{said}"
        );
        let environment = pairs.iter().fold(String::new(), |mut lines, pair| {
            let _ = writeln!(lines, "Environment=\"{}\"", pair.replace('%', "%%"));
            lines
        });
        let text = format!(
            "[Unit]\nDescription=The Clocks, started by the system's manager for ada\n\n\
             [Service]\nType=exec\nUser=ada\nSlice=user-{uid}-app.slice\nExecStart={program}\n\
             {}\n{environment}",
            confined.join("\n")
        );
        println!("{MEASURED} unit {}", text.replace('\n', " | "));
        desktop.write_as_root(&format!("/run/systemd/system/{unit}"), text.as_bytes());
        desktop.as_root("systemctl daemon-reload");
        Self {
            program,
            unit,
            pairs,
        }
    }

    /// The environment as `env`'s arguments.
    fn env(&self) -> String {
        self.pairs
            .iter()
            .map(|pair| format!("'{pair}'"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Everything either way started, stopped, and waited for.
fn all_stopped(desktop: &Desktop, session: &TheClocks) {
    desktop.as_ada(
        "if [ -f spawned.pid ]; then p=$(cat spawned.pid); kill $p 2>/dev/null; n=0; \
         while kill -0 $p 2>/dev/null && [ $n -lt 100 ]; do sleep 0.1; n=$((n+1)); done; \
         rm spawned.pid; ! kill -0 $p 2>/dev/null; fi",
    );
    desktop.as_root(&format!(
        "systemctl stop {unit} 2>/dev/null; n=0; \
         while systemctl is-active -q {unit} && [ $n -lt 100 ]; do sleep 0.1; \
         n=$((n+1)); done; systemctl reset-failed {unit} 2>/dev/null; \
         ! systemctl is-active -q {unit}",
        unit = session.unit
    ));
}

/// The request of `way`, after three seconds idle, timed: what it said.
fn requested(desktop: &Desktop, way: Way, session: &TheClocks) -> String {
    let program = session.program;
    let timed = |request: &str| {
        format!(
            "sleep 3; r0=$(date +%s%6N); {request}; r1=$(date +%s%6N); \
             echo \"requested $r0\"; echo \"returned $r1\""
        )
    };
    match way {
        Way::Spawned => desktop.as_ada(&timed(&format!(
            "env -i {} {program} </dev/null >/dev/null 2>wl-spawned.log & echo $! > spawned.pid",
            session.env()
        ))),
        Way::Unit => desktop.as_root(&timed(&format!("systemctl start {}", session.unit))),
    }
}

/// The unit's stamps and the program's process of `way`, and libwayland's
/// log of it.
fn stamps_read_back(desktop: &Desktop, way: Way, session: &TheClocks) -> (String, String) {
    let unit = match way {
        Way::Spawned => desktop.as_ada("echo \"pid $(cat spawned.pid)\""),
        Way::Unit => desktop.as_root(&format!(
            "for p in InactiveExitTimestamp ExecMainStartTimestamp; do \
             v=$(systemctl show -P $p --timestamp=us+utc {unit}); \
             [ -z \"$v\" ] || echo \"$p $(date -d \"$v\" +%s%6N)\"; done; \
             echo \"pid $(systemctl show -P MainPID {unit})\"",
            unit = session.unit
        )),
    };
    let pid = said_value(&unit, "pid").unwrap_or(0);
    if pid == 0 {
        return (unit, String::new());
    }
    let log = match way {
        Way::Spawned => desktop.as_ada("grep '^\\[' wl-spawned.log; true"),
        Way::Unit => desktop.as_root(&format!(
            "journalctl -b -q --no-pager -o cat _PID={pid} | grep '^\\['; true"
        )),
    };
    (unit, log)
}

/// One run's stages, in milliseconds after the request.
#[derive(Debug, Clone, Default)]
struct Stages {
    returned: Option<f64>,
    job: Option<f64>,
    fork: Option<f64>,
    first_message: Option<f64>,
    toplevel: Option<f64>,
    first_commit: Option<f64>,
    frame_done: Option<f64>,
    log_lines: usize,
}

/// One libwayland log line, parsed: its stamp in microseconds (modulo
/// 2^32), whether it is a request, the interface, the object, the message
/// and its arguments.
pub(crate) struct Line<'a> {
    pub(crate) stamp: i64,
    pub(crate) request: bool,
    pub(crate) interface: &'a str,
    pub(crate) object: &'a str,
    pub(crate) message: &'a str,
    pub(crate) arguments: &'a str,
}

/// `line` read as libwayland prints it (`wl_closure_print`), where it is
/// one of its lines.
pub(crate) fn line_parsed(line: &str) -> Option<Line<'_>> {
    let rest = line.trim_start().strip_prefix('[')?;
    let (stamp, rest) = rest.split_once(']')?;
    let (milliseconds, fraction) = stamp.trim().split_once('.')?;
    let stamp = milliseconds.parse::<i64>().ok()? * 1000 + fraction.parse::<i64>().ok()?;
    let mut rest = rest.trim_start();
    if rest.starts_with('{') {
        rest = rest.split_once('}')?.1.trim_start();
    }
    let request = rest.starts_with("->");
    if let Some(after) = rest.strip_prefix("->") {
        rest = after.trim_start();
    }
    let at = rest.find(['#', '@'])?;
    let (interface, rest) = rest.split_at(at);
    let rest = rest.get(1..)?;
    let (object, rest) = rest.split_once('.')?;
    let (message, rest) = rest.split_once('(')?;
    let arguments = rest.rsplit_once(')').map_or(rest, |(inside, _)| inside);
    Some(Line {
        stamp,
        request,
        interface,
        object,
        message,
        arguments,
    })
}

/// The object ids named in `arguments` (`iface#id` or `iface@id`), in order.
pub(crate) fn ids(arguments: &str) -> Vec<&str> {
    arguments
        .split([',', ' '])
        .filter_map(|word| {
            let (_, id) = word.split_once(['#', '@'])?;
            (!id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())).then_some(id)
        })
        .collect()
}

/// libwayland's stamps of the stages, in microseconds (modulo 2^32): the
/// perf lab's `launch.py` parse.
fn wayland_stages(log: &str) -> [Option<i64>; 4] {
    let (mut first, mut toplevel_at, mut commit, mut done) = (None, None, None, None);
    let mut surface_of_xdg: Vec<(String, String)> = Vec::new();
    let mut top: Option<String> = None;
    let mut attached = false;
    let mut callback: Option<String> = None;
    let mut wanted: Option<String> = None;
    for line in log.lines().filter_map(line_parsed) {
        first.get_or_insert(line.stamp);
        let named = ids(line.arguments);
        if line.request && line.interface == "xdg_wm_base" && line.message == "get_xdg_surface" {
            if let [xdg, surface, ..] = named.as_slice() {
                surface_of_xdg.push(((*xdg).to_owned(), (*surface).to_owned()));
            }
        } else if line.request
            && line.interface == "xdg_surface"
            && line.message == "get_toplevel"
            && top.is_none()
        {
            top = surface_of_xdg
                .iter()
                .find(|(xdg, _)| xdg == line.object)
                .map(|(_, surface)| surface.clone());
            toplevel_at = Some(line.stamp);
        } else if line.request
            && line.interface == "wl_surface"
            && top.as_deref() == Some(line.object)
            && commit.is_none()
        {
            match line.message {
                "attach" => attached = !line.arguments.trim_start().starts_with("nil"),
                "frame" => callback = named.first().map(|id| (*id).to_owned()),
                "commit" if attached => {
                    commit = Some(line.stamp);
                    wanted.clone_from(&callback);
                }
                _ => {}
            }
        } else if !line.request
            && line.interface == "wl_callback"
            && line.message == "done"
            && wanted.as_deref() == Some(line.object)
        {
            done = Some(line.stamp);
            break;
        }
    }
    [first, toplevel_at, commit, done]
}

/// Milliseconds from `requested` (wall clock, microseconds) to libwayland's
/// `stamp` (wall clock, microseconds modulo 2^32).
fn after(requested: i64, stamp: i64) -> f64 {
    #[expect(clippy::cast_precision_loss, reason = "milliseconds of a few seconds")]
    let micros = (stamp - requested.rem_euclid(WRAP)).rem_euclid(WRAP) as f64;
    micros / 1000.0
}

/// The value of the line `key value` in `said`.
fn said_value(said: &str, key: &str) -> Option<i64> {
    said.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(' '))
        .and_then(|v| v.trim().parse().ok())
}

/// How the guest counts the callbacks' `done`s in libwayland's log on its
/// input: every `wl_callback`'s, the frame's among them, which
/// [`wayland_stages`] then tells apart.
const DONES: &str = "grep -c 'wl_callback@[0-9]*\\.done('";

/// Looks of the wait for the frame's `done`, each at most thirty seconds
/// on the guest.
const LOOKS: usize = 10;

/// Waited for on the guest, once a second for at most thirty seconds:
/// libwayland's log of `way` holding more callbacks' `done`s than `seen`.
/// How many it holds then is said. Each look reads the log once, as a
/// read back does; what the run is timed by is libwayland's own stamps,
/// never when the wait ended.
fn dones_beyond(desktop: &Desktop, way: Way, session: &TheClocks, seen: usize) -> usize {
    let log = match way {
        Way::Spawned => "cat wl-spawned.log".to_owned(),
        Way::Unit => format!(
            "journalctl -b -q --no-pager -o cat _PID=$(systemctl show -P MainPID {})",
            session.unit
        ),
    };
    let script = format!(
        "n=0; until [ \"$({log} | {DONES})\" -gt {seen} ] || [ $n -ge 30 ]; do \
         sleep 1; n=$((n+1)); done; echo \"dones $({log} | {DONES})\""
    );
    let said = match way {
        Way::Spawned => desktop.as_ada(&script),
        Way::Unit => desktop.as_root(&script),
    };
    said_value(&said, "dones")
        .and_then(|dones| usize::try_from(dones).ok())
        .expect("the log's dones")
}

/// What `read` reads back once libwayland's log holds the frame's `done`:
/// `look` waits for a callback's `done` beyond those it was told were seen
/// and says how many the log holds. A `done` that is not the frame's -- a
/// roundtrip's, another surface's -- is looked past, and looked for again,
/// at most [`LOOKS`] times; a look that finds none new ends the wait, and
/// what was read is the run's.
fn frame_read<T>(
    mut look: impl FnMut(usize) -> usize,
    mut read: impl FnMut() -> (T, String),
) -> (T, String) {
    let mut seen = 0;
    let mut looks = 1;
    loop {
        let now = look(seen);
        let said = read();
        if wayland_stages(&said.1)[3].is_some() || now <= seen || looks == LOOKS {
            return said;
        }
        seen = now;
        looks += 1;
    }
}

/// One run of `way`, cold where `cold` says.
fn one_run(desktop: &Desktop, way: Way, cold: bool, session: &TheClocks) -> Stages {
    all_stopped(desktop, session);
    if cold {
        desktop.as_root("sync && echo 3 > /proc/sys/vm/drop_caches");
    }
    let said = requested(desktop, way, session);
    let requested = said_value(&said, "requested").expect("the request's time");
    let returned = said_value(&said, "returned").expect("the return's time");
    #[expect(clippy::cast_precision_loss, reason = "microseconds of a few seconds")]
    let since = |at: Option<i64>| at.map(|at| (at - requested) as f64 / 1000.0);
    let (unit, log) = frame_read(
        |seen| dones_beyond(desktop, way, session, seen),
        || stamps_read_back(desktop, way, session),
    );
    let [first, top, commit, done] = wayland_stages(&log);
    let stages = Stages {
        returned: since(Some(returned)),
        job: since(said_value(&unit, "InactiveExitTimestamp")),
        fork: since(said_value(&unit, "ExecMainStartTimestamp")),
        first_message: first.map(|s| after(requested, s)),
        toplevel: top.map(|s| after(requested, s)),
        first_commit: commit.map(|s| after(requested, s)),
        frame_done: done.map(|s| after(requested, s)),
        log_lines: log.lines().count(),
    };
    stages_in_order(&stages);
    stages
}

/// A run's stages come one after the other, within the wait's thirty
/// seconds: a stamp before the request, or a clock stepped while the app
/// started, would wrap libwayland's modulus into hours, and is refused.
fn stages_in_order(stages: &Stages) {
    let said = [
        stages.first_message,
        stages.toplevel,
        stages.first_commit,
        stages.frame_done,
    ];
    let mut last = 0.0;
    for at in said.into_iter().flatten() {
        assert!(
            (last..=30_000.0).contains(&at),
            "the stages come in order within thirty seconds: {stages:?}"
        );
        last = at;
    }
}

fn figure(value: Option<f64>) -> String {
    value.map_or_else(|| "NA".to_owned(), |v| format!("{v:.1}"))
}

/// A series' median, least and most, by the workspace's one sample
/// (`atomos_statistics::Sample`), or why there is none: no value.
fn spread_of(sample: Result<Sample, Refused>) -> String {
    sample.map_or_else(
        |refused| format!("none ({})", atomos_error::said(&refused)),
        |sample| {
            format!(
                "median={:.1} min={:.1} max={:.1}",
                sample.median(),
                sample.least(),
                sample.most()
            )
        },
    )
}

/// The series' median, least and most of each stage, said on one line each.
fn summarised(series: &str, runs: &[Stages]) {
    let stage = |name: &str, pick: fn(&Stages) -> Option<f64>| {
        let values: Vec<f64> = runs.iter().filter_map(pick).collect();
        println!(
            "{MEASURED} summary {series} {name} n={} {}",
            values.len(),
            spread_of(Sample::new(&values))
        );
    };
    stage("returned", |s| s.returned);
    stage("job", |s| s.job);
    stage("fork", |s| s.fork);
    stage("first_message", |s| s.first_message);
    stage("toplevel", |s| s.toplevel);
    stage("first_commit", |s| s.first_commit);
    stage("frame_done", |s| s.frame_done);
    stage("fork_to_first_message", |s| {
        Some(s.first_message? - s.fork?)
    });
    stage("commit_to_frame_done", |s| {
        Some(s.frame_done? - s.first_commit?)
    });
}

/// One run's stages, said as a measured line.
fn run_reported(name: &str, index: usize, stages: &Stages) {
    println!(
        "{MEASURED} run {name} {index} returned={} job={} fork={} first_message={} \
         toplevel={} first_commit={} frame_done={} log_lines={}",
        figure(stages.returned),
        figure(stages.job),
        figure(stages.fork),
        figure(stages.first_message),
        figure(stages.toplevel),
        figure(stages.first_commit),
        figure(stages.frame_done),
        stages.log_lines
    );
}

/// The options the kernel shows for the cgroup2 hierarchy: the second field
/// after the separator `-` of its line of the mount table, after the file
/// system's type (`proc_pid_mountinfo(5)`).
const HIERARCHY_OPTIONS: &str = "awk '{ for (i = 1; i < NF; i++) if ($i == \"-\") { \
     if ($(i + 1) == \"cgroup2\") print $(i + 3); break } }' /proc/self/mountinfo";

/// Whether this boot favours dynamic modifications, by the kernel's line
/// and by what it shows for the hierarchy -- which must agree -- with the
/// guest's facts the record names.
fn this_boot(desktop: &Desktop) -> bool {
    let said = desktop.as_root(&format!(
        "echo \"cmdline $(cat /proc/cmdline)\"; echo \"options $({HIERARCHY_OPTIONS})\"; \
         echo \"kernel $(uname -r)\"; echo \"processors $(nproc)\"; \
         echo \"systemd $(systemctl --version | head -1)\"; \
         echo \"memory $(grep MemTotal /proc/meminfo)\""
    ));
    for line in said.lines() {
        println!("{MEASURED} boot {line}");
    }
    let line = said
        .lines()
        .find_map(|line| line.strip_prefix("cmdline "))
        .expect("the kernel's line");
    let worded = line
        .split(' ')
        .any(|word| word == FAVOURED_DYNAMIC_MODIFICATIONS);
    let options = said
        .lines()
        .find_map(|line| line.strip_prefix("options "))
        .expect("the hierarchy's options");
    let shown = options
        .split(',')
        .any(|option| option == FAVOURED_MOUNT_OPTION);
    assert_eq!(
        worded, shown,
        "the kernel shows the hierarchy as its line asks: {line} / {options}"
    );
    println!("{MEASURED} boot favordynmods={worded}");
    worded
}

/// The guest's load, said with `label`.
fn guest_load(desktop: &Desktop, label: &str) {
    let said = desktop.as_root("cat /proc/loadavg; grep -E '^cpu ' /proc/stat");
    for line in said.lines() {
        println!("{MEASURED} load {label} {line}");
    }
}

/// One round of `loops` loops at once, each [`FORKS`] fork, exec and exit
/// of `/bin/true`: the wall clock's microseconds the round took.
fn forked(desktop: &Desktop, loops: &str) -> i64 {
    let said = desktop.as_root(&format!(
        "r0=$(date +%s%6N); j=0; while [ $j -lt {loops} ]; do \
         ( i=0; while [ $i -lt {FORKS} ]; do /bin/true; i=$((i+1)); done ) & j=$((j+1)); done; \
         wait; r1=$(date +%s%6N); echo \"forked $((r1-r0))\""
    ));
    said_value(&said, "forked").expect("the round's time")
}

/// The kernel's documented price, forks and exits made dearer: one loop at
/// a time, and one loop on each processor at once, [`ROUNDS`] rounds each
/// after one discarded.
fn forks_measured(desktop: &Desktop) {
    for (label, loops) in [("serial", "1"), ("parallel", "$(nproc)")] {
        let mut rounds = Vec::new();
        for round in 0..=ROUNDS {
            let micros = forked(desktop, loops);
            println!("{MEASURED} forks {label} round={round} total_us={micros}");
            if round > 0 {
                rounds.push(micros);
            }
        }
        println!(
            "{MEASURED} summary forks {label} total_us n={} {}",
            rounds.len(),
            spread_of(Sample::of_integers(&rounds))
        );
    }
}

/// The toolchain `rustc` resolves to where the test runs -- the
/// workspace's pinned one, which built the test: its sysroot, which
/// `rustc` says.
fn sysroot() -> PathBuf {
    let out = atomos_testkit::run::command("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("rustc runs: the test was built by it");
    assert!(out.status.success(), "rustc --print sysroot");
    PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
}

/// The directory of [`BUILT`]'s sources the workspace builds with, as
/// cargo itself names it (`cargo metadata`, offline, by the lock): under a
/// cargo home's registry, or the build VMs' crate store, which a slot's
/// home names in its stead -- a slot's `registry/` there holds index
/// entries alone. Its path, and with it its version, is said with the
/// price.
fn sources() -> PathBuf {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let out = atomos_testkit::run::command(&cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--offline",
            "--manifest-path",
        ])
        .arg(&manifest)
        .output()
        .expect("cargo runs: the test was built by it");
    assert!(
        out.status.success(),
        "cargo metadata: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    built_sources(&String::from_utf8_lossy(&out.stdout))
        .expect("the crate's sources, which the workspace's lock holds")
}

/// The directory of the highest version of [`BUILT`] that `cargo metadata`'s
/// output names from a registry, its version compared number by number;
/// `None` where it names none.
fn built_sources(metadata: &str) -> Option<PathBuf> {
    let metadata: atomos_json::Value = atomos_json::from_str(metadata).ok()?;
    metadata["packages"]
        .as_array()?
        .iter()
        .filter(|package| package["name"].as_str() == Some(BUILT))
        .filter(|package| {
            package["source"]
                .as_str()
                .is_some_and(|source| source.starts_with("registry+"))
        })
        .filter_map(|package| {
            let version: Vec<u64> = package["version"]
                .as_str()?
                .split('.')
                .map(|part| part.parse().ok())
                .collect::<Option<_>>()?;
            let root = Path::new(package["manifest_path"].as_str()?)
                .parent()?
                .to_path_buf();
            Some((version, root))
        })
        .max()
        .map(|(_, root)| root)
}

/// Every file under `root`, by its path below it.
fn files_under(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut directories = vec![PathBuf::new()];
    while let Some(below) = directories.pop() {
        for entry in std::fs::read_dir(root.join(&below))
            .expect("a directory")
            .filter_map(Result::ok)
        {
            let path = below.join(entry.file_name());
            let kind = entry.file_type().expect("its kind");
            if kind.is_dir() {
                directories.push(path);
            } else if kind.is_file() {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

/// Root's file system of the measurement's own, holding the toolchain's
/// `rustc`, `cargo`, their libraries and the standard library of the
/// guest's target, and [`BUILT`]'s sources: what a build of it needs.
fn laid_for_the_build(desktop: &Desktop) {
    desktop.as_root(&format!(
        "mkdir -p {BENCH} && mount -t tmpfs -o size=1536m,mode=0700 atomos-measured {BENCH} && \
         echo mounted"
    ));
    let sysroot = sysroot();
    let wanted = |path: &Path| {
        let text = path.to_string_lossy();
        text == "bin/rustc"
            || text == "bin/cargo"
            || (text.starts_with("lib/")
                && !text.starts_with("lib/rustlib")
                && text.contains(".so"))
            || (text.starts_with("lib/rustlib/x86_64-unknown-linux-gnu/lib/")
                && (text.ends_with(".rlib") || text.ends_with(".rmeta")))
    };
    let mut bytes = 0;
    for path in files_under(&sysroot)
        .into_iter()
        .filter(|path| wanted(path))
    {
        let laid = format!("{BENCH}/toolchain/{}", path.display());
        let parent = Path::new(&laid).parent().expect("a directory");
        desktop.as_root(&format!("mkdir -p {}", parent.display()));
        let content = std::fs::read(sysroot.join(&path)).expect("the toolchain's file");
        bytes += content.len();
        desktop.write_as_root(&laid, &content);
    }
    desktop.as_root(&format!("chmod 755 {BENCH}/toolchain/bin/*; echo laid"));
    let crate_root = sources();
    for path in files_under(&crate_root) {
        let laid = format!("{BENCH}/crate/{}", path.display());
        let parent = Path::new(&laid).parent().expect("a directory");
        desktop.as_root(&format!("mkdir -p {}", parent.display()));
        let content = std::fs::read(crate_root.join(&path)).expect("the crate's file");
        let content = if path == Path::new("Cargo.toml") {
            without_dependencies(&String::from_utf8_lossy(&content)).into_bytes()
        } else {
            content
        };
        desktop.write_as_root(&laid, &content);
    }
    println!(
        "{MEASURED} build toolchain {} bytes={bytes} crate {}",
        sysroot.display(),
        crate_root.display()
    );
}

/// The crate's manifest as cargo published it, without what names another
/// package -- its dependencies of every kind, the features that turn an
/// optional one on, and the targets beside its library, which only its
/// development dependencies build -- so that cargo resolves it with no
/// registry, offline: the library and its own features, as a build of it
/// for a dependent compiles them.
fn without_dependencies(manifest: &str) -> String {
    let mut kept = String::new();
    let mut table = "";
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            table = trimmed;
        }
        let elsewhere = table.starts_with("[dependencies")
            || table.starts_with("[dev-dependencies")
            || table.starts_with("[build-dependencies")
            || table.starts_with("[target.")
            || table.starts_with("[[");
        let optional = table == "[features]" && trimmed.contains("dep:");
        if !elsewhere && !optional {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    kept
}

/// The build's price: [`BUILT`] built from clean with as many jobs as the
/// guest has processors, [`ROUNDS`] rounds after one discarded, the wall
/// clock's microseconds each took.
fn builds(desktop: &Desktop) {
    let mut rounds = Vec::new();
    for round in 0..=ROUNDS {
        let said = desktop.as_root(&format!(
            "cd {BENCH}/crate && export PATH={BENCH}/toolchain/bin:$PATH \
             CARGO_HOME={BENCH}/home CARGO_TARGET_DIR={BENCH}/out CARGO_INCREMENTAL=0; \
             rm -rf {BENCH}/out; r0=$(date +%s%6N); \
             cargo build --offline -j $(nproc) > {BENCH}/build.log 2>&1; s=$?; \
             r1=$(date +%s%6N); echo \"built $((r1-r0))\"; echo \"status $s\"; \
             [ $s = 0 ] && tail -3 {BENCH}/build.log || \
             {{ tail -30 {BENCH}/build.log; free -m; journalctl -k -b -q --no-pager -n 15; }}; \
             echo \"libraries $(ls {BENCH}/out/debug/{BUILT_LIBRARY} | wc -l)\""
        ));
        assert_eq!(said_value(&said, "status"), Some(0), "the build:\n{said}");
        assert_eq!(
            said_value(&said, "libraries"),
            Some(1),
            "the crate built:\n{said}"
        );
        if round == 0 {
            for line in said.lines() {
                println!("{MEASURED} build said {line}");
            }
        }
        let micros = said_value(&said, "built").expect("the build's time");
        println!("{MEASURED} build round={round} total_us={micros}");
        if round > 0 {
            rounds.push(micros);
        }
    }
    println!(
        "{MEASURED} summary build total_us n={} {}",
        rounds.len(),
        spread_of(Sample::of_integers(&rounds))
    );
}

/// The hierarchy remounted with the option, then with every option it
/// showed before but that one, and what the kernel shows after each: on a
/// boot with the word, nothing takes it away.
fn remounted(desktop: &Desktop) {
    let said = desktop.as_root(&format!(
        "o=$({HIERARCHY_OPTIONS}); without=$(echo \"$o\" | tr , '\\n' | \
         grep -vx favordynmods | paste -sd,); \
         mount -o remount,$without,favordynmods /sys/fs/cgroup; \
         echo \"with $({HIERARCHY_OPTIONS})\"; \
         mount -o remount,$without /sys/fs/cgroup; \
         echo \"without $({HIERARCHY_OPTIONS})\""
    ));
    for line in said.lines() {
        println!("{MEASURED} remounted {line}");
    }
}

/// The memory of the machine the prices are measured on ([`measured`]), in
/// mebibytes, its screen the desktop's ([`its_hardware`]): what a test of
/// it declares its machine at (`atomos_testkit::qemu::Machines`).
pub(crate) const MEMORY: std::num::NonZeroU64 = machine::mebibytes(4096);

/// The measurement on one boot: the machine booted, which setting it has
/// said, the prices timed, the ways run, every stage said.
pub(crate) fn measured(at: &Path) {
    let (desktop, said) = a_desktop_with(
        at,
        "",
        "",
        |network| machine::Machine {
            memory: MEMORY,
            processors: std::num::NonZeroU32::new(4).expect("four"),
            ..its_hardware(at, network)
        },
        &[CLAIM],
        Target::Vm,
    );
    let favoured = this_boot(&desktop);
    // The claim's two sides: held on a boot with the word, failed on one
    // without it -- the image built without the word is its breaker.
    assert_eq!(
        claim_held(&said, CLAIM),
        favoured,
        "{CLAIM} holds exactly where the boot has the word"
    );
    let session = TheClocks::read(&desktop);
    println!("{MEASURED} program {}", session.program);
    println!("{MEASURED} environment {}", session.env());
    guest_load(&desktop, "prices-before");
    forks_measured(&desktop);
    laid_for_the_build(&desktop);
    builds(&desktop);
    guest_load(&desktop, "prices-after");
    let ways = [Way::Spawned, Way::Unit];
    let setting = if favoured { "favoured" } else { "plain" };
    let mut series: Vec<(String, Vec<Stages>)> = Vec::new();
    for (label, runs, discard, cold) in
        [("warm", WARM + 1, true, false), ("cold", COLD, false, true)]
    {
        guest_load(&desktop, &format!("{label}-before"));
        for index in 0..runs {
            for way in ways {
                let stages = one_run(&desktop, way, cold, &session);
                let name = format!("{}-{label}-{setting}", way.word());
                run_reported(&name, index, &stages);
                if discard && index == 0 {
                    continue;
                }
                match series.iter_mut().find(|(n, _)| *n == name) {
                    Some((_, kept)) => kept.push(stages),
                    None => series.push((name, vec![stages])),
                }
            }
        }
        guest_load(&desktop, &format!("{label}-after"));
    }
    all_stopped(&desktop, &session);
    for (name, runs) in &series {
        summarised(name, runs);
    }
    remounted(&desktop);
    let used = series
        .iter()
        .flat_map(|(_, runs)| runs)
        .filter(|stages| stages.frame_done.is_some())
        .count();
    let all_runs: usize = series.iter().map(|(_, runs)| runs.len()).sum();
    assert_eq!(
        used, all_runs,
        "every run's first frame was used by the compositor (libwayland's log said so)"
    );
}

#[cfg(test)]
mod tests {
    use super::{
        LOOKS, after, built_sources, frame_read, ids, line_parsed, wayland_stages,
        without_dependencies,
    };

    #[test]
    fn the_built_crate_s_sources_are_where_cargo_names_them_in_the_crate_store_too() {
        // A slot's cargo home names the build VMs' crate store: cargo reads
        // the crate there, and its registry holds no sources at all.
        let metadata = r#"{"packages":[
            {"name":"regex-syntax","version":"0.6.29","source":"registry+https://github.com/rust-lang/crates.io-index",
             "manifest_path":"/srv/work/crates/regex-syntax-0.6.29/Cargo.toml"},
            {"name":"regex-syntax","version":"0.8.12","source":"registry+https://github.com/rust-lang/crates.io-index",
             "manifest_path":"/srv/work/crates/regex-syntax-0.8.12/Cargo.toml"},
            {"name":"regex-syntax","version":"9.0.0","source":null,
             "manifest_path":"/w/crates/regex-syntax/Cargo.toml"},
            {"name":"regex","version":"1.11.1","source":"registry+https://github.com/rust-lang/crates.io-index",
             "manifest_path":"/srv/work/crates/regex-1.11.1/Cargo.toml"}
        ]}"#;
        assert_eq!(
            built_sources(metadata),
            Some("/srv/work/crates/regex-syntax-0.8.12".into()),
            "the highest version from a registry, a path package of the name aside"
        );
        assert_eq!(built_sources(r#"{"packages":[]}"#), None);
        assert_eq!(built_sources("no metadata"), None);
    }

    #[test]
    fn libwayland_s_lines_are_read_as_it_prints_them() {
        // `wl_closure_print`: the stamp in milliseconds with three decimals,
        // an optional queue, `->` before a request, the interface, `#` or
        // `@` and the object, the message and its arguments.
        let line = line_parsed(
            "[1234567.890] {Default Queue}  -> wl_surface#18.attach(wl_buffer#33, 0, 0)",
        )
        .expect("a line");
        assert_eq!(line.stamp, 1_234_567_890);
        assert!(line.request);
        assert_eq!(
            (line.interface, line.object, line.message, line.arguments),
            ("wl_surface", "18", "attach", "wl_buffer#33, 0, 0")
        );
        let event = line_parsed("[  10.001] wl_callback@40.done(77)").expect("an event");
        assert!(!event.request);
        assert_eq!(
            (event.interface, event.object, event.message),
            ("wl_callback", "40", "done")
        );
        assert_eq!(ids("new id xdg_surface#20, wl_surface#18"), ["20", "18"]);
    }

    #[test]
    fn a_done_that_is_not_the_frame_s_is_looked_past() {
        // A roundtrip's callback answers first; the frame's comes a look
        // later. The run reads back again rather than end without its frame.
        let early = "[1000.000]  -> wl_compositor#4.create_surface(new id wl_surface#18)\n\
                     [1001.000]  -> xdg_wm_base#9.get_xdg_surface(new id xdg_surface#20, wl_surface#18)\n\
                     [1002.000]  -> xdg_surface#20.get_toplevel(new id xdg_toplevel#21)\n\
                     [1005.000]  -> wl_surface#18.frame(new id wl_callback#40)\n\
                     [1006.000]  -> wl_surface#18.attach(wl_buffer#33, 0, 0)\n\
                     [1007.000]  -> wl_surface#18.commit()\n\
                     [1008.000] wl_callback@41.done(1)\n";
        let late = format!("{early}[1009.500] wl_callback@40.done(2)\n");
        let logs = [early.to_owned(), late];
        let mut reads = 0;
        let mut looks = Vec::new();
        let (read, log) = frame_read(
            |seen| {
                looks.push(seen);
                seen + 1
            },
            || {
                reads += 1;
                (reads, logs[reads.min(2) - 1].clone())
            },
        );
        assert_eq!(read, 2);
        assert_eq!(wayland_stages(&log)[3], Some(1_009_500));
        assert_eq!(looks, [0, 1]);
    }

    #[test]
    fn a_look_that_finds_no_new_done_ends_the_wait() {
        let looks = std::cell::Cell::new(0);
        let (read, log) = frame_read(
            |seen| {
                looks.set(looks.get() + 1);
                seen
            },
            || (looks.get(), String::new()),
        );
        assert_eq!((read, log.as_str()), (1, ""));
    }

    #[test]
    fn the_wait_is_bounded_by_its_looks() {
        let looks = std::cell::Cell::new(0);
        let (read, _) = frame_read(
            |seen| {
                looks.set(looks.get() + 1);
                seen + 1
            },
            || (looks.get(), String::new()),
        );
        assert_eq!(read, LOOKS);
    }

    #[test]
    fn the_frame_used_is_the_done_of_the_first_commit_with_a_buffer() {
        let log = "[1000.000]  -> wl_compositor#4.create_surface(new id wl_surface#18)\n\
                   [1001.000]  -> xdg_wm_base#9.get_xdg_surface(new id xdg_surface#20, wl_surface#18)\n\
                   [1002.000]  -> xdg_surface#20.get_toplevel(new id xdg_toplevel#21)\n\
                   [1003.000]  -> wl_surface#18.attach(nil, 0, 0)\n\
                   [1004.000]  -> wl_surface#18.commit()\n\
                   [1005.000]  -> wl_surface#18.frame(new id wl_callback#40)\n\
                   [1006.000]  -> wl_surface#18.attach(wl_buffer#33, 0, 0)\n\
                   [1007.000]  -> wl_surface#18.commit()\n\
                   [1008.000] wl_callback@41.done(1)\n\
                   [1009.500] wl_callback@40.done(2)\n";
        assert_eq!(
            wayland_stages(log),
            [
                Some(1_000_000),
                Some(1_002_000),
                Some(1_007_000),
                Some(1_009_500)
            ]
        );
    }

    #[test]
    fn a_stamp_after_the_wrap_is_read_after_the_request() {
        // libwayland's microseconds wrap at 2^32: a stamp just past the
        // wrap is a few milliseconds after a request just before it.
        let requested = (1_i64 << 32) * 400 + (1 << 32) - 1_000;
        assert!((after(requested, 2_000) - 3.0).abs() < 1e-9);
    }

    #[test]
    fn a_crate_s_manifest_keeps_its_library_and_features_and_names_no_other_package() {
        // regex-syntax 0.8.12's manifest as cargo published it, shortened.
        let published = "[package]\nedition = \"2021\"\nname = \"regex-syntax\"\n\n\
                         [features]\narbitrary = [\"dep:arbitrary\"]\ndefault = [\n    \"std\",\n]\n\
                         std = []\n\n[lib]\nname = \"regex_syntax\"\npath = \"src/lib.rs\"\n\n\
                         [[bench]]\nname = \"bench\"\npath = \"benches/bench.rs\"\n\n\
                         [dependencies.arbitrary]\nversion = \"1.3.0\"\noptional = true\n\n\
                         [dev-dependencies]\nquickcheck = \"1\"\n\n\
                         [lints.rust.unexpected_cfgs]\nlevel = \"allow\"\n";
        assert_eq!(
            without_dependencies(published),
            "[package]\nedition = \"2021\"\nname = \"regex-syntax\"\n\n\
             [features]\ndefault = [\n    \"std\",\n]\nstd = []\n\n\
             [lib]\nname = \"regex_syntax\"\npath = \"src/lib.rs\"\n\n\
             [lints.rust.unexpected_cfgs]\nlevel = \"allow\"\n"
        );
    }
}
