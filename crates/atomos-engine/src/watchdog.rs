// SPDX-License-Identifier: Apache-2.0

//! Every stage of a build within its limit (decision 0051, Q-303).
//!
//! Each stage -- a step of the plan, or one of the build's own phases --
//! carries a [`Limit`] of its own ([`crate::progress::Stages`]). While a
//! build runs, one thread watches the stages that have begun and not ended.
//! When one is past its limit, the thread finds what was running -- a
//! package's maintainer script names the package and the script -- and ends
//! the sandbox's programs by killing the first process of each namespace
//! they run in, which takes every process in it along. The run fails, the
//! sandbox clears its tree as after any failed run, and the build answers
//! [`Overran`] instead of the failure the kill caused.
//!
//! Work in the build's own process cannot be interrupted safely: a thread is
//! not a process. When nothing of the stage runs in the sandbox, or the
//! stage has not ended a while after its programs were, the build is ended
//! by whoever started it ([`Ends`]): the command line says why and exits.
//!
//! A stage's clock counts its own work, never its waits for the build's
//! fetching (packagefloor). How long the files take depends on the line,
//! which no limit knows beforehand: bytes that still come are no hang, and
//! a wait whose bytes stopped ends by the fetcher's word within the
//! fetcher's own bound on silence ([`atomos_oci::fetch::Settings::silence`]).
//! So the stage is credited each wait ([`atomos_oci::fetch::Waited`]) but a
//! silence past that bound, and a build on a slow line ends -- where its
//! line is too slow even for the fetcher -- by the fetcher's word, naming
//! the address, the bytes and the rate, never by the stage's limit.

use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_modulekit::limit::{Limit, Spoken};
use atomos_modulekit::sandbox::Sandbox;

use crate::progress::{Ended, Progress};

/// What a step that installs packages may take besides its own limit, for
/// what they weigh: what it unpacks at a fifth of the rate measured -- a
/// desktop's 602 packages, 1,096 MiB, planned, unpacked and configured in
/// 130 seconds besides their fetching, 119 milliseconds a mebibyte
/// (measurement 0082). Their fetching is no part of it: the stage's clock
/// stands while it waits for them ([`Waits`]).
#[must_use]
pub fn allowance(weight: crate::index::Weight) -> Duration {
    const UNPACKED_MILLISECONDS_PER_MEBIBYTE: u64 = 600;
    Duration::from_millis(
        weight
            .installed
            .saturating_mul(UNPACKED_MILLISECONDS_PER_MEBIBYTE)
            .div_ceil(1024),
    )
}

/// The build's waits for its files, as the watchdog reads them: the
/// fetcher's ([`atomos_oci::fetch::Waits`]), or a test's.
pub trait Waits: Sync {
    /// What they have come to now. The watchdog takes the most it was ever
    /// credited, so a stage's deadline never moves back.
    fn read(&self) -> atomos_oci::fetch::Waited;
}

impl Waits for atomos_oci::fetch::Waits {
    fn read(&self) -> atomos_oci::fetch::Waited {
        atomos_oci::fetch::Waits::read(self)
    }
}

/// How long a stage whose programs were ended has to end itself, before it
/// counts as stuck in the build's own process: the sandbox reading back
/// what the programs left, and clearing its tree, takes seconds.
const GRACE: Duration = Duration::from_secs(30);

/// How often, at the most, a stage's deadline is read again while the build
/// waits for its files: a deadline that moves with their bytes is never
/// near, and the fetcher's state is not read in a loop for hours.
const WAITING_LOOKS: Duration = Duration::from_secs(1);

/// Where a package's maintainer scripts are, inside the image.
const SCRIPTS: &str = "/var/lib/dpkg/info/";

/// The scripts dpkg runs for a package (deb-maintscripts(5)), and debconf's.
const SCRIPT_KINDS: [&str; 6] = [
    "preinst", "postinst", "prerm", "postrm", "config", "triggers",
];

/// The longest a program's command line is quoted in a report.
const QUOTED: usize = 200;

/// One stage's limit, and how a report names the stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    /// The stage, as a report names it: `step "Install OpenSSH server"
    /// (module ssh, from `ssh` at line 4, column 1)`.
    pub what: String,
    /// How long it may take.
    pub limit: Limit,
}

/// What ends a build whose own process is stuck past a stage's limit.
pub type Ends<'a> = dyn Fn(&Overran) + Sync + 'a;

/// A stage that went past its limit, and what was running when it did.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{what} exceeded its limit of {limit}{}{}: {}",
    because(.limit.why()),
    besides(*.waited),
    ended(.running)
)]
pub struct Overran {
    /// The stage, as [`Bound::what`] names it.
    pub what: String,
    /// Its limit.
    pub limit: Limit,
    /// What its waits for the build's files were credited besides
    /// ([`atomos_oci::fetch::Waited::credited`]).
    pub waited: Duration,
    /// What was running.
    pub running: Running,
}

/// What was running when a stage went past its limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Running {
    /// A package's maintainer script, in the sandbox.
    Script {
        /// The package, with its architecture where dpkg names one:
        /// `libc6:amd64`.
        package: String,
        /// Which script: `postinst`.
        script: String,
        /// Where it is in the image.
        path: String,
    },
    /// Another program, in the sandbox.
    Program {
        /// Its command line, shortened past two hundred characters.
        command: String,
        /// Its id, as the build's process sees it.
        process: u32,
    },
    /// Nothing in the sandbox, and a wait for a file of the build's past
    /// the fetcher's silence without its word.
    Waiting(atomos_oci::fetch::Wait),
    /// Nothing in the sandbox: the build's own work.
    Itself,
}

/// Why a long limit is that long, as a report says it after the limit -- or
/// nothing, for a limit under an hour, which carries no reason.
fn because(why: Option<&str>) -> String {
    why.map_or_else(String::new, |why| format!(" ({why})"))
}

/// What a stage's waits for the build's files were credited, where they
/// were: its clock left them out.
fn besides(waited: Duration) -> String {
    if waited.is_zero() {
        return String::new();
    }
    format!(
        ", besides the {} it waited for the build's files",
        Spoken(waited)
    )
}

/// What was running when a stage went past its limit, and what became of it.
fn ended(running: &Running) -> String {
    match running {
        Running::Script {
            package,
            script,
            path,
        } => format!("package {package}, script {script} ({path}) was running, and was ended"),
        Running::Program { command, process } => {
            format!("`{command}` (process {process}) was running, and was ended")
        }
        Running::Waiting(wait) => {
            let rate = u128::from(wait.came) * 1_000 / wait.lasted.as_millis().max(1);
            format!(
                "the build was waiting for {} ({} bytes): {} bytes came, of its files or from \
                 their host, in {}, {rate} bytes a second, and none for {}, past the {} its \
                 fetcher goes without one and still fetches; a wait cannot be interrupted, so \
                 the build ends",
                wait.url,
                wait.size,
                wait.came,
                Spoken(wait.lasted),
                Spoken(wait.quiet),
                Spoken(wait.silence)
            )
        }
        Running::Itself => "the build's own work was running, which cannot be interrupted, so \
                          the build ends"
            .to_owned(),
    }
}

/// Do `work`, saying to `progress` as it goes, with every stage held to its
/// bound -- and answer what it answered, and the first stage that went past
/// its limit, if one did.
///
/// `work` is handed the [`Progress`] to say to: the one given, watched.
/// `bounds` has a bound for every stage it says begins.
///
/// `waits` are the build's waits for its files, of its fetch scheduler:
/// no stage's clock counts them but a silence past the fetcher's own
/// bound. Every build is given them, the image's and the programs', so
/// none is held to a wall its fetcher does not keep.
pub fn within<T>(
    bounds: &[Bound],
    (progress, sandbox, waits): (&dyn Progress, &dyn Sandbox, &dyn Waits),
    ends: Option<&Ends<'_>>,
    work: impl FnOnce(&dyn Progress) -> T,
) -> (T, Option<Overran>) {
    held_to(bounds, (progress, sandbox, waits), (ends, GRACE), work)
}

/// [`within`], a stage whose programs were ended given `grace` to end
/// itself.
fn held_to<T>(
    bounds: &[Bound],
    (progress, sandbox, waits): (&dyn Progress, &dyn Sandbox, &dyn Waits),
    (ends, grace): (Option<&Ends<'_>>, Duration),
    work: impl FnOnce(&dyn Progress) -> T,
) -> (T, Option<Overran>) {
    let watch = Watch {
        bounds,
        to: progress,
        waits,
        credited: Mutex::default(),
        grace,
        state: Mutex::new(State::default()),
        changed: Condvar::new(),
    };
    let done = std::thread::scope(|scope| {
        scope.spawn(crate::threads::inherited(|| watch.keep(sandbox, ends)));
        let done = work(&watch);
        watch.state().done = true;
        watch.changed.notify_all();
        done
    });
    let overran = watch.state().overran.take();
    (done, overran)
}

/// The stages under way, and the thread that holds them to their limits.
struct Watch<'a> {
    bounds: &'a [Bound],
    to: &'a dyn Progress,
    /// The build's waits for its files.
    waits: &'a dyn Waits,
    /// The most they were credited yet.
    credited: Mutex<Duration>,
    /// How long a stage whose programs were ended has to end itself.
    grace: Duration,
    state: Mutex<State>,
    changed: Condvar,
}

/// A stage under way: when it has to have ended by its own clock, and what
/// the build's waits were credited as it began -- what they are credited
/// since moves that later.
#[derive(Clone, Copy)]
struct Clock {
    due: Instant,
    credited: Duration,
}

#[derive(Default)]
struct State {
    /// Each stage under way, by its place.
    deadlines: BTreeMap<usize, Clock>,
    /// What a stage may take besides its bound's limit.
    more: BTreeMap<usize, Duration>,
    /// The first stage that did not, once it has been dealt with.
    overran: Option<Overran>,
    /// The work is over: nothing more to watch.
    done: bool,
}

impl Progress for Watch<'_> {
    fn began(&self, stage: usize) {
        if let Some(limit) = self.limit(stage) {
            let clock = Clock {
                due: Instant::now() + limit.duration(),
                credited: self.waited().credited,
            };
            self.state().deadlines.insert(stage, clock);
            self.changed.notify_all();
        }
        self.to.began(stage);
    }

    fn allows(&self, stage: usize, more: Duration) {
        *self.state().more.entry(stage).or_default() += more;
        self.to.allows(stage, more);
    }

    fn ended(&self, stage: usize, how: Ended) {
        self.state().deadlines.remove(&stage);
        self.changed.notify_all();
        self.to.ended(stage, how);
    }
}

impl Watch<'_> {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the build's waits for its files have come to: nothing, where
    /// it fetched none -- credited the most they ever were, so that no
    /// deadline moves back (a fetcher dropped forgets its waits).
    fn waited(&self) -> atomos_oci::fetch::Waited {
        let mut waited = self.waits.read();
        let mut credited = self.credited.lock().unwrap_or_else(PoisonError::into_inner);
        *credited = (*credited).max(waited.credited);
        waited.credited = *credited;
        waited
    }

    /// A stage's limit, with what it was allowed besides.
    fn limit(&self, stage: usize) -> Option<Limit> {
        let more = self.state().more.get(&stage).copied().unwrap_or_default();
        self.bounds.get(stage).map(|bound| bound.limit.and(more))
    }

    /// Wait for the first deadline to pass, or for the work to be over --
    /// once a stage has gone past its limit, nothing more is watched: the
    /// build ends with it.
    #[expect(
        clippy::disallowed_methods,
        reason = "the watchdog sleeps until the first stage's deadline, the limit the build keeps on it, or for a change before it; an overrun stage is then given the watchdog's grace to end, a bound of the build's own"
    )]
    fn keep(&self, sandbox: &dyn Sandbox, ends: Option<&Ends<'_>>) {
        let mut held = self.state();
        let (stage, waited, credited) = loop {
            if held.done {
                return;
            }
            let now = Instant::now();
            // Credited only ever more: a deadline read now is never
            // earlier than it will be, and is waited for, then read again.
            let waited = self.waited();
            let since = |clock: &Clock| waited.credited.saturating_sub(clock.credited);
            match held
                .deadlines
                .iter()
                .map(|(stage, clock)| (*stage, clock.due + since(clock), since(clock)))
                .min_by_key(|(_, when, _)| *when)
            {
                Some((stage, when, credited)) if when <= now => break (stage, waited, credited),
                Some((_, when, _)) => {
                    let mut left = when - now;
                    if waited.current.is_some() {
                        left = left.max(WAITING_LOOKS);
                    }
                    held = self
                        .changed
                        .wait_timeout(held, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
                None => {
                    held = self
                        .changed
                        .wait(held)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            }
        };
        drop(held);

        let what = self.bounds[stage].what.clone();
        let limit = self.limit(stage).unwrap_or(self.bounds[stage].limit);
        let mut running = Running::Itself;
        let mut ended = false;
        sandbox.running(&mut |helpers| {
            running = found(helpers);
            ended = end(helpers);
        });
        if let (Running::Itself, Some(wait)) = (&running, waited.current) {
            running = Running::Waiting(wait);
        }
        let overran = Overran {
            what,
            limit,
            waited: credited,
            running,
        };
        tracing::error!("{overran}");
        self.state().overran = Some(overran.clone());

        // Its programs were ended: the stage fails, the work answers, and the
        // build says why. A stage that does not is stuck in this process.
        if ended {
            let until = Instant::now() + self.grace;
            let mut held = self.state();
            while !held.done && held.deadlines.contains_key(&stage) {
                let Some(left) = until.checked_duration_since(Instant::now()) else {
                    break;
                };
                held = self
                    .changed
                    .wait_timeout(held, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            if held.done || !held.deadlines.contains_key(&stage) {
                return;
            }
        }
        if let Some(ends) = ends {
            ends(&overran);
        }
    }
}

/// What the processes under these helpers are running, as a report says it:
/// a maintainer script if one is running, or the program started last.
fn found(helpers: &[u32]) -> Running {
    let mut seen: Vec<(u64, u32, Vec<String>)> = Vec::new();
    let mut next: Vec<u32> = helpers.to_vec();
    while let Some(process) = next.pop() {
        let children = children_of(process);
        next.extend(&children);
        // The helpers are this program; what runs inside is below them.
        if helpers.contains(&process) {
            continue;
        }
        if let (Some(started), Some(arguments)) = (started_at(process), arguments_of(process)) {
            seen.push((started, process, arguments));
        }
    }
    // The newest first: a script dpkg runs is below dpkg, and started after it.
    seen.sort_by(|one, other| other.0.cmp(&one.0).then(other.1.cmp(&one.1)));
    if let Some(script) = seen
        .iter()
        .find_map(|(_, _, arguments)| arguments.iter().find_map(|argument| script(argument)))
    {
        return script;
    }
    seen.first()
        .map_or(Running::Itself, |(_, process, arguments)| {
            let mut command = arguments.join(" ");
            if let Some((cut, _)) = command.char_indices().nth(QUOTED) {
                command.truncate(cut);
                command.push_str("...");
            }
            Running::Program {
                command,
                process: *process,
            }
        })
}

/// The maintainer script an argument names, if it names one.
fn script(argument: &str) -> Option<Running> {
    let name = argument.strip_prefix(SCRIPTS)?;
    let (package, script) = name.rsplit_once('.')?;
    (!package.is_empty() && !package.contains('/') && SCRIPT_KINDS.contains(&script)).then(|| {
        Running::Script {
            package: package.to_owned(),
            script: script.to_owned(),
            path: argument.to_owned(),
        }
    })
}

/// End every program under these helpers: the first process of each
/// namespace -- the helper's child -- and the kernel ends the rest of the
/// namespace with it. Whether a run was in progress, to end.
fn end(helpers: &[u32]) -> bool {
    for helper in helpers {
        for first in children_of(*helper) {
            let Some(process) = i32::try_from(first)
                .ok()
                .and_then(atomos_syscall_process::process::Pid::from_raw)
            else {
                continue;
            };
            // Held by a descriptor first, and then asked again whose child it
            // is: an id read from /proc may be another process's by now, if
            // this one ended and was reaped in between; the descriptor cannot
            // be. Gone already is as good as ended.
            let Ok(held) = atomos_syscall::process::pidfd_open(
                process,
                atomos_syscall::process::PidfdFlags::empty(),
            ) else {
                continue;
            };
            if parent_of(first) == Some(*helper) {
                let _ = atomos_syscall::process::pidfd_send_signal(
                    &held,
                    atomos_syscall_process::process::Signal::KILL,
                );
            }
        }
    }
    !helpers.is_empty()
}

/// A process's parent (`proc_pid_stat(5)`, field 4).
fn parent_of(process: u32) -> Option<u32> {
    stat_field(process, 4)?.parse().ok()
}

/// A field of a process's `/proc/<pid>/stat`, numbered from 1 as
/// `proc_pid_stat(5)` numbers them, from its state (field 3) on.
fn stat_field(process: u32, field: usize) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{process}/stat")).ok()?;
    // The command name is between parentheses and may hold anything, a space
    // or a parenthesis among it: the fields that count start after the last.
    let (_, after) = stat.rsplit_once(')')?;
    after
        .split_ascii_whitespace()
        .nth(field.checked_sub(3)?)
        .map(str::to_owned)
}

/// A process's children, through every one of its threads.
fn children_of(process: u32) -> Vec<u32> {
    let Ok(threads) = std::fs::read_dir(format!("/proc/{process}/task")) else {
        return Vec::new();
    };
    threads
        .filter_map(Result::ok)
        .filter_map(|thread| std::fs::read_to_string(thread.path().join("children")).ok())
        .flat_map(|children| {
            children
                .split_ascii_whitespace()
                .filter_map(|child| child.parse().ok())
                .collect::<Vec<u32>>()
        })
        .collect()
}

/// When a process started, in clock ticks since boot (`proc_pid_stat(5)`,
/// field 22).
fn started_at(process: u32) -> Option<u64> {
    stat_field(process, 22)?.parse().ok()
}

/// A process's command line, one argument each.
fn arguments_of(process: u32) -> Option<Vec<String>> {
    let line = std::fs::read(format!("/proc/{process}/cmdline")).ok()?;
    let arguments: Vec<String> = line
        .split(|byte| *byte == 0)
        .filter(|argument| !argument.is_empty())
        .map(|argument| String::from_utf8_lossy(argument).into_owned())
        .collect();
    (!arguments.is_empty()).then_some(arguments)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;
    use std::process::Stdio;
    use std::sync::{Mutex, mpsc};
    use std::time::{Duration, Instant};

    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
    use atomos_syscall::event::{PollFd, PollFlags, poll};
    use atomos_syscall::process::PidfdFlags;
    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::process::{Pid, Signal};
    use atomos_testkit::timeout::Timeout;

    use super::{Bound, Overran, Running, end, found, held_to, script, within};
    use crate::progress::{Ended, Progress, Silent};

    /// A sandbox whose one run in progress is a child of this test: the
    /// helper, whose children are what it runs.
    struct Helper(Mutex<Vec<u32>>);

    /// The waits of a build that fetches nothing: none.
    struct Unwaited;

    impl super::Waits for Unwaited {
        fn read(&self) -> atomos_oci::fetch::Waited {
            atomos_oci::fetch::Waited::default()
        }
    }

    impl Sandbox for Helper {
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
            Ok(())
        }

        fn running(&self, with: &mut dyn FnMut(&[u32])) {
            with(&self.0.lock().unwrap());
        }
    }

    fn bound(what: &str, seconds: u64) -> Bound {
        Bound {
            what: what.to_owned(),
            limit: Limit::seconds(seconds),
        }
    }

    #[test]
    fn a_desktop_is_allowed_what_it_weighs() {
        // Measurement 0082's desktop step: 259 MiB fetched, 1,096 MiB
        // unpacked, 153 seconds in all.
        let more = super::allowance(crate::index::Weight {
            packages: 602,
            installed: 1096 << 10,
        });
        assert_eq!(more, Duration::from_millis(657_600));
        let limit = Limit::minutes(2).and(more);
        assert_eq!(limit.to_string(), "12 min 58 s");
        assert_eq!(
            super::allowance(crate::index::Weight::default()),
            Duration::ZERO
        );
    }

    #[test]
    fn a_script_is_named_by_its_package_and_kind() {
        assert_eq!(
            script("/var/lib/dpkg/info/libc6:amd64.postinst"),
            Some(Running::Script {
                package: "libc6:amd64".to_owned(),
                script: "postinst".to_owned(),
                path: "/var/lib/dpkg/info/libc6:amd64.postinst".to_owned(),
            })
        );
        for not in [
            "/var/lib/dpkg/info/libc6.list",
            "/var/lib/dpkg/info/.postinst",
            "/var/lib/dpkg/info/a/b.postinst",
            "/usr/bin/apt-get",
            "var/lib/dpkg/info/libc6.postinst",
        ] {
            assert_eq!(script(not), None, "{not}");
        }
    }

    #[test]
    fn the_report_names_the_stage_its_limit_and_what_ran() {
        let overran = Overran {
            what: "step \"Install OpenSSH server\" (module ssh)".to_owned(),
            limit: Limit::minutes(2),
            waited: Duration::ZERO,
            running: Running::Script {
                package: "openssh-server".to_owned(),
                script: "postinst".to_owned(),
                path: "/var/lib/dpkg/info/openssh-server.postinst".to_owned(),
            },
        };
        assert_eq!(
            overran.to_string(),
            "step \"Install OpenSSH server\" (module ssh) exceeded its limit of 2 min: package \
           openssh-server, script postinst (/var/lib/dpkg/info/openssh-server.postinst) was \
           running, and was ended"
        );
        let long = Overran {
            running: Running::Itself,
            limit: Limit::long(7200, "a measured reason"),
            ..overran
        };
        assert!(
            long.to_string()
                .ends_with("of 2 h 0 min (a measured reason): the build's own work was running, which cannot be interrupted, so the build ends"),
            "{long}"
        );
    }

    #[test]
    fn stages_within_their_limits_are_left_alone() {
        let bounds = [bound("one", 30), bound("two", 30)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &Unwaited), None, |progress| {
            progress.began(0);
            progress.ended(0, Ended::Ran);
            progress.began(1);
            progress.ended(1, Ended::Ran);
        });
        assert_eq!(overran, None);
    }

    /// Passes on what it hears, and says when it does.
    struct Heard(Mutex<Vec<(usize, bool)>>);

    impl Progress for Heard {
        fn began(&self, stage: usize) {
            self.0.lock().unwrap().push((stage, true));
        }

        fn ended(&self, stage: usize, _: Ended) {
            self.0.lock().unwrap().push((stage, false));
        }
    }

    #[test]
    fn what_it_watches_is_passed_on() {
        let bounds = [bound("one", 30)];
        let heard = Heard(Mutex::new(Vec::new()));
        let sandbox = Helper(Mutex::new(Vec::new()));
        let ((), _) = within(&bounds, (&heard, &sandbox, &Unwaited), None, |progress| {
            progress.began(0);
            progress.ended(0, Ended::Ran);
        });
        assert_eq!(*heard.0.lock().unwrap(), [(0, true), (0, false)]);
    }

    /// State transition of a stage: begun, past its limit, its program ended
    /// and named. Oracle: the watchdog's contract (`within`) -- a stage past
    /// its limit has the programs under its helpers ended, by `SIGKILL`, and
    /// the overrun names the stage and the maintainer script that ran. The
    /// program's end is said by its cause, the helper's report of the
    /// status `SIGKILL` left (137), never by how soon it came; the clock
    /// bounds only the wait for the helper's end (a liveness bound, §5d
    /// rule 45), which a program never ended -- one of ten minutes -- fails.
    #[test]
    fn a_stage_past_its_limit_has_its_programs_ended_and_named() {
        // The helper: a shell, whose child stands for the namespace's first
        // process, running under a maintainer script's name; the shell goes
        // on past it and says how it ended.
        let mut helper = atomos_testkit::run::command("sh")
            .arg("-c")
            .arg("bash -c 'exec -a /var/lib/dpkg/info/demo.postinst cat'; echo $?")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let sandbox = Helper(Mutex::new(vec![helper.id()]));
        // The script, under its name, is there before the limit passes; its
        // input is held open, so that it runs until it is ended.
        let (running, _input) = once_running(&mut helper);
        assert!(matches!(running, Running::Script { .. }), "{running:?}");
        let bounds = [bound("step \"Install demo\" (module demo)", 1)];
        let (status, overran) = within(&bounds, (&Silent, &sandbox, &Unwaited), None, |progress| {
            progress.began(0);
            // The stage's run: over when its helper is.
            let ended = atomos_testkit::run::ended(&helper, Timeout::Answer)
                .expect("the helper's end waited for");
            assert!(ended, "the stage's program was never ended");
            let status = atomos_testkit::run::reaped(&mut helper, Timeout::Answer).unwrap();
            sandbox.0.lock().unwrap().clear();
            status
        });
        assert!(status.success(), "the helper itself goes on: {status}");
        let mut said = String::new();
        std::io::Read::read_to_string(
            &mut helper.stdout.take().expect("the helper's output"),
            &mut said,
        )
        .expect("the helper's output read");
        assert_eq!(
            said.trim(),
            "137",
            "the program ended by the watchdog's SIGKILL, not by itself"
        );
        let overran = overran.expect("past its limit");
        assert_eq!(
            overran.running,
            Running::Script {
                package: "demo".to_owned(),
                script: "postinst".to_owned(),
                path: "/var/lib/dpkg/info/demo.postinst".to_owned(),
            },
            "{overran}"
        );
        assert_eq!(overran.what, "step \"Install demo\" (module demo)");
    }

    /// Metamorphic: two stages of the same limit of a second, the first
    /// begun first and allowed a minute besides, the second allowed
    /// nothing. Oracle: the watchdog's contract -- a stage's limit is its
    /// bound's and what it was allowed besides, and the first stage past
    /// its limit is the one reported. Without the allowance the first
    /// stage's deadline comes no later than the second's, and the first
    /// would be reported; with it, the second stage is the one past its
    /// limit, though the first has run longer. The event is the watchdog's
    /// look at what runs, which it makes once a stage is past its limit; no
    /// delay reaches the minute between the two deadlines, and nothing is
    /// judged by how long anything took.
    #[test]
    fn what_a_stage_is_allowed_besides_is_in_its_limit() {
        let bounds = [bound("step \"Install\"", 1), bound("step \"Configure\"", 1)];
        let (looking, looked) = mpsc::channel();
        let sandbox = Looked(looking);
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &Unwaited), None, |progress| {
            progress.allows(0, Duration::from_mins(1));
            progress.began(0);
            progress.began(1);
            // Over once a stage was found past its limit.
            atomos_testkit::waited::received(&looked, Timeout::Answer)
                .expect("a stage found past its limit");
            progress.ended(1, Ended::Ran);
            progress.ended(0, Ended::Ran);
        });
        let overran = overran.expect("past its limit");
        assert_eq!(
            overran.what, "step \"Configure\"",
            "the stage allowed a minute besides is within its limit: {overran}"
        );
        assert_eq!(overran.limit, Limit::seconds(1));
    }

    /// What a stage is allowed besides is added to its own limit, and the
    /// report names the two together: neither one alone, nor either twice.
    #[test]
    fn a_stage_past_its_limit_and_what_it_was_allowed_besides_is_held_to_both() {
        let bounds = [bound("step \"Install\"", 1)];
        let (looking, looked) = mpsc::channel();
        let sandbox = Looked(looking);
        let started = Instant::now();
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &Unwaited), None, |progress| {
            progress.allows(0, Duration::from_secs(1));
            progress.began(0);
            // Over once the watchdog has looked at what runs, past both.
            atomos_testkit::waited::received(&looked, Timeout::Answer)
                .expect("what runs looked at");
        });
        let overran = overran.expect("past its limit");
        assert_eq!(
            overran.limit,
            Limit::seconds(1).and(Duration::from_secs(1)),
            "{overran}"
        );
        assert!(started.elapsed() >= overran.limit.duration());
    }

    #[test]
    fn a_stage_with_nothing_to_end_is_ended_by_the_build() {
        let bounds = [bound("stage \"Compress\"", 1)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let (telling, hearing) = mpsc::channel();
        let ends = |overran: &Overran| {
            let _ = telling.send(overran.clone());
        };
        let started = Instant::now();
        let (told, overran) = within(
            &bounds,
            (&Silent, &sandbox, &Unwaited),
            Some(&ends),
            |progress| {
                progress.began(0);
                // Stuck, until the build is told to end.
                atomos_testkit::waited::received(&hearing, Timeout::Answer)
                    .expect("the build told to end")
            },
        );
        let overran = overran.expect("past its limit");
        assert_eq!(overran.running, Running::Itself);
        assert_eq!(told, overran);
        assert!(started.elapsed() >= Duration::from_secs(1));
    }

    #[test]
    fn the_report_names_a_program_by_its_command_line_and_process() {
        let overran = Overran {
            what: "stage \"Compress\"".to_owned(),
            limit: Limit::seconds(30),
            waited: Duration::ZERO,
            running: Running::Program {
                command: "xz -9".to_owned(),
                process: 42,
            },
        };
        assert_eq!(
            overran.to_string(),
            "stage \"Compress\" exceeded its limit of 30 s: `xz -9` (process 42) was running, \
           and was ended"
        );
    }

    #[test]
    fn a_stage_without_a_bound_is_passed_on_and_not_watched() {
        let heard = Heard(Mutex::new(Vec::new()));
        let sandbox = Helper(Mutex::new(Vec::new()));
        let ((), overran) = within(&[], (&heard, &sandbox, &Unwaited), None, |progress| {
            progress.began(0);
            progress.ended(0, Ended::Ran);
        });
        assert_eq!(overran, None);
        assert_eq!(*heard.0.lock().unwrap(), [(0, true), (0, false)]);
    }

    /// What `found` says of the program under `helper` once it runs under
    /// its own name, and its input, held open for it to run on: the program
    /// is `cat`, which answers the line it is given only once it has
    /// started -- the shell before it reads nothing -- so the line's return
    /// is the event. The helper's output stays its own, for what it says
    /// after.
    fn once_running(helper: &mut std::process::Child) -> (Running, std::process::ChildStdin) {
        use std::io::{Read as _, Write as _};
        let mut input = helper.stdin.take().expect("its input");
        input.write_all(b"running\n").expect("a line given");
        let mut output = helper.stdout.take().expect("its output");
        let patience = Timeout::Start.duration();
        let waited = Timespec::from(patience);
        let ready =
            poll(&mut [PollFd::new(&output, PollFlags::IN)], Some(&waited)).expect("polled");
        assert!(
            ready > 0,
            "the program has not answered within {patience:?}: {:?}",
            found(&[helper.id()])
        );
        let mut said = [0; 8];
        let read = output.read(&mut said).expect("its answer");
        assert_eq!(&said[..read], b"running\n", "the program's answer");
        helper.stdout = Some(output);
        (found(&[helper.id()]), input)
    }

    #[test]
    fn a_program_is_named_by_its_command_line_shortened_and_ended() {
        let name = format!("/usr/bin/{}", "x".repeat(250));
        let mut helper = atomos_testkit::run::command("sh")
            .arg("-c")
            .arg(r#"bash -c 'exec -a "$0" cat' "$1"; echo ended"#)
            .arg("sh")
            .arg(&name)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (running, _input) = once_running(&mut helper);
        let Running::Program { command, process } = running else {
            panic!("a program, under its own name: {running:?}");
        };
        assert_eq!(command, format!("{}...", &name[..200]));
        assert_eq!(super::parent_of(process), Some(helper.id()));
        assert!(end(&[helper.id()]), "a run in progress, to end");
        let status = atomos_testkit::run::reaped(&mut helper, Timeout::Answer).unwrap();
        assert!(status.success(), "the helper itself goes on: {status}");
    }

    #[test]
    fn a_program_is_named_by_its_whole_command_line_when_short() {
        let mut helper = atomos_testkit::run::command("sh")
            .arg("-c")
            .arg("cat -u; echo ended")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Forked, the shell's child is the shell until it starts `cat`.
        let (running, _input) = once_running(&mut helper);
        let Running::Program { command, process } = running else {
            panic!("a program: {running:?}");
        };
        assert_eq!(command, "cat -u");
        assert_eq!(super::parent_of(process), Some(helper.id()));
        assert!(end(&[helper.id()]), "a run in progress, to end");
        let status = atomos_testkit::run::reaped(&mut helper, Timeout::Answer).unwrap();
        assert!(status.success(), "the helper itself goes on: {status}");
    }

    /// Set where this test binary runs as the helper of
    /// `a_program_that_has_ended_and_is_not_yet_reaped_names_nothing`.
    const ENDED_CHILD: &str = "ATOMOS_ENGINE_WATCHDOG_ENDED_CHILD";

    // The helper is this test binary, not a shell: a shell reaps its ended
    // background child whenever its SIGCHLD comes before it executes the
    // next program (dash 0.5.12: `wait4(-1, WNOHANG)` between `true &` and
    // `exec sleep`, as strace read it), and the child's ID is gone. Nor is
    // the helper the test's own process, whose children are every test's
    // that runs beside it. The helper starts its child, learns its end
    // without reaping it, and stops itself: a stopped process waits for
    // nothing, so the child stays ended and unreaped until the helper is
    // killed.
    #[test]
    fn a_program_that_has_ended_and_is_not_yet_reaped_names_nothing() {
        if std::env::var_os(ENDED_CHILD).is_some() {
            #[expect(
                clippy::zombie_processes,
                reason = "the subject: a child that has ended and that its parent never reaps"
            )]
            let child = atomos_testkit::run::command("true")
                .spawn()
                .expect("its child");
            assert!(
                atomos_testkit::run::ended(&child, Timeout::Start).expect("waited for"),
                "its child never ended"
            );
            let own = Pid::from_child(std::process::id()).expect("a process");
            atomos_syscall_process::process::kill_process(own, Signal::STOP).expect("stopped");
            return;
        }
        let mut helper = atomos_testkit::run::test_started(
            "watchdog::tests::a_program_that_has_ended_and_is_not_yet_reaped_names_nothing",
            ENDED_CHILD,
            "1",
        )
        .expect("the helper");
        let process = atomos_syscall::process::pidfd_open(
            Pid::from_child(helper.id()).expect("a process"),
            PidfdFlags::empty(),
        )
        .expect("its pidfd");
        // It stops or ends, and either answers the wait; a helper that does
        // neither is killed at the bound, which ends it.
        let stopped = atomos_testkit::run::watched(process.as_fd(), Timeout::Start, || {
            atomos_syscall::process::waitid_pidfd_stopped(&process)
        })
        .expect("watched");
        // Read whole before the helper is ended, which a failed assertion
        // would otherwise leave stopped: its children, the state of each
        // (`proc_pid_stat(5)`, field 3), and what the watchdog names.
        let children = super::children_of(helper.id());
        let states: Vec<Option<String>> = children
            .iter()
            .map(|child| super::stat_field(*child, 3))
            .collect();
        let named = found(&[helper.id()]);
        helper.kill().unwrap();
        let end = atomos_testkit::run::reaped(&mut helper, Timeout::Answer).unwrap();
        assert_eq!(
            stopped,
            Ok(Some(Signal::STOP)),
            "the helper stopped itself; it ended {end}"
        );
        // Its one child: ended, and a zombie.
        assert_eq!(children.len(), 1, "the helper's children: {children:?}");
        assert_eq!(states, [Some("Z".to_owned())], "{children:?}");
        assert_eq!(named, Running::Itself);
    }

    #[test]
    fn a_stage_still_running_a_while_after_its_programs_were_ended_is_ended_by_the_build() {
        let bounds = [bound("stage \"Compress\"", 1)];
        // A run in progress whose helper has ended already -- no process has
        // this id, which is past the most the kernel gives (PID_MAX_LIMIT,
        // 2^22): there is something to end, and the stage goes on in this
        // process.
        let sandbox = Helper(Mutex::new(vec![u32::MAX]));
        let (telling, hearing) = mpsc::channel();
        let ends = |overran: &Overran| {
            let _ = telling.send(overran.clone());
        };
        let grace = Duration::from_millis(100);
        let started = Instant::now();
        let (told, overran) = held_to(
            &bounds,
            (&Silent, &sandbox, &Unwaited),
            (Some(&ends), grace),
            |progress| {
                progress.began(0);
                // Stuck, until the build is told to end.
                atomos_testkit::waited::received(&hearing, Timeout::Answer)
                    .expect("the build told to end")
            },
        );
        let overran = overran.expect("past its limit");
        assert_eq!(overran.running, Running::Itself);
        assert_eq!(told, overran);
        assert!(started.elapsed() >= Duration::from_secs(1) + grace);
    }

    /// A sandbox with no run in progress, which says when it was looked at.
    struct Looked(mpsc::Sender<()>);

    impl Sandbox for Looked {
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
            Ok(())
        }

        fn running(&self, with: &mut dyn FnMut(&[u32])) {
            let _ = self.0.send(());
            with(&[]);
        }
    }

    #[test]
    fn a_stage_past_its_limit_with_nothing_to_end_it_is_answered() {
        let bounds = [bound("stage \"Compress\"", 1)];
        let (looking, looked) = mpsc::channel();
        let sandbox = Looked(looking);
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &Unwaited), None, |progress| {
            progress.began(0);
            // Over once what runs has been looked at.
            atomos_testkit::waited::received(&looked, Timeout::Answer)
                .expect("what runs looked at");
        });
        let overran = overran.expect("past its limit");
        assert_eq!(overran.running, Running::Itself);
        assert_eq!(overran.what, "stage \"Compress\"");
    }

    /// A wait for the build's files, as a test stands for one.
    fn wait(came: u64, (lasted, quiet): (u64, u64)) -> atomos_oci::fetch::Wait {
        atomos_oci::fetch::Wait {
            url: "https://archive.test/pool/l/libllvm19.deb".to_owned(),
            size: 25_978_316,
            lasted: Duration::from_secs(lasted),
            came,
            quiet: Duration::from_secs(quiet),
            silence: Duration::from_secs(2550),
        }
    }

    #[test]
    fn the_report_names_a_wait_by_its_address_its_bytes_and_their_rate() {
        let overran = Overran {
            what: "step \"Install the desktop\" (module desktop)".to_owned(),
            limit: Limit::minutes(2),
            waited: Duration::from_mins(38),
            running: Running::Waiting(wait(1_000_000, (2600, 2560))),
        };
        assert_eq!(
            overran.to_string(),
            "step \"Install the desktop\" (module desktop) exceeded its limit of 2 min, besides \
             the 38 min it waited for the build's files: the build was waiting for \
             https://archive.test/pool/l/libllvm19.deb (25978316 bytes): 1000000 bytes came, of \
             its files or from their host, in 43 min 20 s, 384 bytes a second, and none for 42 \
             min 40 s, past the 42 min 30 s its fetcher goes without one and still fetches; a \
             wait cannot be interrupted, so the build ends"
        );
    }

    /// Waits whose bytes still come: credited all the time since `since`,
    /// and said to `looked` each time they are read.
    struct Advancing {
        since: Instant,
        looked: Mutex<mpsc::Sender<Instant>>,
    }

    impl super::Waits for Advancing {
        fn read(&self) -> atomos_oci::fetch::Waited {
            let now = Instant::now();
            let _ = self.looked.lock().unwrap().send(now);
            atomos_oci::fetch::Waited {
                credited: now - self.since,
                current: Some(wait(1, (0, 0))),
            }
        }
    }

    #[test]
    fn a_stage_waiting_for_files_whose_bytes_still_come_is_never_past_its_limit() {
        let bounds = [bound("step \"Install the desktop\"", 1)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let (looking, looked) = mpsc::channel();
        let waits = Advancing {
            since: Instant::now(),
            looked: Mutex::new(looking),
        };
        let began = Instant::now();
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &waits), None, |progress| {
            progress.began(0);
            // Waiting, until the watchdog has looked at the waits twice its
            // limit after the stage began -- past its own limit, credited.
            while looked
                .recv_timeout(Timeout::Answer.duration())
                .expect("looked at")
                < began + Duration::from_secs(2)
            {}
            progress.ended(0, Ended::Ran);
        });
        assert_eq!(overran, None);
        assert!(began.elapsed() >= Duration::from_secs(2));
    }

    /// Waits credited nothing more, a wait under way whose bytes stopped.
    struct Stopped(atomos_oci::fetch::Wait);

    impl super::Waits for Stopped {
        fn read(&self) -> atomos_oci::fetch::Waited {
            atomos_oci::fetch::Waited {
                credited: Duration::from_secs(7),
                current: Some(self.0.clone()),
            }
        }
    }

    #[test]
    fn a_wait_silent_past_the_fetchers_bound_ends_the_build_naming_what_it_waited_for() {
        let bounds = [bound("step \"Install the desktop\"", 1)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let waits = Stopped(wait(4096, (90, 80)));
        let (telling, hearing) = mpsc::channel();
        let ends = |overran: &Overran| {
            let _ = telling.send(overran.clone());
        };
        let began = Instant::now();
        let (told, overran) = within(
            &bounds,
            (&Silent, &sandbox, &waits),
            Some(&ends),
            |progress| {
                progress.began(0);
                hearing
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("the build told to end")
            },
        );
        let overran = overran.expect("past its limit");
        assert_eq!(told, overran);
        assert_eq!(overran.running, Running::Waiting(wait(4096, (90, 80))));
        assert_eq!(
            overran.waited,
            Duration::ZERO,
            "nothing credited since it began"
        );
        assert!(began.elapsed() >= Duration::from_secs(1));
    }

    /// The fetcher's own waits, at a stand-in archive: a stage whose limit
    /// is a fraction of its fetch from a host that sends its file at a slow
    /// steady rate is never past it, and has the file; one whose host stands
    /// still is given up by the fetcher, in its words, within its own
    /// bounds -- never by the stage's limit, which its waits move.
    #[test]
    fn a_stage_fetching_from_a_slow_archive_ends_by_the_fetchers_word() {
        use atomos_oci::fetch::{Error, Scheduler, Settings, Wanted};
        use atomos_testkit::hosted::{Fault, Hosted};

        let host = Hosted::start();
        let cache = tempfile::tempdir().expect("a directory of the test's own");
        let wanted = |path: &str, content: &[u8], fault| {
            host.host(path, content.to_vec(), fault);
            let sha256 = hex::encode(atomos_cryptography::digest::sha256(content));
            Wanted {
                sources: vec![host.url(path)],
                into: cache.path().join(format!("{sha256}.deb")),
                sha256,
                size: content.len() as u64,
                need: 1,
            }
        };
        // Two seconds at its rate; the stage is given one.
        let slow = wanted(
            "/pool/slow.deb",
            &vec![7; 20_000],
            Fault {
                slow: Some(10_000),
                ..Fault::default()
            },
        );
        let still = wanted(
            "/pool/still.deb",
            &vec![8; 20_000],
            Fault {
                cut_after: Some(0),
                still: true,
                ..Fault::default()
            },
        );
        let fetcher = Scheduler::new(Settings {
            still: Duration::from_millis(300),
            slowest: 1_000,
            body_at_least: Duration::from_millis(100),
            pause: Duration::from_millis(10),
            ..Settings::default()
        })
        .fetcher();
        let waits = fetcher.waits();
        let bounds = [bound("step \"Install the desktop\"", 1)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let began = Instant::now();
        let ((had, given_up), overran) =
            within(&bounds, (&Silent, &sandbox, &waits), None, |progress| {
                progress.began(0);
                let had = fetcher.have(&slow).map(|_| ());
                let given_up = fetcher.have(&still).map(|_| ());
                progress.ended(0, Ended::Ran);
                (had, given_up)
            });
        assert_eq!(overran, None, "past its limit");
        assert!(began.elapsed() >= Duration::from_secs(2));
        had.expect("the slow file had");
        assert!(
            matches!(&given_up, Err(Error::Unfetched { url, why })
                if *url == still.sources[0]
                    && why.starts_with("stood still: nothing came for 300ms after 0 bytes in ")
                    && why.ends_with(" bytes a second")),
            "{given_up:?}"
        );
    }
}
