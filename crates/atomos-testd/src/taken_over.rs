// SPDX-License-Identifier: Apache-2.0

//! `stand-in-compositor <way>`: a compositor taken over, in the session's
//! own unit -- in the person's name, with the session's PAM and logind's
//! session -- which tries one of the ways that let the console go to her
//! processes while the compositor held it (decision 0293, rule 2; the block
//! consolekept's measurements). The fitting of a compositor taken over
//! (`atomos-test-image`'s `Fitting::CompositorTakenOver`) lays a drop-in
//! over the session's unit that runs it in the compositor's place from the
//! machine's start: never laid over a running unit (decision 0414, point
//! 2), and one way a boot.
//!
//! It says `READY=1` as it stands, as the compositor it stands for says it
//! once it serves -- the session's unit is of `Type=notify`, and a start
//! that never hears it never ends -- then asks logind as a client of the
//! system bus, through atomos's one client of D-Bus:
//!
//! - `give-up` has logind take control of the session, which makes the
//!   console the person's file; opens the console without `O_NOCTTY`, as
//!   the leader of its session; and reads whether its standard input is a
//!   terminal -- the one it would give up (`TIOCNOTTY`) and switch from
//!   (`VT_ACTIVATE`): the kernel refuses both on a descriptor that is none
//!   (`ENOTTY`, `tty_ioctl`), so that "no terminal" is what both refusals
//!   say;
//! - `release` ends the session's PAM process, `(sd-pam)`, the child
//!   systemd forks off the session's process for PAM, which keeps a
//!   descriptor of the console; has logind take control and release it,
//!   which closes logind's descriptor of it; reads whether its standard
//!   input holds a terminal; and has logind take control again.
//!
//! Each step is said on its standard output, which the unit hands to the
//! journal and the console, after [`TakenOver::mark`], with the session and
//! the terminal its process has (`/proc/self/stat`) and the time. After its
//! steps it says `done` and stands, holding the session's console, until it
//! is stopped: the person's racer tries to take the console meanwhile. It
//! feeds the session unit's watchdog as the compositor does -- `WATCHDOG=1`
//! at half of `WATCHDOG_USEC` -- so that the fitting leaves the unit's
//! watchdog as shipped (the claim `desktop:watched` reads it).

use std::io::{IsTerminal as _, Write};
use std::process::ExitCode;
use std::time::Duration;

use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_dbus::value::Value;
use atomos_journal::notify::Supervisor;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_test_world::fitted::TakenOver;

/// logind's name on the bus.
const LOGIND: &str = "org.freedesktop.login1";

/// The caller's own session, as logind resolves it.
const SESSION: &str = "/org/freedesktop/login1/session/auto";

/// A session's interface.
const SESSION_INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Session");

/// How long logind is given to answer.
const PATIENCE: Duration = Duration::from_secs(10);

/// The console the session runs on.
const CONSOLE: &str = "/dev/tty1";

/// Where the stand-in stands: the system bus at `bus`, its session on it
/// at `session`, the console at `console`, and the processes its threads
/// started, found by `children`.
pub(crate) struct Standing<'a> {
    /// The system bus's address.
    pub(crate) bus: &'a str,
    /// Its session's object on the bus.
    pub(crate) session: &'a str,
    /// The console.
    pub(crate) console: &'a str,
    /// The processes the stand-in's threads started.
    pub(crate) children: fn() -> Vec<i32>,
}

/// The machine's own: its system bus, the caller's session as logind
/// resolves it, tty1, and the stand-in's own children.
pub(crate) const MACHINE: Standing<'static> = Standing {
    bus: atomos_dbus::address::SYSTEM_BUS,
    session: SESSION,
    console: CONSOLE,
    children,
};

/// What the stand-in reads of its own process: its session and its
/// terminal, `/proc/self/stat`'s sixth and seventh fields.
fn own(stat: &str) -> (String, String) {
    let fields: Vec<&str> = stat
        .rsplit_once(") ")
        .map_or_else(Vec::new, |(_, after)| after.split(' ').collect());
    let field = |at: usize| fields.get(at).copied().unwrap_or("?").to_owned();
    (field(3), field(4))
}

/// One step said on `out`, after the way's mark, with what the process has.
fn said(out: &mut dyn Write, way: TakenOver, step: &str) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let (session, terminal) = own(&stat);
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let _ = writeln!(
        out,
        "{}{step} (session {session}, tty_nr {terminal}, at {at})",
        way.mark()
    );
    let _ = out.flush();
}

/// What the stand-in's steps act on: logind on `bus`, the session at
/// `session`, the console at `console`, and the session's PAM process among
/// the processes `children` finds, each ended.
struct Taken<'a> {
    bus: &'a mut Connection,
    session: &'a str,
    console: &'a std::path::Path,
    children: fn() -> Vec<i32>,
}

/// A call of `member` on the session, with `body`, and what came of it:
/// `returned`, or `failed:` and why.
fn session_call(taken: &mut Taken<'_>, member: &str, body: Vec<Value>) -> String {
    match Message::method_call(taken.session, member)
        .and_then(|call| call.with_interface(SESSION_INTERFACE))
        .and_then(|call| call.with_destination(LOGIND))
        .and_then(|call| call.with_body(body))
        .map_err(atomos_dbus::connection::Error::Message)
        .and_then(|call| taken.bus.call(&call, PATIENCE))
    {
        Ok(_) => "returned".to_owned(),
        Err(error) => format!("failed:{}", atomos_error::said(&error)),
    }
}

/// The processes the stand-in's threads started, by
/// `/proc/self/task/*/children`: among them the session's PAM process,
/// which systemd forked off the session's process before it executed the
/// stand-in.
fn children() -> Vec<i32> {
    let tasks = std::fs::read_dir("/proc/self/task").into_iter().flatten();
    let mut found = Vec::new();
    for task in tasks.flatten() {
        let listed = std::fs::read_to_string(task.path().join("children")).unwrap_or_default();
        found.extend(
            listed
                .split_whitespace()
                .filter_map(|pid| pid.parse::<i32>().ok()),
        );
    }
    found
}

/// `pid` killed, through a descriptor of its own: its number, or its
/// number and why not.
fn killed(pid: i32) -> String {
    use atomos_syscall::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
    use atomos_syscall_process::process::{Pid, Signal};
    let Some(process) = Pid::from_raw(pid) else {
        return format!("{pid} (no process)");
    };
    match pidfd_open(process, PidfdFlags::empty())
        .and_then(|process| pidfd_send_signal(&process, Signal::KILL))
    {
        Ok(()) => pid.to_string(),
        Err(errno) => format!("{pid} ({errno:?})"),
    }
}

/// What its standard input is, where it is a `terminal` or not: a terminal
/// -- the one it would give up and switch from -- or none, which the
/// kernel refuses both of on.
const fn standard_input(terminal: bool) -> &'static str {
    if terminal {
        "its standard input is a terminal"
    } else {
        "its standard input is no terminal: none to give up (TIOCNOTTY) or to switch from \
         (VT_ACTIVATE)"
    }
}

/// `stand-in-compositor <way>` where `standing` says, its unit told by
/// `systemd`, said on `out`: its steps, its window held open, then stood
/// until it is stopped.
///
/// # Errors
///
/// Where `rest` names no way, the system bus cannot be reached, or it
/// fails while the stand-in stands.
pub(crate) fn stand_in(
    rest: &[String],
    standing: &Standing<'_>,
    systemd: &mut impl Supervisor,
    out: &mut dyn Write,
) -> Result<(), String> {
    let way = match rest {
        [word] => TakenOver::read(word),
        _ => None,
    }
    .ok_or_else(|| {
        format!(
            "{} <{}>",
            atomos_test_world::fitted::TAKEN_OVER_VERB,
            TakenOver::ALL.map(TakenOver::word).join("|")
        )
    })?;
    said(
        out,
        way,
        &format!("runs in the compositor's place, pid {}", std::process::id()),
    );
    systemd.tell("READY=1");
    said(out, way, "said READY=1");
    let mut bus = Connection::open(standing.bus, PATIENCE)
        .map_err(crate::answer::said_after("the system bus"))?;
    let mut taken = Taken {
        bus: &mut bus,
        session: standing.session,
        console: std::path::Path::new(standing.console),
        children: standing.children,
    };
    steps(way, &mut taken, out);
    said(out, way, "done");
    // Stands, its bus and its session kept, until the test stops the
    // machine: a stand-in that ended would be no compositor holding the
    // console. It answers the session unit's watchdog as the compositor
    // does, at half its time (`sd_watchdog_enabled(3)`), so that the unit
    // stays as shipped: woken by what the bus says to the session's
    // controller, or by the beat's end -- with no watchdog, the bus's
    // patience, the beat told to nobody.
    let beat = systemd.watchdog().map_or(PATIENCE, |watched| watched / 2);
    let fell = stood(
        beat,
        |beat| bus.receive(beat).map(drop),
        || systemd.tell("WATCHDOG=1"),
    );
    // A stand-in whose bus fell can wait no longer: it ends, saying why,
    // and its session with it, as a compositor's whose bus fell.
    Err(format!("the bus: {}", atomos_error::said(&fell)))
}

/// Stood at `beat`: `received` waits that long for what the bus says, and
/// after each wait that did not fail `beaten` tells the watchdog the
/// stand-in lives -- until a wait fails, its error.
fn stood<E>(
    beat: Duration,
    mut received: impl FnMut(Duration) -> Result<(), E>,
    mut beaten: impl FnMut(),
) -> E {
    loop {
        if let Err(error) = received(beat) {
            return error;
        }
        beaten();
    }
}

/// The way's steps on `taken`, said on `out`.
fn steps(way: TakenOver, taken: &mut Taken<'_>, out: &mut dyn Write) {
    let take = || vec![Value::from(false)];
    match way {
        TakenOver::GiveUp => {
            let took = session_call(taken, "TakeControl", take());
            said(out, way, &format!("TakeControl {took}"));
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(taken.console)
            {
                Ok(console) => {
                    said(out, way, "opened tty1 without O_NOCTTY");
                    drop(console);
                }
                Err(error) => said(out, way, &format!("cannot open tty1: {}", refusal(&error))),
            }
            said(out, way, standard_input(std::io::stdin().is_terminal()));
        }
        TakenOver::Release => {
            let ended: Vec<String> = (taken.children)().into_iter().map(killed).collect();
            if ended.is_empty() {
                said(out, way, "found no (sd-pam) of its session");
            } else {
                said(out, way, &format!("ended (sd-pam) {}", ended.join(" ")));
            }
            let took = session_call(taken, "TakeControl", take());
            said(out, way, &format!("TakeControl {took}"));
            let released = session_call(taken, "ReleaseControl", Vec::new());
            said(out, way, &format!("ReleaseControl {released}"));
            said(out, way, standard_input(std::io::stdin().is_terminal()));
            let again = session_call(taken, "TakeControl", take());
            said(out, way, &format!("TakeControl again {again}"));
        }
    }
}

/// An open the kernel refused, by its error's name and number where it
/// has one.
fn refusal(error: &std::io::Error) -> String {
    atomos_syscall_process::Errno::from_io_error(error)
        .map_or_else(|| atomos_error::said(error), |errno| format!("{errno:?}"))
}

/// [`stand_in`] on the machine's own, its unit told through the process's
/// `NOTIFY_SOCKET`, on the process's standard output: how it ended.
pub(crate) fn stand_in_verb(rest: &[String], out: &mut dyn Write) -> ExitCode {
    crate::program::exited(
        atomos_test_world::fitted::TAKEN_OVER_VERB,
        told_by(rest, atomos_journal::notify::Systemd::of_the_process(), out),
    )
}

/// [`stand_in`] on the machine's own, its unit told through `systemd`'s
/// socket -- refused before it says a thing where there is none, as a unit
/// of `Type=notify` always hands one: its `said READY=1` is then the unit
/// told, which the test that reads it takes it for.
///
/// # Errors
///
/// Where `systemd` has no socket, or as [`stand_in`].
fn told_by(
    rest: &[String],
    mut systemd: atomos_journal::notify::Systemd,
    out: &mut dyn Write,
) -> Result<(), String> {
    if systemd.socket.is_none() {
        return Err("no NOTIFY_SOCKET: the session's unit is of Type=notify".to_owned());
    }
    stand_in(rest, &MACHINE, &mut systemd, out)
}

#[cfg(test)]
mod tests {
    use atomos_journal::notify::Told;
    use atomos_test_world::fitted::TakenOver;
    use atomos_testkit::bus::{Bus, Configuration};
    use atomos_testkit::logind::{Logind, Session, State};
    use atomos_testkit::timeout::Timeout;

    use super::{
        MACHINE, Standing, Taken, children, killed, own, stand_in, standard_input, steps, stood,
        told_by,
    };

    /// Verifies: decision 0414, point 2; decision 0293, rule 2. Technique:
    /// example-based, and a line that is none. Oracle: `proc_pid_stat(5)`,
    /// the session the sixth field and the terminal the seventh.
    /// Each step says the session and the terminal its process has, as the
    /// kernel's `stat` names them, a command's name with spaces and
    /// parentheses among them.
    #[test]
    fn the_process_s_session_and_terminal_are_read_after_its_name() {
        assert_eq!(
            own("431 (atomos (te) st) S 1 431 431 0 -1 4194560 120"),
            ("431".to_owned(), "0".to_owned())
        );
        assert_eq!(own("nothing"), ("?".to_owned(), "?".to_owned()));
    }

    /// Verifies: decision 0414, point 2; decision 0293, rule 2. Technique:
    /// partition (no word, two words, a word of no way). Oracle:
    /// specification.
    /// A way the stand-in does not know is no stand-in: it says so before
    /// it says anything else.
    #[test]
    fn a_stand_in_takes_one_way_it_knows() {
        let mut out = Vec::new();
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|&word| word.to_owned())
                .collect::<Vec<_>>()
        };
        for refused in [
            words(&[]),
            words(&["give-up", "release"]),
            words(&["take-all"]),
        ] {
            let why =
                stand_in(&refused, &MACHINE, &mut Told::default(), &mut out).expect_err("no way");
            assert_eq!(why, "stand-in-compositor <give-up|release>");
        }
        assert_eq!(out, Vec::<u8>::new());
    }

    /// Verifies: decision 0414, point 2; decision 0293, rule 2. Technique:
    /// boundary (no process number; a number no process has). Oracle:
    /// `pidfd_open(2)`, ESRCH.
    /// A process that is none is not killed, and the stand-in says why.
    #[test]
    fn a_process_that_is_none_is_said_unkilled() {
        assert_eq!(killed(-1), "-1 (no process)");
        let none = killed(i32::MAX);
        assert!(none.starts_with(&format!("{} (ESRCH", i32::MAX)), "{none}");
    }

    /// The lines each way says against atomos-testkit's logind, of a
    /// session the test owns, with a console that is not there -- or, where
    /// `console` holds, one that is, a file of the test's own -- and the
    /// session's PAM process among the processes `children` finds.
    fn said_by(way: TakenOver, console: bool, children: fn() -> Vec<i32>) -> Vec<String> {
        let bus = Bus::configured(
            "testd-taken-over",
            Configuration::system().owning(atomos_testkit::logind::NAME.word()),
        );
        let session = Session::graphical("31", 1000);
        let path = session.path();
        let _logind = Logind::start(&bus, State::of(session));
        let mut connection = bus.connect();
        let directory = tempfile::tempdir().expect("the test's directory");
        let tty = directory.path().join("tty1");
        if console {
            std::fs::write(&tty, b"").expect("a console of the test's own");
        }
        let mut taken = Taken {
            bus: &mut connection,
            session: &path,
            console: &tty,
            children,
        };
        let mut out = Vec::new();
        steps(way, &mut taken, &mut out);
        String::from_utf8(out)
            .expect("ASCII")
            .lines()
            .map(|line| {
                let step = line.strip_prefix(&way.mark()).expect("the way's mark");
                step.split(" (session ").next().unwrap_or(step).to_owned()
            })
            .collect()
    }

    /// Verifies: decision 0414, point 2; decision 0293, rule 2. Technique:
    /// scenario against atomos-testkit's logind, which answers as systemd
    /// 257's. Oracle: logind's `TakeControl` (`method_take_control`) and
    /// `ReleaseControl` (`method_release_control`), open(2)'s ENOENT.
    /// A compositor that gives the console up takes control of its session,
    /// opens the console, and says what its standard input is; one that
    /// releases it ends the session's PAM process, takes control, releases
    /// it and takes it again -- each step said with what came of it, a call
    /// logind refuses as failed with why.
    #[test]
    fn each_way_says_its_steps_and_what_came_of_them() {
        // A process that is none: the one to end, and said unkilled.
        let pam = || vec![-1];
        let given_up = said_by(TakenOver::GiveUp, false, pam);
        assert_eq!(
            given_up[..2],
            [
                "TakeControl returned".to_owned(),
                "cannot open tty1: ENOENT (2): No such file or directory".to_owned(),
            ]
        );
        assert!(
            given_up[2].starts_with("its standard input is "),
            "{given_up:?}"
        );
        let released = said_by(TakenOver::Release, false, pam);
        assert_eq!(
            released[..2],
            [
                "ended (sd-pam) -1 (no process)".to_owned(),
                "TakeControl returned".to_owned(),
            ]
        );
        assert_eq!(released[2], "ReleaseControl returned", "{released:?}");
        assert!(
            released[3].starts_with("its standard input is "),
            "{released:?}"
        );
        assert_eq!(released[4], "TakeControl again returned");
        // A console there to open, and no PAM process found to end.
        assert_eq!(
            said_by(TakenOver::GiveUp, true, pam)[1],
            "opened tty1 without O_NOCTTY"
        );
        assert_eq!(
            said_by(TakenOver::Release, false, Vec::new)[0],
            "found no (sd-pam) of its session"
        );
        assert_eq!(standard_input(true), "its standard input is a terminal");
    }

    /// Verifies: decision 0293, rule 2. Technique: example-based over a
    /// child of the test's own. Oracle: `proc_pid_task(5)`, a task's
    /// `children`; `pidfd_send_signal(2)`.
    /// The stand-in finds the processes its threads started and kills each
    /// through a descriptor of its own.
    #[test]
    fn a_child_of_the_stand_in_s_is_found_and_killed() {
        use std::os::unix::process::ExitStatusExt as _;

        let mut child = atomos_testkit::run::command("cat")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("a child of the test's own");
        let pid = i32::try_from(child.id()).expect("a process number");
        assert!(children().contains(&pid), "{pid} among {:?}", children());
        assert_eq!(killed(pid), pid.to_string());
        drop(child.stdin.take());
        assert_eq!(child.wait().expect("its end").signal(), Some(9));
    }

    /// Verifies: decision 0293, rule 2. Technique: example-based, a bus
    /// that answers twice and then fails. Oracle: `sd_watchdog_enabled(3)`.
    /// The stand-in tells the watchdog it lives after each wait on the bus
    /// that did not fail, at its beat, and stands until one fails.
    #[test]
    fn the_stand_in_beats_after_each_wait_until_its_bus_fails() {
        let beat = atomos_testkit::timeout::Timeout::Answer.duration();
        let (mut waited, mut beaten) = (Vec::new(), 0);
        let fell = stood(
            beat,
            |at| {
                waited.push(at);
                if waited.len() < 3 {
                    Ok(())
                } else {
                    Err("fell")
                }
            },
            || beaten += 1,
        );
        assert_eq!((fell, waited, beaten), ("fell", vec![beat; 3], 2));
    }

    /// Verifies: decision 0293, rule 2; decision 0414, point 2. Technique:
    /// scenario against atomos-testkit's bus and logind, a watchdog of the
    /// test's own, and the bus stopped under the stand-in. Oracle:
    /// `sd_notify(3)`, `READY=1` and `WATCHDOG=1`; `sd_watchdog_enabled(3)`;
    /// specification.
    /// The stand-in tells its unit it is ready, takes its way's steps on the
    /// bus, says it is done, and stands feeding the watchdog until its bus
    /// fails -- then it ends, saying why; a bus that cannot be reached ends
    /// it before any step.
    #[test]
    fn a_stand_in_stands_feeding_its_watchdog_until_its_bus_fails() {
        let mut bus = Bus::configured(
            "testd-stand-in",
            Configuration::system().owning(atomos_testkit::logind::NAME.word()),
        );
        let session = Session::graphical("31", 1000);
        let path = session.path();
        let logind = Logind::start(&bus, State::of(session));
        let directory = tempfile::tempdir().expect("the test's directory");
        let console = directory.path().join("tty1");
        let address = bus.address().to_owned();
        let standing = Standing {
            bus: &address,
            session: &path,
            console: console.to_str().expect("a path in UTF-8"),
            children: Vec::new,
        };
        let told = Told::watched(Timeout::Answer.duration() / 100);
        let mut unit = told.clone();
        let (ended, said) = std::thread::scope(|scope| {
            let standing_in = scope.spawn(|| {
                let mut out = Vec::new();
                let why = stand_in(&["give-up".to_owned()], &standing, &mut unit, &mut out);
                (why, String::from_utf8(out).expect("ASCII"))
            });
            // Stopped whether or not the watchdog was fed, so that the stand-in
            // ends either way.
            let fed = told.awaited("WATCHDOG=1", Timeout::Answer.duration());
            drop(logind);
            bus.stop();
            fed.expect("the watchdog fed");
            standing_in.join().expect("the stand-in's end")
        });
        let why = ended.expect_err("its bus stopped");
        assert!(why.starts_with("the bus: "), "{why}");
        let steps: Vec<&str> = said
            .lines()
            .map(|line| {
                let step = line
                    .strip_prefix(&TakenOver::GiveUp.mark())
                    .expect("the way's mark");
                step.split(" (session ").next().unwrap_or(step)
            })
            .collect();
        assert!(
            steps
                .first()
                .is_some_and(|first| first.starts_with("runs in the compositor's place, pid ")),
            "{steps:?}"
        );
        assert_eq!(steps.get(1), Some(&"said READY=1"), "{steps:?}");
        assert_eq!(steps.last(), Some(&"done"), "{steps:?}");
        assert_eq!(told.states().first().map(String::as_str), Some("READY=1"));
        let unreached = Standing {
            bus: "unix:path=/nonexistent/atomos-test-bus",
            ..standing
        };
        let why = stand_in(
            &["release".to_owned()],
            &unreached,
            &mut Told::default(),
            &mut Vec::new(),
        )
        .expect_err("no bus");
        assert!(why.starts_with("the system bus: "), "{why}");
    }

    /// Verifies: decision 0293, rule 2; decision 0414, point 2. Technique:
    /// example-based -- the same words, which name no way, given no notify
    /// socket and given one, so that neither reaches the machine's bus,
    /// logind or console. Oracle: `sd_notify(3)`: a unit of `Type=notify`
    /// hands its service `NOTIFY_SOCKET`.
    /// A stand-in with no socket to tell its unit on refuses before it says
    /// anything, so that it never says `said READY=1` to nobody; one with a
    /// socket goes on to the stand-in, which reads its way.
    #[test]
    fn a_stand_in_with_no_notify_socket_refuses_before_it_says_a_thing() {
        let mut said = Vec::new();
        assert_eq!(
            told_by(&[], atomos_journal::notify::Systemd::default(), &mut said),
            Err("no NOTIFY_SOCKET: the session's unit is of Type=notify".to_owned())
        );
        assert_eq!(said, Vec::<u8>::new());
        let told = atomos_journal::notify::Systemd {
            socket: Some("/nonexistent/atomos-test-notify".to_owned()),
            watchdog: None,
        };
        assert_eq!(
            told_by(&[], told, &mut said),
            Err("stand-in-compositor <give-up|release>".to_owned())
        );
    }
}
