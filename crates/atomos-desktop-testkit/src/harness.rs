// SPDX-License-Identifier: Apache-2.0

//! The harness of a `harness = false` test target that draws windows.
//!
//! GTK is started once per process, on one thread, and every call into it
//! is made from that thread; libtest's runner starts a thread per test, and
//! its `#[test]` functions cannot share one. A target of window tests is
//! therefore a `main` that hands its tests to a [`Harness`], which reads
//! libtest's arguments and runs them on the thread GTK was started on, one
//! after another (decision 0104).
//!
//! It runs them in a child process of its own. The process the target was
//! started as starts the headless [`Display`] and starts itself again, its
//! arguments passed on and its environment written whole -- the display's,
//! the settings schemas the test names, and from its own only what a
//! test's run needs from it: where coverage writes its profile, how a
//! backtrace is shown, and the project's own switches, `ATOMOS_BLESS` among
//! them. A process cannot change its own environment once it has threads
//! (`set_var` is unsafe in Rust 2024), and the child's is right before its
//! first instruction. The child runs the tests and its exit code is the
//! target's. Listing the tests, as `cargo test -- --list` and nextest do,
//! starts no display.
//!
//! A target may name variables of its own ([`Harness::environment`]):
//! they are written last, and so replace any of the above of the same
//! name, the display's session bus or the settings schemas among them.
//!
//! The display gives no system bus: its address is the testkit's closed
//! one. A target whose app is a system service's client, or whose fakes
//! play one -- polkitd, localed, timedated, accountsservice -- asks for a
//! system bus of the run's own ([`Harness::system_bus`]), configured as
//! the machine's is: only the names it lists may be owned on it.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitCode, ExitStatus};
use std::time::{Duration, Instant};

use atomos_testkit::bus::{self, Bus, Configuration};
use atomos_testkit::run::orphanless;
use atomos_testkit::timeout::Timeout;
use gtk::prelude::*;
use libtest_mimic::{Arguments, Trial};

use crate::display::{self, Display};
use crate::warnings;

/// The variable that tells the child it is one.
const CHILD: &str = "ATOMOS_DESKTOP_TEST_CHILD";

/// The test this process runs now, as the harness named it: a window
/// target runs every test of its own in one process, on GTK's one thread,
/// so a test's name is the harness's to say, not the thread's.
static RUNNING: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);

/// The name of the test the harness runs in this process now, where it
/// runs one: what a failed test keeps is kept by it ([`crate::picture`]).
pub(crate) fn running() -> Option<&'static str> {
    *RUNNING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Says `name` as the test running now, or none.
fn run_as(name: Option<&'static str>) {
    *RUNNING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = name;
}

/// The variables of the parent's environment the child is given: those a
/// run of tests is configured by, and none of a desktop session's -- the
/// zone among them, which the flakes stage varies to find a test that
/// depends on the machine's (CONTRIBUTING §5d rule 44): left out, every
/// window test read the machine's zone, whatever the run was given.
const KEPT: [&str; 6] = [
    "LLVM_PROFILE_FILE",
    "RUST_BACKTRACE",
    "RUST_LIB_BACKTRACE",
    "RUST_TEST_NOCAPTURE",
    "TMPDIR",
    "TZ",
];

/// The prefixes of the parent's variables the child is given as well: the
/// project's own switches, and coverage's.
const KEPT_PREFIXES: [&str; 3] = ["ATOMOS_", "CARGO_LLVM_COV", "PROPTEST_"];

/// One test: its name and its body, which panics when it fails.
#[derive(Debug, Clone, Copy)]
pub struct Test {
    name: &'static str,
    body: fn(),
    /// Why the test runs only when asked for, where it does.
    reason: Option<&'static str>,
}

impl Test {
    /// A test that runs by default.
    #[must_use]
    pub const fn new(name: &'static str, body: fn()) -> Self {
        Self {
            name,
            body,
            reason: None,
        }
    }

    /// A test that runs only when asked for with `--ignored` or
    /// `--include-ignored`, for `reason`, written as `#[ignore = "..."]`
    /// would say it: an oracle's or a measurement's (§5d rule 33), which the
    /// `contract` stage reads from the call. libtest's runner shows no
    /// reason; the call is where it is read.
    #[must_use]
    pub const fn ignored(name: &'static str, reason: &'static str, body: fn()) -> Self {
        Self {
            name,
            body,
            reason: Some(reason),
        }
    }
}

/// What went wrong running the tests, other than a test failing.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The display could not be started.
    #[error("the headless display could not be started")]
    Display(#[from] display::Error),
    /// The display could not be ended whole.
    #[error("the headless display could not be ended")]
    End(#[source] display::Error),
    /// The test binary could not be found to start again.
    #[error("the test binary could not be found to start it again")]
    Binary(#[source] io::Error),
    /// The child could not be started.
    #[error("the test binary could not be started again on the display")]
    Start(#[source] io::Error),
    /// Whether the child had ended could not be asked.
    #[error("whether the tests' process has ended could not be asked")]
    Wait(#[source] io::Error),
    /// The child did not end in time, and was killed.
    #[error("the tests did not end within {waited:?}, and were stopped")]
    Late {
        /// How long they ran.
        waited: Duration,
    },
    /// The child ended by a signal.
    #[error("the tests' process ended by {status}")]
    Signalled {
        /// How it ended.
        status: ExitStatus,
    },
    /// GTK could not be started in the child.
    #[error("GTK could not be started on the headless display")]
    Gtk(#[source] gtk::glib::BoolError),
}

/// The tests of one target, and what they run with.
#[derive(Debug)]
pub struct Harness {
    tests: Vec<Test>,
    schemas: Option<PathBuf>,
    data: Vec<PathBuf>,
    environment: Vec<(OsString, OsString)>,
    system: Option<Configuration>,
}

impl Harness {
    /// The target's tests.
    #[must_use]
    pub fn new(tests: Vec<Test>) -> Self {
        Self {
            tests,
            schemas: None,
            data: Vec::new(),
            environment: Vec::new(),
            system: None,
        }
    }

    /// A system bus of the run's own, as `configuration` says, in place of
    /// the closed address the display gives: started with the display and
    /// stopped with it, its address the tests' process's
    /// `DBUS_SYSTEM_BUS_ADDRESS`.
    #[must_use]
    pub fn system_bus(mut self, configuration: Configuration) -> Self {
        self.system = Some(configuration);
        self
    }

    /// The directory of compiled settings schemas the tests' process looks
    /// its schemas up in, `GSETTINGS_SCHEMA_DIR`: the app's own, compiled
    /// into a fixture of the target (§5d rule 32).
    #[must_use]
    pub fn schemas(mut self, directory: impl Into<PathBuf>) -> Self {
        self.schemas = Some(directory.into());
        self
    }

    /// A data directory the tests' process looks in before the system's
    /// (`XDG_DATA_DIRS`): an app's own `data/`, whose `icons/` its about
    /// dialog's icon is found in, or a fixture whose `applications/` names
    /// the handler a test launches. Directories named first are looked in
    /// first.
    #[must_use]
    pub fn data(mut self, directory: impl Into<PathBuf>) -> Self {
        self.data.push(directory.into());
        self
    }

    /// A variable of the tests' process's environment, `name` set to
    /// `value` after the display's own and so in place of one of them: a
    /// target whose tests run where something the display gives is
    /// missing, its session bus among them. The value replaces any other of
    /// the name, the display's, the schemas' or one kept from the target's
    /// own process; it does not extend it.
    #[must_use]
    pub fn environment(mut self, name: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.environment.push((name.into(), value.into()));
        self
    }

    /// Runs the tests as libtest's arguments ask, and returns the target's
    /// exit code: in the child, the tests' own; in the parent, the child's.
    ///
    /// # Errors
    ///
    /// When the display or the child cannot be started, the child does not
    /// end in time or ends by a signal, or the display cannot be ended whole
    /// -- not when a test fails, which the exit code says.
    pub fn run(self) -> Result<ExitCode, Error> {
        let mut arguments = Arguments::from_args();
        let child = std::env::var_os(CHILD).is_some();
        if child {
            // Before GTK can say anything: GLib takes one writer a process.
            warnings::kept();
            gtk::init().map_err(Error::Gtk)?;
            adw::init().map_err(Error::Gtk)?;
            // A test sees a widget where it ends up, not on its way there:
            // a dialog's opening, a page's sliding in, drawn at once.
            for display in gtk::gdk::DisplayManager::get().list_displays() {
                gtk::Settings::for_display(&display).set_gtk_enable_animations(false);
            }
            // GTK's thread is the main thread, and every test runs on it.
            arguments.test_threads = Some(1);
        }
        // A list of the tests needs no display.
        if child || arguments.list {
            let conclusion = libtest_mimic::run(&arguments, trials(&self.tests));
            // The session's fakes, where a test started them, end with the
            // tests.
            crate::session::ended();
            return Ok(conclusion.exit_code());
        }
        let display = Display::start()?;
        let system = self
            .system
            .clone()
            .map(|configuration| Bus::configured("display-system", configuration));
        // The display ends however the tests did -- passed, failed, late or
        // never started -- and what it could not take away is said; where
        // the tests' run went wrong as well, that is said first.
        let code = self.ran(&display, system.as_ref()).and_then(exit_code);
        drop(system);
        let ended = display.end().map_err(Error::End);
        let code = code?;
        ended?;
        Ok(code)
    }

    /// Starts the test binary again on `display`, with `system` as its
    /// system bus where the target asked for one, and waits for it to end.
    fn ran(&self, display: &Display, system: Option<&Bus>) -> Result<ExitStatus, Error> {
        let binary = std::env::current_exe().map_err(Error::Binary)?;
        // Under setpriv too: a harness killed past its deadline takes the
        // test process with it, as it takes the display.
        let mut command = orphanless(binary);
        command
            .args(std::env::args_os().skip(1))
            .env_clear()
            .envs(kept(std::env::vars_os()))
            .envs(display.environment())
            .envs(system.map(|bus| (bus::SYSTEM_BUS, bus.address())))
            .env(CHILD, "1");
        if let Some(schemas) = &self.schemas {
            command.env("GSETTINGS_SCHEMA_DIR", schemas);
        }
        command.env(
            "XDG_DATA_DIRS",
            data_directories(&self.data, &display.data()),
        );
        command.envs(self.environment.iter().map(|(name, value)| (name, value)));
        let mut started = command.spawn().map_err(Error::Start)?;
        waited(&mut started, Timeout::Scenario.duration())
    }
}

/// The data directories of the tests' process: `named` first, then
/// `system`, the system's as the display shows it, where the themes, the
/// MIME database and the sounds are.
fn data_directories(named: &[PathBuf], system: &Path) -> OsString {
    let mut joined = OsString::new();
    for directory in named {
        joined.push(directory);
        joined.push(":");
    }
    joined.push(system);
    joined
}

/// How a child ended, once it has, or the error that it did not within
/// `bound` -- having killed it.
fn waited(child: &mut Child, bound: Duration) -> Result<ExitStatus, Error> {
    let began = Instant::now();
    let ended = atomos_testkit::processes::ended_within(child.id(), bound);
    settled(child, ended.map_err(io::Error::from), began)
}

/// How `child` ended, as the wait for its end since `began` said: its status
/// where it ended; else -- the bound passed, or the wait could not be asked
/// -- the child killed and reaped, so that no failed wait leaves it running,
/// and why.
fn settled(
    child: &mut Child,
    ended: Result<bool, io::Error>,
    began: Instant,
) -> Result<ExitStatus, Error> {
    if matches!(ended, Ok(true)) {
        return child.wait().map_err(Error::Wait);
    }
    let _ = child.kill();
    let _ = child.wait();
    match ended {
        Err(error) => Err(Error::Wait(error)),
        Ok(_) => Err(Error::Late {
            waited: began.elapsed(),
        }),
    }
}

/// The exit code of a run whose child ended so.
fn exit_code(status: ExitStatus) -> Result<ExitCode, Error> {
    status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .map(ExitCode::from)
        .ok_or(Error::Signalled { status })
}

/// The tests as libtest's runner takes them: the windows a test opened
/// and did not close as it failed are destroyed before the next test runs
/// -- the tests share a process, and a window left by one failure failed
/// the next test that counts the windows (the Sound Recorder's,
/// measurement 0163). What else the failed test left on the main
/// context, a future or a timeout, stays.
fn trials(tests: &[Test]) -> Vec<Trial> {
    tests
        .iter()
        .map(|test| {
            let (name, body) = (test.name, test.body);
            Trial::test(test.name, move || {
                let before = gtk::Window::list_toplevels();
                run_as(Some(name));
                let ran = std::panic::catch_unwind(body);
                run_as(None);
                if let Err(failure) = ran {
                    // Every toplevel of GTK 4 is a window.
                    for window in opened_since(&before, gtk::Window::list_toplevels())
                        .into_iter()
                        .filter_map(|left| left.downcast::<gtk::Window>().ok())
                    {
                        window.destroy();
                    }
                    std::panic::resume_unwind(failure);
                }
                Ok(())
            })
            .with_ignored_flag(test.reason.is_some())
        })
        .collect()
}

/// What of `now` was not in `before`: the windows a test opened.
fn opened_since<T: PartialEq>(before: &[T], now: Vec<T>) -> Vec<T> {
    now.into_iter()
        .filter(|item| !before.contains(item))
        .collect()
}

/// The variables of an environment a child of the harness is given.
fn kept(
    environment: impl Iterator<Item = (OsString, OsString)>,
) -> impl Iterator<Item = (OsString, OsString)> {
    environment.filter(|(name, _)| {
        name.to_str().is_some_and(|name| {
            name != CHILD
                && (KEPT.contains(&name)
                    || KEPT_PREFIXES.iter().any(|prefix| name.starts_with(prefix)))
        })
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::process::ExitCode;
    use std::time::{Duration, Instant};

    use super::{
        CHILD, Error, Test, data_directories, exit_code, kept, opened_since, settled, trials,
        waited,
    };
    use crate::display;

    #[test]
    fn a_display_left_behind_fails_the_run_with_its_cause() {
        let left = Error::End(display::Error::Removal {
            directory: "/tmp/atomos-display-left".into(),
            source: std::io::Error::from(std::io::ErrorKind::ResourceBusy),
        });
        assert_eq!(
            atomos_error::said(&left),
            "the headless display could not be ended: the display's runtime directory \
             /tmp/atomos-display-left could not be removed: resource busy"
        );
    }

    #[test]
    fn the_child_is_given_a_run_s_switches_and_nothing_of_a_session() {
        let environment = [
            ("LLVM_PROFILE_FILE", "/target/%p.profraw"),
            ("ATOMOS_BLESS", "1"),
            ("CARGO_LLVM_COV_TARGET_DIR", "/target"),
            ("PROPTEST_CASES", "64"),
            ("TMPDIR", "/tmp"),
            ("WAYLAND_DISPLAY", "wayland-0"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
            ("LANG", "de_DE.UTF-8"),
            ("LANGUAGE", "de"),
            ("HOME", "/home/someone"),
            (CHILD, "1"),
        ]
        .map(|(name, value)| (OsString::from(name), OsString::from(value)));
        let names: Vec<OsString> = kept(environment.into_iter())
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names,
            [
                "LLVM_PROFILE_FILE",
                "ATOMOS_BLESS",
                "CARGO_LLVM_COV_TARGET_DIR",
                "PROPTEST_CASES",
                "TMPDIR"
            ]
        );
    }

    #[test]
    fn a_failed_test_s_windows_are_those_it_opened_and_no_other() {
        assert_eq!(opened_since(&["kept"], vec!["kept", "opened"]), ["opened"]);
        assert_eq!(
            opened_since(&["kept", "closed"], vec!["kept"]),
            Vec::<&str>::new()
        );
        assert_eq!(opened_since(&[], vec!["opened"]), ["opened"]);
    }

    #[test]
    fn named_data_directories_come_before_the_system_s() {
        let system = std::path::Path::new("/run/display/share");
        assert_eq!(data_directories(&[], system), "/run/display/share");
        assert_eq!(
            data_directories(&["/app/data".into(), "/fixture".into()], system),
            "/app/data:/fixture:/run/display/share"
        );
    }

    #[test]
    fn the_zone_the_run_is_given_is_the_child_s_and_a_session_s_variable_is_not() {
        let environment = [
            (OsString::from("TZ"), OsString::from("Pacific/Kiritimati")),
            (OsString::from("DISPLAY"), OsString::from(":0")),
            (OsString::from("TMPDIR"), OsString::from("/tmp/a")),
        ];
        assert_eq!(
            kept(environment.into_iter()).collect::<Vec<_>>(),
            [
                (OsString::from("TZ"), OsString::from("Pacific/Kiritimati")),
                (OsString::from("TMPDIR"), OsString::from("/tmp/a")),
            ]
        );
    }

    #[test]
    fn a_name_that_is_no_text_is_not_kept() {
        use std::os::unix::ffi::OsStringExt as _;
        let environment = [(OsString::from_vec(vec![0xff]), OsString::from("x"))];
        assert_eq!(kept(environment.into_iter()).count(), 0);
    }

    #[test]
    fn each_test_is_a_trial_ignored_as_it_says() {
        fn nothing() {}
        let made = trials(&[
            Test::new("drawn", nothing),
            Test::ignored(
                "asked",
                "an oracle: needs nothing, and the mechanism stage runs it",
                nothing,
            ),
        ]);
        let named: Vec<(&str, bool)> = made
            .iter()
            .map(|trial| (trial.name(), trial.has_ignored_flag()))
            .collect();
        assert_eq!(named, [("drawn", false), ("asked", true)]);
    }

    #[test]
    fn a_child_that_ends_in_time_is_waited_for_and_its_code_is_the_run_s() {
        let mut child = atomos_testkit::run::command("/usr/bin/sh")
            .args(["-c", "exit 3"])
            .spawn()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let status = waited(
            &mut child,
            atomos_testkit::timeout::Timeout::Start.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let code =
            exit_code(status).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(3)));
    }

    #[test]
    fn a_child_that_does_not_end_in_time_is_killed() {
        let mut child = atomos_testkit::run::command("/usr/bin/sleep")
            .arg("600")
            .spawn()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let late = waited(&mut child, Duration::ZERO)
            .map(|_| ())
            .expect_err("no time to end in");
        assert!(matches!(late, Error::Late { .. }), "{late:?}");
        let status = child
            .wait()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let signalled = exit_code(status)
            .map(|_| ())
            .expect_err("ended by a signal");
        assert!(
            matches!(signalled, Error::Signalled { .. }),
            "{signalled:?}"
        );
        assert_eq!(
            atomos_error::said(&signalled),
            "the tests' process ended by signal: 9 (SIGKILL)"
        );
    }

    /// Fault injection: a wait for the child's end that could not be asked
    /// -- the kernel refused its pidfd or its poll -- fails the run saying
    /// so, and leaves no child running: it is killed and reaped as a late
    /// one is (oracle: the child's status, SIGKILL, taken by the wait).
    #[test]
    fn a_child_whose_end_could_not_be_asked_is_killed_and_reaped() {
        let mut child = atomos_testkit::run::command("/usr/bin/sleep")
            .arg("600")
            .spawn()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refused = std::io::Error::from_raw_os_error(12);
        let failed = settled(&mut child, Err(refused), Instant::now())
            .map(|_| ())
            .expect_err("the wait could not be asked");
        assert!(matches!(failed, Error::Wait(_)), "{failed:?}");
        let status = child
            .try_wait()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .unwrap_or_else(|| panic!("the child is still running"));
        assert_eq!(
            atomos_error::said(&exit_code(status).map(|_| ()).expect_err("killed")),
            "the tests' process ended by signal: 9 (SIGKILL)"
        );
    }
}
