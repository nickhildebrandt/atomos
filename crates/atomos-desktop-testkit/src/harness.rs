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
//! A run that records the look's references in several variants at once
//! ([`mod@reference`]) starts no display of its own: it runs the target again
//! in each variant, side by side, each such run a parent of its own with
//! its own display and child, and its exit code is success only where
//! each run's is.
//!
//! A target may name variables of its own ([`Harness::environment`]):
//! they are written last, and so replace any of the above of the same
//! name, the display's session bus or the settings schemas among them.
//!
//! The child says each test as it begins and as it ends in a record the
//! parent hands it, one line a write: a child that ends by a signal or
//! past its time is said with the test it was running -- a crash between
//! two tests, or before the first, as that -- and every test that failed
//! is said again in the run's error, a line `FAILED: <name>` each, the
//! line the gate's summary names a test of a target without libtest's
//! harness by (the app's `main` panics with it, and so ends 101). A
//! crash leaves no line of libtest's to say which test it ended, and the
//! summary missed a window target's failures (2026-12-23: Files' window
//! tests ended by SIGSEGV with status 101 and no test named).
//!
//! The display gives no system bus: its address is the testkit's closed
//! one. A target whose app is a system service's client, or whose fakes
//! play one -- polkitd, localed, timedated, accountsservice -- asks for a
//! system bus of the run's own ([`Harness::system_bus`]), configured as
//! the machine's is: only the names it lists may be owned on it.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ExitCode, ExitStatus};
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_output::Output;
use atomos_syscall_process::proc_pid::{self, Stat, ThreadFile};
use atomos_test_harness::{Arguments, Threads, Trial};
use atomos_testkit::bus::{self, Bus, Configuration};
use atomos_testkit::run::orphanless;
use atomos_testkit::timeout::Timeout;
use gtk::prelude::*;

use crate::display::{self, Display};
use crate::reference::{self, Capture, Profile};
use crate::{journal, warnings};

/// The variable that tells the child it is one.
const CHILD: &str = "ATOMOS_DESKTOP_TEST_CHILD";

/// The variable that names the file the child records its tests in.
const RECORD: &str = "ATOMOS_DESKTOP_TEST_RECORD";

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
/// window test read the machine's zone, whatever the run was given. And
/// GStreamer's debug log, asked of a run to capture what a pipeline did
/// (the Camera's stalled stream, 2026-12-23, whose capture had none), but
/// none of GStreamer's other variables: its plugin path and registry are
/// the machine's, never a run's. And GLib's debug switch, asked of a run
/// to stop the child at the first critical (`fatal-criticals`), so that its
/// core holds every thread as the critical found them: by the signal 11
/// that follows a critical, the thread that caused it has moved on (GTK's
/// icon-cache race, roadmap M0.318, is proven only by both threads' stacks
/// at the critical; measurement 0377). And the sanitizers' runtimes'
/// options, which the `sanitizers` stage gives a run so that each program
/// writes its reports where the stage reads them: left out, LeakSanitizer
/// ran in every window test's child with its defaults and ended it, its
/// report on standard error, unread (measurement 0390).
const KEPT: [&str; 12] = [
    "ASAN_OPTIONS",
    "G_DEBUG",
    "GST_DEBUG",
    "GST_DEBUG_FILE",
    "GST_DEBUG_NO_COLOR",
    "LLVM_PROFILE_FILE",
    "RUST_BACKTRACE",
    "RUST_LIB_BACKTRACE",
    "RUST_TEST_NOCAPTURE",
    "TMPDIR",
    "TSAN_OPTIONS",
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
    #[error("the tests did not end within {waited:?}, and were stopped {moment}")]
    Late {
        /// How long they ran.
        waited: Duration,
        /// Which test was running.
        moment: Moment,
    },
    /// The child did not end in time, was sent `SIGKILL`, and had not
    /// ended within [`Timeout::Start`] after it: held in the kernel, and
    /// left unreaped.
    #[error(
        "the tests did not end within {waited:?}, were sent SIGKILL {moment}, and had not \
         ended {after:?} after it; their threads: {threads}"
    )]
    Unended {
        /// How long they ran before the signal.
        waited: Duration,
        /// Which test was running.
        moment: Moment,
        /// How long their end was waited for after the signal.
        after: Duration,
        /// Their threads as the kernel said them then: each one's ID,
        /// name, state and the kernel's wait it was in.
        threads: String,
    },
    /// The child ended by a signal.
    #[error("the tests' process ended by {status} {moment}")]
    Signalled {
        /// How it ended.
        status: ExitStatus,
        /// Which test was running.
        moment: Moment,
    },
    /// Tests failed, each said on a line of its own as `FAILED: <name>`:
    /// the line the gate's summary names a test of a target without
    /// libtest's harness by, said as the run's error, since the harness
    /// prints nothing of its own (§6b).
    /// How the run ended, where it did not end by itself, comes first, a
    /// line each: a cause after the last name would be read as part of it.
    #[error("{}", failed_lines(failed, ended))]
    Failed {
        /// The tests that failed, the one the process ended in among them.
        failed: Vec<String>,
        /// How the run ended, where it did not end by itself: the tests'
        /// process late or ended by a signal, and the display not ended.
        ended: Vec<Error>,
    },
    /// The record of the tests could not be made or read.
    #[error("the record of the tests could not be made or read")]
    Record(#[source] io::Error),
    /// GTK could not be started in the child.
    #[error("GTK could not be started on the headless display")]
    Gtk(#[source] gtk::glib::BoolError),
    /// The look's references were asked for wrongly, or the appearance
    /// they are recorded in could not be set.
    #[error("the look's references cannot be recorded as asked")]
    Reference(#[source] reference::Error),
}

/// The buttons of a window's title bar, as GTK's `gtk-decoration-layout`
/// says them: the close button alone, at the right -- the owner's "the
/// close button always at the top right" (D-20261223-0742), where GTK's
/// own default shows minimise and maximise beside it.
pub const DECORATION_LAYOUT: &str = ":close";

/// The tests of one target, and what they run with.
#[derive(Debug)]
pub struct Harness {
    tests: Vec<Test>,
    schemas: Option<PathBuf>,
    data: Vec<PathBuf>,
    environment: Vec<(OsString, OsString)>,
    system: Option<Configuration>,
    language: Option<fn(&Path)>,
    references: Option<(Capture, PathBuf)>,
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
            language: None,
            references: None,
        }
    }

    /// How the app binds the language its messages are said in, from a
    /// directory of compiled catalogues: after a test that failed, the
    /// harness binds the installed ones again, so that a test that showed
    /// the app in another language and failed before it put the installed
    /// one back leaves the tests after it in English.
    #[must_use]
    pub fn language(mut self, translate: fn(&Path)) -> Self {
        self.language = Some(translate);
        self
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

    /// Records the look's references in `capture`, as a run with
    /// [`reference::DIRECTORY`], [`reference::VARIANT`] and
    /// [`reference::RUN`] in its environment
    /// records them, the session's faces read under `faces`: a target that
    /// tests the recording itself, in a record of its own whatever the
    /// run's environment says.
    #[must_use]
    pub fn references(mut self, capture: Capture, faces: impl Into<PathBuf>) -> Self {
        self.references = Some((capture, faces.into()));
        self
    }

    /// Runs the tests as libtest's arguments ask, and returns the target's
    /// exit code: in the child, the tests' own; in the parent, the child's.
    ///
    /// # Errors
    ///
    /// When the display or the child cannot be started, the child does not
    /// end in time or ends by a signal, the display cannot be ended whole,
    /// or a test failed: [`Error::Failed`] names each failed test, and how
    /// the run ended where it did not end by itself.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's log or fixture appended: no state of a machine (§5d rule 52)"
    )]
    pub fn run(self) -> Result<ExitCode, Error> {
        // The help, the version and a refused command line are answered
        // before anything starts, through the process's one display, made
        // for them alone; a run's is made where it runs its tests.
        let arguments = match Arguments::of_process(shown) {
            Ok(arguments) => arguments,
            Err(status) => return Ok(status),
        };
        let child = std::env::var_os(CHILD).is_some();
        if child {
            // Before GTK can say anything: GLib takes one writer a process.
            warnings::kept();
            // Before the app can say anything: its journal is the process's.
            journal::kept();
            gtk::init().map_err(Error::Gtk)?;
            // A run of the look's references in its variant's appearance
            // from libadwaita's start.
            reference::appearance().map_err(Error::Reference)?;
            adw::init().map_err(Error::Gtk)?;
            // A test sees a widget where it ends up, not on its way there:
            // a dialog's opening, a page's sliding in, drawn at once.
            // A title bar's buttons as the session's windows show them, so
            // that a window's reference picture is the window a person sees.
            for display in gtk::gdk::DisplayManager::get().list_displays() {
                let settings = gtk::Settings::for_display(&display);
                settings.set_gtk_enable_animations(false);
                settings.set_gtk_decoration_layout(Some(DECORATION_LAYOUT));
            }
        }
        // A list of the tests needs no display.
        if child || arguments.lists() {
            let record = std::env::var_os(RECORD)
                .map(|path| File::options().append(true).open(path))
                .transpose()
                .map_err(Error::Record)?;
            let record = record.map(Arc::new);
            // GTK's thread is the main thread, and every test runs on it.
            let conclusion = atomos_test_harness::run(
                &arguments,
                Threads::Main,
                trials(&self.tests, record.as_ref(), self.language),
                &shown(),
            );
            // The session's fakes, where a test started them, end with the
            // tests.
            crate::session::ended();
            return Ok(conclusion.exit_code());
        }
        // Several variants of the look's references: a run of this target
        // in each, side by side, each on a display of its own.
        if self.references.is_none()
            && let Some(variants) = reference::several().map_err(Error::Reference)?
        {
            return each_variant(&variants);
        }
        let display = match &self.references {
            Some((capture, faces)) => Display::start_as(Profile::Session {
                variant: capture.variant,
                faces: faces.clone(),
            })?,
            None => Display::start()?,
        };
        let system = self
            .system
            .clone()
            .map(|configuration| Bus::configured("display-system", configuration));
        // The display ends however the tests did -- passed, failed, late or
        // never started -- and what it could not take away is said; where
        // the tests' run went wrong as well, that is said first.
        let code = tempfile::NamedTempFile::new()
            .map_err(Error::Record)
            .and_then(|record| {
                let ended = self.ran(&display, system.as_ref(), record.path())?;
                let read = std::fs::read_to_string(record.path()).map_err(Error::Record)?;
                let record = Record::of(&read);
                let failed: Vec<String> = record.failed().into_iter().map(str::to_owned).collect();
                let failing = ended.failing();
                let ended = ended.code(record.moment());
                if failed.is_empty() || !failing {
                    ended
                } else {
                    Err(Error::Failed {
                        failed,
                        ended: ended.err().into_iter().collect(),
                    })
                }
            });
        drop(system);
        concluded(code, display.end().map_err(Error::End))
    }

    /// Starts the test binary again on `display`, with `system` as its
    /// system bus where the target asked for one and `record` as the file
    /// it records its tests in, and waits for it to end.
    fn ran(&self, display: &Display, system: Option<&Bus>, record: &Path) -> Result<Ended, Error> {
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
            .env(CHILD, "1")
            .env(RECORD, record);
        if let Some((capture, faces)) = &self.references {
            command
                .env(reference::DIRECTORY, &capture.directory)
                .env(reference::VARIANT, capture.variant.name())
                .env(reference::RUN, &capture.run)
                .env(reference::FACES_ROOT, faces);
        }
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

/// The process's one display, made at the entry a desktop test program's
/// `main` calls, [`Harness::run`] (CONTRIBUTING §6b): for the help, the
/// version or the refusal, or for the run of the tests, never both.
#[expect(
    clippy::disallowed_methods,
    reason = "the entry a desktop test program's main calls makes the process's one display (CONTRIBUTING.md §6b, ci/owners.tsv)"
)]
fn shown() -> Output {
    Output::new(false)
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

/// How the tests' process ended.
#[derive(Debug)]
enum Ended {
    /// By itself, so.
    Exited(ExitStatus),
    /// Killed once it had run this long.
    Late(Duration),
    /// Killed once it had run `waited`, and not ended by the signal within
    /// [`KILLED_WITHIN`]: its threads as the kernel said them then.
    Unended {
        /// How long it ran before the signal.
        waited: Duration,
        /// Its threads ([`threads`]).
        threads: String,
    },
}

impl Ended {
    /// A child killed once it had run `waited`: late, or -- where its
    /// threads are said, `unended` -- not ended by the signal.
    fn killed(waited: Duration, unended: Option<String>) -> Self {
        match unended {
            None => Self::Late(waited),
            Some(threads) => Self::Unended { waited, threads },
        }
    }

    /// Whether the run failed as libtest says a failure, or ended without
    /// a code of its own: a child that exited with another code -- a test
    /// that ends the process on purpose -- passes it on, and is no failure
    /// to name.
    fn failing(&self) -> bool {
        match self {
            Self::Exited(status) => status
                .code()
                .is_none_or(|code| code == i32::from(atomos_test_harness::FAILED)),
            Self::Late(_) | Self::Unended { .. } => true,
        }
    }

    /// The exit code of a run whose child ended so, or the error that
    /// says how it did not end by itself with a code, at `moment` of its
    /// tests.
    fn code(self, moment: Moment) -> Result<ExitCode, Error> {
        match self {
            Self::Exited(status) => status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .map(ExitCode::from)
                .ok_or(Error::Signalled { status, moment }),
            Self::Late(waited) => Err(Error::Late { waited, moment }),
            Self::Unended { waited, threads } => Err(Error::Unended {
                waited,
                moment,
                after: KILLED_WITHIN.duration(),
                threads,
            }),
        }
    }
}

/// Runs this target again in each of `variants`, side by side, each a run
/// of the harness's own with its own display ([`mod@reference`]), and waits
/// for all, within one deadline from their start: the target's code is
/// success where each succeeded; otherwise the error names each variant
/// whose run failed or did not end in time, which is then killed.
fn each_variant(variants: &[reference::Variant]) -> Result<ExitCode, Error> {
    let binary = std::env::current_exe().map_err(Error::Binary)?;
    let mut runs = Vec::new();
    for variant in variants {
        let mut command = orphanless(&binary);
        command
            .args(std::env::args_os().skip(1))
            .env(reference::VARIANT, variant.name());
        // A run that cannot start is a variant that failed; those started
        // are still waited for.
        runs.push((variant.name(), command.spawn()));
    }
    // Each run waits its own tests for as long as a run does; the deadline
    // is that and the time a run takes to start and end its display.
    let deadline = Instant::now() + Timeout::Scenario.duration() + Timeout::Start.duration();
    let mut failed = Vec::new();
    for (name, run) in runs {
        let ended = run.map_err(Error::Start).and_then(|mut run| {
            waited(&mut run, deadline.saturating_duration_since(Instant::now()))
        });
        if !matches!(ended, Ok(Ended::Exited(status)) if status.success()) {
            failed.push(format!("variant {name}"));
        }
    }
    if failed.is_empty() {
        Ok(ExitCode::SUCCESS)
    } else {
        Err(Error::Failed {
            failed,
            ended: Vec::new(),
        })
    }
}

/// How a child ended, once it has, or within `bound`, having been killed
/// at it.
fn waited(child: &mut Child, bound: Duration) -> Result<Ended, Error> {
    let began = Instant::now();
    let ended = atomos_testkit::processes::ended_within(child.id(), bound);
    settled(child, ended.map_err(io::Error::from), began)
}

/// How `child` ended, as the wait for its end since `began` said: its status
/// where it ended; else -- the bound passed, or the wait could not be asked
/// -- the child killed and reaped once the signal ended it, so that no
/// failed wait leaves it running, and why; one the signal did not end
/// within [`KILLED_WITHIN`] is left unreaped, and its threads said.
fn settled(
    child: &mut Child,
    ended: Result<bool, io::Error>,
    began: Instant,
) -> Result<Ended, Error> {
    if matches!(ended, Ok(true)) {
        return child.wait().map(Ended::Exited).map_err(Error::Wait);
    }
    let waited = began.elapsed();
    let _ = child.kill();
    let unended = unreaped(child, KILLED_WITHIN.duration());
    ended
        .map(|_| Ended::killed(waited, unended))
        .map_err(Error::Wait)
}

/// The bound on the end of a tests' process sent `SIGKILL`: a start's.
/// The kernel ends a killed process as soon as each of its threads leaves
/// the kernel; one held there -- in an uninterruptible wait, for a disk
/// that does not take a write -- keeps it, and a wait for it without a
/// bound held the harness with it: the Text Editor's window tests under
/// coverage said nothing for an hour past their own bound (2026-12-28).
const KILLED_WITHIN: Timeout = Timeout::Start;

/// `child` reaped once it has ended, within `bound`, and none; else left
/// unreaped, and its threads as the kernel says them ([`threads`]) -- also
/// where its end could not be asked, which no later wait could ask either.
fn unreaped(child: &mut Child, bound: Duration) -> Option<String> {
    match atomos_testkit::processes::ended_within(child.id(), bound) {
        Ok(true) => {
            let _ = child.wait();
            None
        }
        Ok(false) | Err(_) => Some(threads(Path::new("/proc"), child.id())),
    }
}

/// The threads of the process `pid` under the process tree's root `root`
/// (`/proc` on a machine), each as [`thread_said`] says it, the lowest ID
/// first, or why they could not be listed: by the one lister and reader of
/// a process's threads ([`proc_pid`]).
fn threads(root: &Path, pid: u32) -> String {
    match proc_pid::threads(root, pid) {
        Ok(threads) => threads
            .into_iter()
            .map(|thread| thread_said(root, pid, thread))
            .collect::<Vec<_>>()
            .join(", "),
        Err(error) => format!("not read: {}", atomos_error::said(&error)),
    }
}

/// The thread `thread` of the process `pid` under `root`, said from its
/// `comm`, its `stat` and its `wchan` (`proc_pid(5)`): its name, its state
/// and the function of the kernel it waits in -- `-` where it waits in
/// none -- as `<id> <name> <state> in <function>`; `?` for what its files
/// do not say. A thread names itself: its name's control characters are
/// said escaped, so that no name makes a line of its own.
fn thread_said(root: &Path, pid: u32, thread: u32) -> String {
    let file = |file| proc_pid::thread_file(root, pid, thread, file).unwrap_or_default();
    let name = match file(ThreadFile::Comm).trim_end_matches('\n') {
        "" => "?".to_owned(),
        name => name.escape_debug().to_string(),
    };
    let state =
        Stat::read(&file(ThreadFile::Stat)).map_or_else(|| "?".to_owned(), |stat| stat.state);
    let wchan = file(ThreadFile::Wchan);
    let wchan = match wchan.trim() {
        "" | "0" => "-",
        function => function,
    };
    format!("{thread} {name} {state} in {wchan}")
}

/// Where in its tests the child was when it ended, as its record says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Moment {
    /// No test had begun.
    BeforeAny,
    /// The test named had begun and not ended.
    During(String),
    /// The test named was the last to end, and no other had begun.
    After(String),
}

impl fmt::Display for Moment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeforeAny => formatter.write_str("before its first test began"),
            Self::During(name) => write!(formatter, "while {name} ran"),
            Self::After(name) => write!(
                formatter,
                "after {name} ended, between two tests or at the process's end"
            ),
        }
    }
}

/// What the child recorded of its tests: one line a test's beginning and
/// one its end, `began <name>`, `passed <name>` or `failed <name>`.
#[derive(Debug, PartialEq, Eq, Default)]
struct Record {
    /// Each line's word and test, in order.
    lines: Vec<(String, String)>,
}

impl Record {
    /// The record written so; a line of no word and name, which a write
    /// cut short leaves, is passed over.
    fn of(written: &str) -> Self {
        Self {
            lines: written
                .lines()
                .filter_map(|line| line.split_once(' '))
                .map(|(word, name)| (word.to_owned(), name.to_owned()))
                .collect(),
        }
    }

    /// Where the child was in its tests when it ended.
    fn moment(&self) -> Moment {
        match self.lines.last() {
            None => Moment::BeforeAny,
            Some((word, name)) if word == BEGAN => Moment::During(name.clone()),
            Some((_, name)) => Moment::After(name.clone()),
        }
    }

    /// The tests that failed, and the one a crash ended, in order.
    fn failed(&self) -> Vec<&str> {
        let ended_while_running = matches!(self.moment(), Moment::During(_));
        let last = self.lines.len().saturating_sub(1);
        self.lines
            .iter()
            .enumerate()
            .filter(|(index, (word, _))| word == FAILED || (ended_while_running && *index == last))
            .map(|(_, (_, name))| name.as_str())
            .collect()
    }
}

/// `failed`, one `FAILED: <name>` line each, under how the run `ended`
/// where it did not end by itself.
fn failed_lines(failed: &[String], ended: &[Error]) -> String {
    ended
        .iter()
        .map(|ended| atomos_error::said(ended))
        .chain(failed.iter().map(|name| format!("FAILED: {name}")))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The record's word for a test begun.
const BEGAN: &str = "began";
/// The record's word for a test that passed.
const PASSED: &str = "passed";
/// The record's word for a test that failed.
const FAILED: &str = "failed";

/// `word` and `name` written to `record` as one line, in one write, so
/// that a crash leaves whole lines; a write that fails loses the line
/// alone, and the parent then says less, never something false.
fn recorded(record: Option<&File>, word: &str, name: &str) {
    if let Some(mut record) = record {
        let _ = record.write_all(format!("{word} {name}\n").as_bytes());
    }
}

/// The tests as libtest's runner takes them: the windows a test opened
/// and did not close as it failed are destroyed before the next test runs
/// -- the tests share a process, and a window left by one failure failed
/// the next test that counts the windows (the Sound Recorder's,
/// measurement 0163) -- and what of the process it may have changed is put
/// back ([`restored`]). What else the failed test left on the main
/// context, a future or a timeout, stays.
fn trials(tests: &[Test], record: Option<&Arc<File>>, language: Option<fn(&Path)>) -> Vec<Trial> {
    tests
        .iter()
        .map(|test| {
            let (body, name) = (test.body, test.name);
            let record = record.cloned();
            Trial::test(test.name, move || {
                reference::appearance().map_err(|error| atomos_error::said(&error))?;
                let before = gtk::Window::list_toplevels();
                let began = Began::now();
                recorded(record.as_deref(), BEGAN, name);
                journal::began();
                run_as(Some(name));
                let outcome = std::panic::catch_unwind(body);
                run_as(None);
                let word = if outcome.is_ok() { PASSED } else { FAILED };
                recorded(record.as_deref(), word, name);
                if let Err(failure) = outcome {
                    // Every toplevel of GTK 4 is a window.
                    for window in opened_since(&before, gtk::Window::list_toplevels())
                        .into_iter()
                        .filter_map(|left| left.downcast::<gtk::Window>().ok())
                    {
                        window.destroy();
                    }
                    restored(&began, language);
                    std::panic::resume_unwind(failure);
                }
                Ok(())
            })
            .with_ignored_flag(test.reason.is_some())
        })
        .collect()
}

/// What of the process a test began with that the harness puts back
/// after it failed: an app may begin in a scheme of its own -- the shell
/// forces the dark one -- and a test turns to another one or to the
/// right-to-left direction (2026-12-23: the shell's pictures after a
/// failed test, put back to the default scheme, all failed).
struct Began {
    /// The colour scheme asked for.
    scheme: adw::ColorScheme,
    /// The default text direction.
    direction: gtk::TextDirection,
}

impl Began {
    /// What the process has now.
    fn now() -> Self {
        Self {
            scheme: adw::StyleManager::default().color_scheme(),
            direction: gtk::Widget::default_direction(),
        }
    }
}

/// What a test changes of the whole process to draw a window as a person
/// may have it, put back after the test failed before it could: the
/// colour scheme and the text direction to what it `began` with, and the
/// language the app's `translate` binds its messages in to the installed
/// one, where the target names it ([`Harness::language`]). Without it, one
/// failed picture of the German dialogs left the Archive Manager speaking
/// German, and 22 tests after it failed on their words (2026-12-23).
fn restored(began: &Began, language: Option<fn(&Path)>) {
    adw::StyleManager::default().set_color_scheme(began.scheme);
    gtk::Widget::set_default_direction(began.direction);
    if let Some(translate) = language {
        translate(Path::new(atomos_desktop_kit::program::LOCALE_DIRECTORY));
    }
}

/// What a run of the tests comes to: their `code`, unless they failed or
/// the display could not be `ended`; failed tests and a display that could
/// not be ended both said. Where the tests' run went wrong otherwise -- its
/// record unread, its child not started -- that is what is said.
fn concluded(code: Result<ExitCode, Error>, ended: Result<(), Error>) -> Result<ExitCode, Error> {
    match (code, ended) {
        (Err(Error::Failed { failed, mut ended }), Err(end)) => {
            ended.push(end);
            Err(Error::Failed { failed, ended })
        }
        (code, ended) => code.and_then(|code| ended.map(|()| code)),
    }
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
                && name != RECORD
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
        CHILD, Ended, Error, KILLED_WITHIN, Moment, RECORD, Record, Test, concluded,
        data_directories, failed_lines, kept, opened_since, recorded, settled, threads, trials,
        unreaped, waited,
    };
    use crate::display;

    #[test]
    fn a_run_fails_by_libtest_s_code_a_signal_or_its_time_and_by_no_other_code() {
        use std::os::unix::process::ExitStatusExt as _;
        let exited = |status: i32| Ended::Exited(std::process::ExitStatus::from_raw(status));
        // A wait status holds an exit code in its second byte, a signal in
        // its first.
        // The harness's own status, the one home of libtest's 101.
        assert_eq!(atomos_test_harness::FAILED, 101);
        assert!(exited(i32::from(atomos_test_harness::FAILED) << 8).failing());
        assert!(exited(11).failing());
        assert!(Ended::Late(atomos_testkit::timeout::Timeout::Answer.duration()).failing());
        assert!(!exited(3 << 8).failing());
        assert!(!exited(0).failing());
    }

    #[test]
    fn failed_tests_are_said_a_line_each() {
        let failed = ["one".to_owned(), "two".to_owned()];
        assert_eq!(failed_lines(&failed, &[]), "FAILED: one\nFAILED: two");
        let late = Error::Late {
            waited: atomos_testkit::timeout::Timeout::Answer.duration(),
            moment: Moment::During("two".to_owned()),
        };
        assert_eq!(
            failed_lines(&failed, &[late]),
            format!(
                "{}\nFAILED: one\nFAILED: two",
                atomos_error::said(&Error::Late {
                    waited: atomos_testkit::timeout::Timeout::Answer.duration(),
                    moment: Moment::During("two".to_owned()),
                })
            )
        );
    }

    #[test]
    fn a_run_concludes_in_its_code_its_failed_tests_and_its_display_left_behind() {
        let left = || {
            Error::End(display::Error::Removal {
                directory: "/tmp/atomos-display-left".into(),
                source: std::io::Error::from(std::io::ErrorKind::ResourceBusy),
            })
        };
        let failed = |ended: Vec<Error>| Error::Failed {
            failed: vec!["one".to_owned()],
            ended,
        };
        let late = || Error::Late {
            waited: atomos_testkit::timeout::Timeout::Answer.duration(),
            moment: Moment::During("one".to_owned()),
        };
        let said = |concluded: Result<ExitCode, Error>| {
            concluded.map_or_else(
                |error| atomos_error::said(&error),
                |code| format!("{code:?}"),
            )
        };
        assert_eq!(
            said(concluded(Ok(ExitCode::SUCCESS), Ok(()))),
            format!("{:?}", ExitCode::SUCCESS)
        );
        assert_eq!(
            said(concluded(Ok(ExitCode::SUCCESS), Err(left()))),
            atomos_error::said(&left())
        );
        assert_eq!(said(concluded(Err(failed(vec![])), Ok(()))), "FAILED: one");
        // Both said: the display's end first, then the tests that failed.
        assert_eq!(
            said(concluded(Err(failed(vec![])), Err(left()))),
            format!("{}\nFAILED: one", atomos_error::said(&left()))
        );
        // A run late as well: each said, the run's end before the display's.
        assert_eq!(
            said(concluded(Err(failed(vec![late()])), Err(left()))),
            format!(
                "{}\n{}\nFAILED: one",
                atomos_error::said(&late()),
                atomos_error::said(&left())
            )
        );
        // A run that went wrong otherwise is said before the display.
        let unread = || Error::Record(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert_eq!(
            said(concluded(Err(unread()), Err(left()))),
            atomos_error::said(&unread())
        );
    }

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
            ("ASAN_OPTIONS", "log_path=/results/report:detect_leaks=0"),
            ("TSAN_OPTIONS", "log_path=/results/report"),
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
            (RECORD, "/tmp/record"),
        ]
        .map(|(name, value)| (OsString::from(name), OsString::from(value)));
        let names: Vec<OsString> = kept(environment.into_iter())
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names,
            [
                "LLVM_PROFILE_FILE",
                "ASAN_OPTIONS",
                "TSAN_OPTIONS",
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
    fn gstreamer_s_debug_log_is_the_child_s_and_its_plugins_are_not() {
        let environment = [
            ("GST_DEBUG", "pipewire*:6,basesrc:5"),
            ("GST_DEBUG_FILE", "/tmp/gst.log"),
            ("GST_DEBUG_NO_COLOR", "1"),
            ("GST_PLUGIN_PATH", "/home/someone/plugins"),
            ("GST_REGISTRY", "/home/someone/registry.bin"),
        ]
        .map(|(name, value)| (OsString::from(name), OsString::from(value)));
        assert_eq!(
            kept(environment.into_iter()).collect::<Vec<_>>(),
            [
                (
                    OsString::from("GST_DEBUG"),
                    OsString::from("pipewire*:6,basesrc:5")
                ),
                (
                    OsString::from("GST_DEBUG_FILE"),
                    OsString::from("/tmp/gst.log")
                ),
                (OsString::from("GST_DEBUG_NO_COLOR"), OsString::from("1")),
            ]
        );
    }

    #[test]
    fn glib_s_debug_switch_is_the_child_s_and_glib_s_other_variables_are_not() {
        let environment = [
            ("G_DEBUG", "fatal-criticals"),
            ("G_MESSAGES_DEBUG", "all"),
            ("G_SLICE", "always-malloc"),
        ]
        .map(|(name, value)| (OsString::from(name), OsString::from(value)));
        assert_eq!(
            kept(environment.into_iter()).collect::<Vec<_>>(),
            [(OsString::from("G_DEBUG"), OsString::from("fatal-criticals"))]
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
        let made = trials(
            &[
                Test::new("drawn", nothing),
                Test::ignored(
                    "asked",
                    "an oracle: needs nothing, and the mechanism stage runs it",
                    nothing,
                ),
            ],
            None,
            None,
        );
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
        let ended = waited(
            &mut child,
            atomos_testkit::timeout::Timeout::Start.duration(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let code = ended
            .code(Moment::After(String::from("drawn")))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(3)));
    }

    #[test]
    fn a_child_that_does_not_end_in_time_is_killed() {
        let mut child = atomos_testkit::run::command("/usr/bin/sleep")
            .arg("600")
            .spawn()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let ended = waited(&mut child, Duration::ZERO)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let late = ended
            .code(Moment::During(String::from("drawn")))
            .map(|_| ())
            .expect_err("no time to end in");
        assert!(matches!(late, Error::Late { .. }), "{late:?}");
        assert!(
            atomos_error::said(&late).ends_with("and were stopped while drawn ran"),
            "{late:?}"
        );
        let status = child
            .wait()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let signalled = Ended::Exited(status)
            .code(Moment::During(String::from("drawn")))
            .map(|_| ())
            .expect_err("ended by a signal");
        assert!(
            matches!(signalled, Error::Signalled { .. }),
            "{signalled:?}"
        );
        assert_eq!(
            atomos_error::said(&signalled),
            "the tests' process ended by signal: 9 (SIGKILL) while drawn ran"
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
            atomos_error::said(
                &Ended::Exited(status)
                    .code(Moment::BeforeAny)
                    .map(|_| ())
                    .expect_err("killed")
            ),
            "the tests' process ended by signal: 9 (SIGKILL) before its first test began"
        );
    }

    /// State transition of a child the signal has not ended, oracle the
    /// kernel's word (proc(5)): one still running when its bound passes is
    /// left unreaped, and its one thread said by its ID and its name; once
    /// ended, it is reaped.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_child_not_ended_within_its_bound_is_left_and_its_threads_said() {
        // A shell that says a line once it runs as itself, then waits in a
        // read of its own (a builtin: it starts no program). Its name is
        // read only after that line: `spawn` returns once the child's exec
        // has replaced its memory, before the kernel names it after its
        // program, so a child read at once may still bear this thread's
        // name.
        let (said, saying) = std::os::unix::net::UnixStream::pair().expect("a pair of sockets");
        let mut child = atomos_testkit::run::command("/bin/sh")
            .args(["-c", "echo; read -r _"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::os::fd::OwnedFd::from(saying))
            .spawn()
            .expect("a shell started");
        let mut reader = atomos_cryptography::tls::Uninterrupted::new(
            &said,
            atomos_testkit::timeout::Timeout::Start.duration(),
        );
        let mut line = [0u8; 1];
        assert_eq!(
            std::io::Read::read(&mut reader, &mut line).expect("its line, read within its bound"),
            1
        );
        // Waiting, not sent a signal: not ended within no time at all.
        let told = unreaped(&mut child, Duration::ZERO).expect("still running");
        // Its one thread, named as exec(3) named it; its state and where it
        // waits are the kernel's of the moment.
        let id = child.id().to_string();
        assert!(told.starts_with(&format!("{id} sh ")), "{told}");
        assert!(told.contains(" in ") && !told.contains(", "), "{told}");
        let _ = child.kill();
        assert_eq!(unreaped(&mut child, KILLED_WITHIN.duration()), None);
        let reaped = child.try_wait();
        assert!(matches!(reaped, Ok(Some(_))), "{reaped:?}");
    }

    /// Equivalence partitioning of a thread's `comm`, `stat` and `wchan`,
    /// oracle `proc_pid(5)`'s fields, over a laid process tree: a name
    /// holding a space and a parenthesis, a thread that waits in no
    /// function, a thread whose files say nothing, said the lowest ID
    /// first; and a process that is not there.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_thread_is_said_by_its_name_its_state_and_where_it_waits() {
        let root = tempfile::tempdir().expect("a process tree's root");
        let lay = |thread: &str, files: &[(&str, &str)]| {
            let directory = root.path().join("70/task").join(thread);
            std::fs::create_dir_all(&directory).expect("a thread's directory");
            for (name, text) in files {
                std::fs::write(directory.join(name), text).expect("a thread's file");
            }
        };
        lay(
            "70",
            &[
                ("comm", "pool (2) x\n"),
                ("stat", "70 (pool (2) x) D 1 70 70 0 -1 4194560\n"),
                ("wchan", "jbd2_log_wait_commit"),
            ],
        );
        lay(
            "8",
            &[
                ("comm", "gmain\n"),
                ("stat", "8 (gmain) R 1 70 70 0 -1 4194560\n"),
                ("wchan", "0"),
            ],
        );
        lay("9", &[]);
        assert_eq!(
            threads(root.path(), 70),
            "8 gmain R in -, 9 ? ? in -, 70 pool (2) x D in jbd2_log_wait_commit"
        );
        assert!(threads(root.path(), u32::MAX).starts_with("not read: "));
    }

    /// A killed child is late, or -- its threads said -- not ended by the
    /// signal, and the words of such a run: how long it ran, the test, the
    /// bound after the signal and its threads.
    /// Verifies: STD-TEST-12
    #[test]
    fn a_child_the_signal_did_not_end_is_said_with_its_threads() {
        // Killed at the bound a run of the tests is given.
        let bound = atomos_testkit::timeout::Timeout::Scenario.duration();
        assert!(matches!(
            Ended::killed(bound, None),
            Ended::Late(waited) if waited == bound
        ));
        let unended = Ended::killed(
            bound,
            Some(String::from("7 pool-0 D in jbd2_log_wait_commit")),
        );
        assert!(unended.failing());
        let said = unended
            .code(Moment::During(String::from("drawn")))
            .map(|_| ())
            .expect_err("not ended");
        assert_eq!(
            atomos_error::said(&said),
            "the tests did not end within 900s, were sent SIGKILL while drawn ran, and had \
             not ended 60s after it; their threads: 7 pool-0 D in jbd2_log_wait_commit"
        );
    }

    #[test]
    fn a_record_says_where_the_tests_were_and_which_failed() {
        let record = Record::of("began drawn\npassed drawn\nbegan named\nfailed named\n");
        assert_eq!(record.moment(), Moment::After(String::from("named")));
        assert_eq!(record.failed(), ["named"]);
        let crashed = Record::of("began drawn\nfailed drawn\nbegan named\n");
        assert_eq!(crashed.moment(), Moment::During(String::from("named")));
        assert_eq!(crashed.failed(), ["drawn", "named"]);
        let none = Record::of("");
        assert_eq!(none.moment(), Moment::BeforeAny);
        assert_eq!(none.failed(), Vec::<&str>::new());
        // A line a crash cut short before its name is passed over.
        let cut = Record::of("began drawn\npassed drawn\nbeg");
        assert_eq!(cut.moment(), Moment::After(String::from("drawn")));
    }

    #[test]
    fn each_moment_is_said_as_a_person_reads_it() {
        assert_eq!(Moment::BeforeAny.to_string(), "before its first test began");
        assert_eq!(
            Moment::During(String::from("drawn")).to_string(),
            "while drawn ran"
        );
        assert_eq!(
            Moment::After(String::from("drawn")).to_string(),
            "after drawn ended, between two tests or at the process's end"
        );
    }

    #[test]
    fn a_test_s_beginning_and_end_are_recorded_one_line_each() {
        let file = tempfile::NamedTempFile::new()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let record = file
            .reopen()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        recorded(Some(&record), "began", "drawn");
        recorded(Some(&record), "failed", "drawn");
        recorded(None, "began", "unrecorded");
        let written = std::fs::read_to_string(file.path())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(written, "began drawn\nfailed drawn\n");
        assert_eq!(Record::of(&written).failed(), ["drawn"]);
    }
}
