// SPDX-License-Identifier: Apache-2.0

//! `open <app id> <name>` (docs/boot/testd.md, "Asked on its line"): an
//! app opened as a person opens it, by the session driver -- a virtual
//! keyboard made, waited for until the compositor told that the session
//! took it, the app's name
//! typed into the overview's search (`open_as_a_person`) -- on an image
//! whose fitting `road` makes this daemon's unit the one the compositor
//! tells what it shows (D-20261227-1526-4). Said: the window's unit, the
//! moments from Return to the overview closed, the window mapped and its
//! first frame presented, and what the unit's processes hold.
//!
//! `abandon <key>`: a program of the daemon's own that holds the key on a
//! virtual keyboard the session took (`hold-key`), killed while the key is
//! down -- a program ended mid-press, as a crash or the kernel's killer
//! ends one. Said: how it ended. Whether the session let the key go is
//! what an opening after it shows: the left Control held would turn the
//! name typed into shortcuts.

use std::io::{BufRead as _, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_session_driver::attach;
use atomos_session_driver::input::{self, Maker, Uinput};
use atomos_session_driver::keyboard::Keyboard;
use atomos_session_driver::memory::{self, Held};
use atomos_session_driver::observer::{self, Observer};
use atomos_session_driver::person::{self, App, Opened};
use atomos_syscall::uinput::{Emitter, KEY_LEFT_CTRL};

use crate::answer;

/// Each wait of an opening: the keyboard taken by the session, the
/// session unlocked, the overview's search focused, the app's window
/// mapped and shown -- a minute, as long as a program a test starts is
/// given to come up.
pub(crate) const OPENING: Duration = Duration::from_secs(60);

/// Where a machine has what an opening reads and makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Places<'a> {
    /// uinput, the virtual keyboard made through it.
    pub(crate) uinput: &'a str,
    /// sysfs's input devices, the keyboard's node read from them.
    pub(crate) class: &'a str,
    /// The compositor's observation.
    pub(crate) observation: &'a str,
    /// The program that alone may serve it, the compositor.
    pub(crate) compositor: &'a str,
    /// The unified hierarchy of control groups.
    pub(crate) groups: &'a str,
    /// The processes.
    pub(crate) processes: &'a str,
    /// What holds a key to be abandoned, the key's name after it: this
    /// daemon's own program, `hold-key`.
    pub(crate) holder: &'a [&'a str],
}

/// The machine the daemon runs on.
pub(crate) const MACHINE: Places<'static> = Places {
    uinput: "/dev/uinput",
    class: attach::CLASS,
    observation: observer::SOCKET,
    compositor: atomos_programs::COMPOSITOR.path,
    groups: memory::CGROUP,
    processes: memory::PROC,
    holder: &[ITSELF, HOLD_KEY],
};

/// This daemon's own program, as the kernel links a process to it: what
/// [`abandon`] starts holding a key, `/proc/self/exe` of the daemon's
/// child.
const ITSELF: &str = "/proc/self/exe";

/// The daemon's subcommand that holds a key down on a virtual keyboard of
/// its own until it is ended ([`hold_key`]).
pub(crate) const HOLD_KEY: &str = "hold-key";

/// What [`hold_key`] prints once its key is down on a keyboard the session
/// took.
const HELD: &str = "held";

/// How long [`abandon`] waits for its holder to say its key is down: the
/// keyboard waited for until the session took it, and as long again.
pub(crate) const HOLDING: Duration = OPENING.saturating_mul(2);

/// The keys `hold-key` holds, by the kernel's names: the left Control,
/// which turns letters typed into shortcuts.
fn key_named(name: &str) -> Option<u16> {
    match name {
        "leftctrl" => Some(KEY_LEFT_CTRL),
        _ => None,
    }
}

atomos_error::error! {
    /// Why an app was not opened, or what it holds not read.
    #[derive(Debug)]
    pub(crate) enum Unopened {
        /// The virtual keyboard was not made.
        #[error("the virtual keyboard was not made")]
        Keyboard(#[from] input::Error),
        /// The keyboard's event node was not read.
        #[error("the virtual keyboard's event node was not read")]
        Node(#[from] attach::Error),
        /// The compositor did not tell that the session took the keyboard.
        #[error("the session did not take the virtual keyboard")]
        Untaken(#[source] observer::Error),
        /// The compositor's observation was not reached.
        #[error("the session was not observed")]
        Observed(#[from] observer::Error),
        /// Nothing serves the observation's socket.
        #[error("{} could not be connected to", path.display())]
        Unreached {
            /// The socket.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The process that serves it could not be told.
        #[error("what serves the observation could not be told")]
        Untold(#[from] atomos_peer::Refusal),
        /// Another program than the compositor serves it: root types into the
        /// session by what that server tells, so nothing is typed.
        #[error("process {pid}, which serves the observation, runs {}, not the compositor", program.display())]
        NotTheCompositor {
            /// The process.
            pid: u32,
            /// What it runs.
            program: PathBuf,
        },
        /// The app was not opened as a person opens it.
        #[error(transparent)]
        Opened(#[from] person::Error),
        /// The compositor named no unit for the app's window.
        #[error("the compositor named no unit for window {0}")]
        NoUnit(u32),
        /// What the unit's processes hold was not read.
        #[error("what the app's unit holds was not read")]
        Held(#[from] memory::Error),
    }
}

/// The app `id` opened by typing `name` on the machine `at` shows, its
/// line said.
pub(crate) fn open(id: &str, name: &str, at: &Places<'_>) -> String {
    let made = Uinput::at(at.uinput);
    said(id, opened(at, &made, App { name, id }))
}

/// The keyboard `maker` makes on the machine `at` shows, waited for until
/// `observer` -- the compositor's observation -- tells that the session
/// took its event node: made only once the observer was told the session
/// as it is, so that the compositor tells it the take.
fn attached<M: Maker>(
    at: &Places<'_>,
    maker: &M,
    observer: &mut Observer,
) -> Result<Keyboard<M::Made>, Unopened> {
    observer.observing(OPENING).map_err(Unopened::Untaken)?;
    let told_before = observer.seen().attached.len();
    let keyboard = Keyboard::made_by(maker)?;
    let name = Emitter::system_name(keyboard.device()).map_err(input::Error::Named)?;
    let node = attach::node_of(Path::new(at.class), &name)?;
    observer
        .took(&node, told_before, OPENING)
        .map_err(Unopened::Untaken)?;
    Ok(keyboard)
}

/// The compositor's observation on the machine `at` shows
/// ([`the_compositor_s`]).
fn observed(at: &Places<'_>) -> Result<Observer, Unopened> {
    the_compositor_s(
        Path::new(at.observation),
        Path::new(at.processes),
        Path::new(at.compositor),
    )
}

/// `app` opened on the machine `at` shows, typed on the keyboard `maker`
/// makes, and what its unit holds.
fn opened<M: Maker>(
    at: &Places<'_>,
    maker: &M,
    app: App<'_>,
) -> Result<(Opened, String, Held), Unopened> {
    let mut observer = observed(at)?;
    let mut keyboard = attached(at, maker, &mut observer)?;
    let processes = Path::new(at.processes);
    let opened = person::open_as_a_person(&mut keyboard, &mut observer, app, OPENING)?;
    let unit = opened
        .window
        .unit
        .clone()
        .ok_or(Unopened::NoUnit(opened.window.number))?;
    let held = memory::held_by(&memory::group_of(Path::new(at.groups), &unit)?, processes)?;
    Ok((opened, unit, held))
}

/// The observation at `path` connected to, its server held to run
/// `program` -- the compositor -- as `processes` show it: root types into
/// the session by what that server tells, so that a socket another program
/// laid there is refused before anything is typed.
fn the_compositor_s(path: &Path, processes: &Path, program: &Path) -> Result<Observer, Unopened> {
    let stream = UnixStream::connect(path).map_err(|source| Unopened::Unreached {
        path: path.to_owned(),
        source,
    })?;
    // The program read while the connection's pidfd names its process,
    // and that process still there once read: a number another process
    // took after the server ended is never the one judged.
    let judged = atomos_peer::Caller::of(&stream)?.system_unit_running(processes)?;
    let (_, runs) = judged.verdict();
    if runs != program {
        return Err(Unopened::NotTheCompositor {
            pid: judged.pid(),
            program: runs.clone(),
        });
    }
    Ok(Observer::over(stream, OPENING)?)
}

/// `hold-key <name>` (`arguments`) on this machine, through its uinput
/// ([`hold_key`]).
///
/// # Errors
///
/// Why the key was not held, or not let go.
pub(crate) fn holding(
    arguments: &[String],
    input: impl Read,
    out: &mut impl Write,
) -> Result<(), String> {
    let made = Uinput::at(MACHINE.uinput);
    hold_key(arguments, (&MACHINE, &made), input, out)
}

/// [`holding`] on the machine `at` shows (`arguments`): a keyboard `maker` makes on the machine
/// `at` shows, waited for until the session took it, the key `name`
/// pressed on it and [`HELD`] printed on `out` -- and then nothing until
/// `input` ends, when the key is let go. It is there to be killed while
/// its key is down, by [`abandon`], which holds its input open.
///
/// # Errors
///
/// Why the key was not held, or not let go.
pub(crate) fn hold_key<M: Maker>(
    arguments: &[String],
    (at, maker): (&Places<'_>, &M),
    mut input: impl Read,
    out: &mut impl Write,
) -> Result<(), String> {
    let [name] = arguments else {
        return Err("told the name of the key to hold".to_owned());
    };
    let key = key_named(name).ok_or_else(|| format!("{name} is no key it holds"))?;
    let mut keyboard = observed(at)
        .and_then(|mut observer| attached(at, maker, &mut observer))
        .map_err(|error| atomos_error::said(&error))?;
    keyboard
        .press(key)
        .map_err(|error| atomos_error::said(&error))?;
    writeln!(out, "{HELD}")
        .and_then(|()| out.flush())
        .map_err(|error| {
            format!(
                "it could not say the key held: {}",
                atomos_error::said(&error)
            )
        })?;
    // Until its input ends: the daemon holds it open, and kills it first.
    std::io::copy(&mut input, &mut std::io::sink())
        .map_err(|error| format!("its input was not read: {}", atomos_error::said(&error)))?;
    keyboard
        .let_go()
        .map_err(|error| atomos_error::said(&error))
}

/// `abandon <key>`: the key held by the machine's holder (`at`, [`hold_key`])
/// and the holder killed once it said so, its line said --
/// `TESTD abandoned <key>` and after a tab how it ended, or `TESTD
/// abandoned failed <key>` and after a tab why -- its holder's word
/// waited for `within` at most.
pub(crate) fn abandon(key: &str, at: &Places<'_>, within: Duration) -> String {
    match abandoned(key, at, within) {
        Ok(ended) => format!("TESTD abandoned {key}\t{ended}"),
        Err(why) => format!("TESTD abandoned failed {key}\t{why}"),
    }
}

/// [`abandon`], how the holder ended said.
fn abandoned(key: &str, at: &Places<'_>, within: Duration) -> Result<String, String> {
    let mut holder = at.holder.to_vec();
    holder.push(key);
    let mut holding = answer::talk_to(&holder)?;
    let output = holding.output().ok_or("its output was not kept")?;
    // Its first line read beside, so that the wait for it is bounded, and
    // the rest to its end, so that the holder never writes into a pipe
    // closed and ends by that before it is killed.
    let (told, heard) = std::sync::mpsc::channel();
    let reading = std::thread::spawn(move || {
        let mut reader = std::io::BufReader::new(output);
        let mut line = String::new();
        let first = reader
            .read_line(&mut line)
            .ok()
            .filter(|read| *read > 0)
            .map(|_| line.trim_end_matches('\n').to_owned());
        // Nobody hears it where the wait ended first.
        let _ = told.send(first);
        let _ = std::io::copy(&mut reader, &mut std::io::sink());
    });
    let first = heard.recv_timeout(within);
    let ended = holding.killed();
    // Its output ends with it.
    let _ = reading.join();
    match first {
        Ok(Some(line)) if line == HELD => Ok(ended),
        Ok(Some(line)) => Err(format!("it said {line:?}, not the key held; {ended}")),
        Ok(None) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(format!("it ended before it held the key; {ended}"))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(format!(
            "it did not say the key held within {} s; {ended}",
            within.as_secs()
        )),
    }
}

/// What came of opening `id`, as the daemon says it: `TESTD opened <id>`,
/// and after tabs the window's unit, the three moments in microseconds and
/// what the unit holds; or `TESTD opened failed <id>` and after a tab why,
/// with every cause.
fn said(id: &str, came: Result<(Opened, String, Held), Unopened>) -> String {
    match came {
        Ok((opened, unit, held)) => {
            let spans = opened.spans;
            format!(
                "TESTD opened {id}\t{unit}\t{}\t{}\t{}\t{}\t{}\t{}",
                spans.overview_closed.as_micros(),
                spans.mapped.as_micros(),
                spans.told_presented.as_micros(),
                spans.presented.as_micros(),
                held.pss_kib,
                held.processes
            )
        }
        Err(why) => format!("TESTD opened failed {id}\t{}", atomos_error::said(&why)),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::mpsc::{Receiver, Sender};
    use std::time::Duration;

    use atomos_compositor_interface::observation::{
        Event, MONOTONIC, Overview, Presentation, Window,
    };
    use atomos_serving::accepting::Listener as _;
    use atomos_session_driver::input::{self, Maker};
    use atomos_session_driver::memory::Held;
    use atomos_session_driver::observer::now;
    use atomos_session_driver::person::{App, Opened, Refusal, Spans};
    use atomos_syscall::uinput::{
        Description, Emitter, Event as InputEvent, KEY_ENTER, KEY_LEFT_CTRL, Kind,
    };
    use atomos_syscall_process::Errno;
    use atomos_varlink::message::Reply;

    use super::{MACHINE, Places, Unopened, hold_key, opened, said, the_compositor_s};

    /// A keyboard whose making is told on `made` -- for the test's
    /// compositor to tell that the session took it --, and which tells
    /// `keys` each key it sends.
    struct Attached {
        made: Sender<()>,
        keys: Sender<(u16, bool)>,
        /// Refused by the keyboard it makes: each press where `true`, each
        /// letting go where `false`.
        refusing: Option<bool>,
    }

    /// The next connection at `listener`, which waits for one: a test's own
    /// compositor taking its own observer by atomos-serving's one accept.
    fn accepted(listener: &UnixListener) -> UnixStream {
        listener
            .accept_stream()
            .expect("accepted")
            .expect("a connection waits")
    }

    /// The keyboard it makes, `input7`, which sends its keys to the test.
    struct Told {
        keys: Sender<(u16, bool)>,
        refusing: Option<bool>,
    }

    impl Emitter for Told {
        fn emit(&self, events: &[InputEvent]) -> Result<(), Errno> {
            for event in events.iter().filter(|event| event.kind == Kind::Key) {
                if self.refusing == Some(event.value == 1) {
                    return Err(Errno::NODEV);
                }
                // A test that no longer listens has heard what it asked.
                let _ = self.keys.send((event.code, event.value == 1));
            }
            Ok(())
        }

        fn system_name(&self) -> Result<String, Errno> {
            Ok("input7".to_owned())
        }
    }

    impl Maker for Attached {
        type Made = Told;

        fn make(&self, _description: &Description) -> Result<Told, input::Error> {
            // A compositor that no longer listens has served its observers.
            let _ = self.made.send(());
            Ok(Told {
                keys: self.keys.clone(),
                refusing: self.refusing,
            })
        }
    }

    /// A machine in `root` whose keyboard's node is `event3` -- sysfs
    /// naming it beneath `class/input7` -- and the maker of that keyboard,
    /// its keys told on the first receiver, each making on the second.
    fn a_keyboard_the_session_takes(
        root: &Path,
    ) -> (Attached, Receiver<(u16, bool)>, Receiver<()>) {
        std::fs::create_dir_all(root.join("class/input7/event3")).expect("made");
        let (keys, heard) = std::sync::mpsc::channel();
        let (made, making) = std::sync::mpsc::channel();
        (
            Attached {
                made,
                keys,
                refusing: None,
            },
            heard,
            making,
        )
    }

    /// `events` told on `stream`, each a reply that continues.
    fn tell(stream: &mut UnixStream, events: &[Event]) {
        for event in events {
            let mut bytes = Reply {
                parameters: event.parameters(),
                continues: true,
                error: None,
            }
            .json();
            bytes.push(0);
            stream.write_all(&bytes).expect("told");
        }
    }

    /// The session as a compositor tells it first, idle last.
    const WHOLE: [Event; 1] = [Event::Idle(true)];

    /// The compositor's word that the session took the test's keyboard.
    fn taken() -> Event {
        Event::Attached("event3".to_owned())
    }

    /// A compositor -- this test's own thread -- that serves `observers`
    /// observers at `listener` one after the other: each told the session
    /// as it is, then, once a keyboard was made (`made`), that the session
    /// took it where `takes`, and read until the observer is done.
    fn serving(
        listener: UnixListener,
        made: Receiver<()>,
        observers: usize,
        takes: bool,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            for _ in 0..observers {
                let mut stream = accepted(&listener);
                tell(&mut stream, &WHOLE);
                if takes && made.recv().is_ok() {
                    tell(&mut stream, &[taken()]);
                }
                let _ended = stream.read_to_end(&mut Vec::new());
            }
        })
    }

    /// The places of a machine in `root` whose compositor is this test's
    /// own program, serving at `root/observation`.
    fn places_in(root: &Path) -> (String, String, String) {
        let text = |path: &Path| path.to_string_lossy().into_owned();
        (
            text(&root.join("class")),
            text(&root.join("observation")),
            text(&std::env::current_exe().expect("this test's program")),
        )
    }

    /// The app the tests open.
    const CALCULATOR: App<'static> = App {
        name: "Calculator",
        id: "de.ts13.atomos.Calculator",
    };

    #[test]
    fn an_app_opened_is_said_with_its_unit_its_moments_and_what_it_holds() {
        let window = Window {
            number: 4,
            app: Some("de.ts13.atomos.Calculator".to_owned()),
            unit: Some("app-de.ts13.atomos.Calculator.service".to_owned()),
            shown: Vec::new(),
        };
        let opened = Opened {
            window,
            spans: Spans {
                overview_closed: Duration::from_micros(91_234),
                mapped: Duration::from_micros(180_512),
                told_presented: Duration::from_micros(197_402),
                presented: Duration::from_micros(196_830),
            },
        };
        let opened = said(
            "de.ts13.atomos.Calculator",
            Ok((
                opened,
                "app-de.ts13.atomos.Calculator.service".to_owned(),
                Held {
                    pss_kib: 48_212,
                    processes: 1,
                },
            )),
        );
        assert_eq!(
            opened,
            "TESTD opened de.ts13.atomos.Calculator\tapp-de.ts13.atomos.Calculator.service\t\
             91234\t180512\t197402\t196830\t48212\t1"
        );
        // The line the specification shows, with the unit an app runs as.
        assert!(include_str!("../../../docs/boot/testd.md").contains(&format!("{opened}\n")));
    }

    #[test]
    fn an_app_not_opened_is_said_with_every_cause() {
        let refused = said(
            "de.ts13.atomos.Calculator",
            Err(Unopened::Opened(Refusal::Locked.into())),
        );
        assert_eq!(
            refused,
            "TESTD opened failed de.ts13.atomos.Calculator\tthe app was not opened: the session \
             is locked, so nothing is typed: its keys would go to the lock screen"
        );
        assert!(include_str!("../../../docs/boot/testd.md").contains(&format!("{refused}\n")));
        assert_eq!(
            Unopened::NoUnit(4).to_string(),
            "the compositor named no unit for window 4"
        );
    }

    #[test]
    fn a_machine_without_its_places_says_which_it_lacks() {
        let root = tempfile::tempdir().expect("a directory");
        let at = |path: &str| {
            root.path()
                .join(path.trim_start_matches('/'))
                .to_string_lossy()
                .into_owned()
        };
        let uinput = at("/dev/uinput");
        let (class, observation, compositor) = places_in(root.path());
        let places = Places {
            uinput: &uinput,
            class: &class,
            observation: &observation,
            compositor: &compositor,
            ..MACHINE
        };
        let unobserved = super::open(CALCULATOR.id, CALCULATOR.name, &places);
        assert!(
            unobserved.starts_with(&format!(
                "TESTD opened failed de.ts13.atomos.Calculator\t{observation} could not be \
                 connected to"
            )),
            "{unobserved}"
        );
        // Observed, without uinput: no keyboard made, nothing taken.
        let (_made, making) = std::sync::mpsc::channel();
        let compositor = serving(
            UnixListener::bind(&observation).expect("bound"),
            making,
            1,
            false,
        );
        let unmade = super::open(CALCULATOR.id, CALCULATOR.name, &places);
        assert!(
            unmade.starts_with(
                "TESTD opened failed de.ts13.atomos.Calculator\tthe virtual keyboard was not made"
            ),
            "{unmade}"
        );
        compositor.join().expect("the compositor");
        assert_eq!(MACHINE.uinput, "/dev/uinput");
        assert_eq!(
            MACHINE.observation,
            "/run/atomos-desktop/de.ts13.atomos.Compositor.Observation"
        );
        assert_eq!(MACHINE.compositor, atomos_programs::COMPOSITOR.path);
    }

    #[test]
    fn an_app_is_opened_on_a_machine_its_compositor_tells_and_its_unit_read() {
        let root = atomos_testkit::shallow::directory("opening").expect("a directory");
        let at = |path: &str| root.path().join(path);
        let text = |path: &Path| path.to_string_lossy().into_owned();
        // The keyboard's node, as the session sees it opened, and as sysfs
        // names it.
        let (attached, keys, made) = a_keyboard_the_session_takes(root.path());
        // The app's unit, its one process this test's own.
        std::fs::create_dir_all(at("groups/test.slice/app-calculator.service")).expect("made");
        std::fs::write(
            at("groups/test.slice/app-calculator.service/cgroup.procs"),
            format!("{}\n", std::process::id()),
        )
        .expect("laid");
        // The compositor: this test's own program, which tells what a
        // session tells as the name is typed -- what follows Return once
        // Return is pressed -- and reads until the observer is done.
        let listener = UnixListener::bind(at("observation")).expect("bound");
        let later = now().expect("the clock") + Duration::from_hours(1);
        let window = Window {
            number: 5,
            app: Some(CALCULATOR.id.to_owned()),
            unit: Some("app-calculator.service".to_owned()),
            shown: Vec::new(),
        };
        let before = [
            Event::Locked(false),
            Event::Overview(Overview {
                open: true,
                search_focused: true,
            }),
        ];
        let after = [
            Event::Overview(Overview {
                open: false,
                search_focused: false,
            }),
            Event::Mapped(window),
            Event::Presented(Presentation {
                number: 5,
                seconds: later.as_secs(),
                nanoseconds: later.subsec_nanos(),
                clock: MONOTONIC,
            }),
        ];
        let compositor = std::thread::spawn(move || {
            let mut stream = accepted(&listener);
            // The session as it is; a take of another node is not the
            // keyboard's.
            tell(&mut stream, &WHOLE);
            tell(&mut stream, &[Event::Attached("event2".to_owned())]);
            made.recv().expect("the keyboard made");
            tell(&mut stream, &[taken()]);
            tell(&mut stream, &before);
            while keys.recv().expect("a key") != (KEY_ENTER, true) {}
            tell(&mut stream, &after);
            let mut asked = Vec::new();
            let _ended = stream.read_to_end(&mut asked);
            asked
        });
        let program = std::env::current_exe().expect("this test's program");
        let (class, observation, groups, compositor_path) = (
            text(&at("class")),
            text(&at("observation")),
            text(&at("groups")),
            text(&program),
        );
        let places = Places {
            class: &class,
            observation: &observation,
            compositor: &compositor_path,
            groups: &groups,
            ..MACHINE
        };
        let (opened, unit, held) = opened(&places, &attached, CALCULATOR).expect("opened");
        assert_eq!(opened.window.number, 5);
        assert_eq!(unit, "app-calculator.service");
        assert_eq!(held.processes, 1);
        assert!(held.pss_kib > 0, "{held:?}");
        assert!(opened.spans.told_presented < opened.spans.presented);
        let asked = compositor.join().expect("the compositor");
        assert!(String::from_utf8_lossy(&asked).contains("\"more\":true"));
    }

    #[test]
    fn the_observation_is_read_only_from_the_compositor() {
        let directory = atomos_testkit::shallow::directory("opening").expect("a directory");
        let path = directory.path().join("observation");
        let processes = std::path::Path::new("/proc");
        let unreached = the_compositor_s(&path, processes, std::path::Path::new("/"))
            .expect_err("nothing serves it");
        assert_eq!(
            unreached.to_string(),
            format!("{} could not be connected to", path.display())
        );
        // Served by this test's own process: no compositor, refused.
        let _listener = std::os::unix::net::UnixListener::bind(&path).expect("bound");
        let compositor = std::path::Path::new("/usr/lib/atomos/atomos-compositor");
        let refused = the_compositor_s(&path, processes, compositor).expect_err("not it");
        let Unopened::NotTheCompositor { pid, program } = &refused else {
            panic!("not refused as another program: {refused:?}");
        };
        assert_eq!(*pid, std::process::id());
        assert_eq!(
            *program,
            std::env::current_exe().expect("this test's program")
        );
        // The same served by the program it is held to: observed.
        the_compositor_s(&path, processes, program).expect("observed");
    }

    /// A stream that takes nothing: writes and reads fail.
    struct Refusing;

    impl std::io::Write for Refusing {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Read for Refusing {
        fn read(&mut self, _bytes: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn a_key_is_held_on_a_keyboard_the_session_took_until_its_input_ends() {
        let root = tempfile::tempdir().expect("a directory");
        let (attached, keys, made) = a_keyboard_the_session_takes(root.path());
        let (class, observation, compositor) = places_in(root.path());
        let places = Places {
            class: &class,
            observation: &observation,
            compositor: &compositor,
            ..MACHINE
        };
        // Five holders reach the keyboard below, each observing anew.
        let compositor = serving(
            UnixListener::bind(&observation).expect("bound"),
            made,
            5,
            true,
        );
        let leftctrl = ["leftctrl".to_owned()];
        let mut said = Vec::new();
        hold_key(&leftctrl, (&places, &attached), std::io::empty(), &mut said).expect("held");
        assert_eq!(said, b"held\n");
        assert_eq!(
            keys.try_iter().collect::<Vec<_>>(),
            [(KEY_LEFT_CTRL, true), (KEY_LEFT_CTRL, false)]
        );
        // Neither said nor read: the key let go on the way out all the same.
        let why = hold_key(
            &leftctrl,
            (&places, &attached),
            std::io::empty(),
            &mut Refusing,
        )
        .expect_err("unsaid");
        assert!(why.starts_with("it could not say the key held: "), "{why}");
        let why = hold_key(&leftctrl, (&places, &attached), Refusing, &mut Vec::new())
            .expect_err("unread");
        assert!(why.starts_with("its input was not read: "), "{why}");
        assert_eq!(
            keys.try_iter().collect::<Vec<_>>(),
            [
                (KEY_LEFT_CTRL, true),
                (KEY_LEFT_CTRL, false),
                (KEY_LEFT_CTRL, true),
                (KEY_LEFT_CTRL, false)
            ]
        );
        // A keyboard that refuses the press, or the letting go: said, and
        // nothing said held where the key never went down.
        for (refusing, said) in [(true, ""), (false, "held\n")] {
            let refused = Attached {
                made: attached.made.clone(),
                keys: attached.keys.clone(),
                refusing: Some(refusing),
            };
            let mut out = Vec::new();
            let why = hold_key(&leftctrl, (&places, &refused), std::io::empty(), &mut out)
                .expect_err("refused");
            assert!(why.starts_with("an event was not sent"), "{why}");
            assert_eq!(out, said.as_bytes());
        }
        // Pressed once, by the keyboard that refused to let it go.
        assert_eq!(keys.try_iter().collect::<Vec<_>>(), [(KEY_LEFT_CTRL, true)]);
        // Told no key, one it does not hold, or on a machine without its
        // places: nothing pressed.
        for (arguments, refused) in [
            (&[][..], "told the name of the key to hold"),
            (&["capslock".to_owned()][..], "capslock is no key it holds"),
        ] {
            assert_eq!(
                hold_key(
                    arguments,
                    (&places, &attached),
                    std::io::empty(),
                    &mut Vec::new()
                ),
                Err(refused.to_owned())
            );
        }
        compositor.join().expect("the compositor");
        let unobserved = Places {
            observation: "/nonexistent/atomos-testd",
            ..places
        };
        let why = hold_key(
            &leftctrl,
            (&unobserved, &attached),
            std::io::empty(),
            &mut Vec::new(),
        )
        .expect_err("unobserved");
        assert!(
            why.starts_with("/nonexistent/atomos-testd could not be connected to"),
            "{why}"
        );
        assert_eq!(keys.try_iter().count(), 0);
    }

    #[test]
    fn a_holder_killed_once_it_said_its_key_held_is_said_with_how_it_ended() {
        fn held(holder: &[&str], key: &str, within: Duration) -> String {
            let places = Places { holder, ..MACHINE };
            super::abandon(key, &places, within)
        }
        let within = super::HOLDING;
        // `yes held` says it, and goes on until it is killed.
        assert_eq!(
            held(&["yes"], "held", within),
            "TESTD abandoned held\tsignal: 9 (SIGKILL)"
        );
        assert_eq!(
            held(&["printf"], "x", within),
            "TESTD abandoned failed x\tit said \"x\", not the key held; exit status: 0"
        );
        assert_eq!(
            held(&["true"], "leftctrl", within),
            "TESTD abandoned failed leftctrl\tit ended before it held the key; exit status: 0"
        );
        // `cat` reads its input, which is held open, and says nothing.
        assert_eq!(
            held(&["cat"], "-", Duration::ZERO),
            "TESTD abandoned failed -\tit did not say the key held within 0 s; signal: 9 (SIGKILL)"
        );
        let unstarted = held(&["/nonexistent/atomos-holder"], "leftctrl", within);
        assert!(
            unstarted.starts_with(
                "TESTD abandoned failed leftctrl\t/nonexistent/atomos-holder could not be started"
            ),
            "{unstarted}"
        );
        assert_eq!(MACHINE.holder, ["/proc/self/exe", "hold-key"]);
    }
}
