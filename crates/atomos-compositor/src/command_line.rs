// SPDX-License-Identifier: GPL-3.0-or-later

//! The compositor's command line, `atomos-compositor [OPTION]...`, read by
//! its tree in `atomos-arguments`' model before anything else it does (the
//! owner, 2026-12-23, D-20261223-0659-4): GNU's options, in any order, each
//! in its word (`--device=PATH`) or with its argument in the next
//! (`--device PATH`), the last of one given twice counting -- and what
//! cannot stand together said by the tree's relations, not by an order of
//! the words: the screen (`--headless`, or `--device PATH`), the session's
//! bus (`--bus ADDRESS`) and the session's target started on it
//! (`--session-target UNIT`, a desktop's), what the compositor is (a
//! desktop's, or a kiosk's with `--kiosk` and its `--administrator-key
//! CHORD` and `--blank-after SECONDS`, or the login screen's with
//! `--greeter PATH` and `--login-socket PATH`), or, alone,
//! `--drawing PATH`, the drawing step's. A refused command line is said in
//! GNU's words with the usage status 2, and `--help` and `--version` are
//! answered, before the compositor puts its filter in place or takes a
//! descriptor systemd handed it. systemd starts it as the desktop's, the
//! kiosk's and the drawing step's units say (`atomos-modules`), and names
//! its runtime directory in `RUNTIME_DIRECTORY`, which is no word of it.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use atomos_arguments::{
    Argument, Command, Example, Exit, FAILURE, Flag, FromArgument, Invocation, Kind, Program,
    Relation, SUCCESS, USAGE, Unreadable,
};
use atomos_journal::Priority;
use atomos_kiosk_options::Chord;

use crate::journal::say;
use crate::kiosk::{BlankAfter, Kiosk};

/// The compositor's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// A greeter's compositor ends with its greeter's status: the greeter had
/// no connection to the login daemon, or lost it (`EX_UNAVAILABLE`).
pub static GREETER_UNAVAILABLE: Exit = Exit {
    status: 69,
    meaning: "a greeter's: the greeter had no connection to the login daemon, or lost it",
};

/// A greeter's compositor ends with its greeter's status: the greeter's
/// toolkit could not start (`EX_SOFTWARE`).
pub static GREETER_SOFTWARE: Exit = Exit {
    status: 70,
    meaning: "a greeter's: the greeter's toolkit could not start",
};

/// What the compositor ends with: stopped as asked, or the drawing written;
/// failed, its screen, its seat, its socket or its session not had; its
/// command line refused; or, a greeter's, its greeter's own status.
static EXITS: [&Exit; 5] = [
    &SUCCESS,
    &FAILURE,
    &USAGE,
    &GREETER_UNAVAILABLE,
    &GREETER_SOFTWARE,
];

/// The DRM device it draws on where none is named: the first.
pub const FIRST_DEVICE: &str = "/dev/dri/card0";

/// `--headless`.
pub static HEADLESS: Flag = Flag::long(
    "headless",
    "draw on a 1920x1080 framebuffer at 60 Hz, with no seat, instead of a DRM device",
);

/// `--device=PATH`.
pub static DEVICE: Flag = Flag::long("device", "draw on the displays of the DRM device PATH")
    .takes(Argument::new("PATH", Kind::Path))
    .default(FIRST_DEVICE);

/// `--bus=ADDRESS`.
pub static BUS: Flag = Flag::long(
    "bus",
    "serve the privileged interfaces on the session's bus at ADDRESS, a D-Bus address such as \
     unix:path=PATH",
)
.takes(Argument::new("ADDRESS", Kind::Text).read_as::<String>());

/// `--session-target=UNIT`.
pub static SESSION_TARGET: Flag = Flag::long(
    "session-target",
    "start the session's target UNIT on the session's bus once it serves; a desktop's",
)
.takes(Argument::new("UNIT", Kind::Text).read_as::<String>());

/// `--administrator-key=CHORD`.
pub static ADMINISTRATOR_KEY: Flag = Flag::long(
    "administrator-key",
    "switch to the administrator's console on the key chord CHORD, such as Ctrl+Alt+F12; a \
     kiosk's",
)
.takes(Argument::new("CHORD", Kind::Text).read_as::<Chord>());

/// `--blank-after=SECONDS`.
pub static BLANK_AFTER: Flag = Flag::long(
    "blank-after",
    "turn every monitor off after SECONDS without input, 1 to 86400; a kiosk's",
)
.takes(Argument::new("SECONDS", Kind::Number).read_as::<BlankAfter>());

/// `--login-socket=PATH`.
pub static LOGIN_SOCKET: Flag = Flag::long(
    "login-socket",
    "connect to the login daemon at the socket PATH, for the greeter",
)
.takes(Argument::new("PATH", Kind::Path));

/// `--kiosk`.
pub static KIOSK: Flag = Flag::long(
    "kiosk",
    "be a kiosk's: serve one program at a time on wayland-0, full screen",
);

/// `--greeter=PATH`.
pub static GREETER: Flag = Flag::long(
    "greeter",
    "be the login screen's: start the greeter at PATH, a path from the root, as the one \
     client, and end with its status",
)
.takes(Argument::new("PATH", Kind::Path).read_as::<AbsolutePath>());

/// `--drawing=PATH`.
pub static DRAWING: Flag = Flag::long(
    "drawing",
    "decide what the machine draws with, write it to PATH as the environment of the session's \
     drawing units, and exit",
)
.takes(Argument::new("PATH", Kind::Path));

/// The program.
static ROOT: Command = Command {
    description: "Draws on the displays of a DRM device in the logind session it is started \
                  in, and serves Wayland there: a person's desktop, a kiosk's one program \
                  with --kiosk, or the login screen's greeter with --greeter. With --drawing \
                  it only decides what the machine draws with, for the session's units, and \
                  ends. systemd starts it from the desktop's, the kiosk's and the drawing \
                  step's units, and names in RUNTIME_DIRECTORY the directory it serves its \
                  socket in; what it says goes to the journal.",
    flags: &[
        &HEADLESS,
        &DEVICE,
        &BUS,
        &SESSION_TARGET,
        &ADMINISTRATOR_KEY,
        &BLANK_AFTER,
        &LOGIN_SOCKET,
        &KIOSK,
        &GREETER,
        &DRAWING,
    ],
    relations: &[
        // The drawing step's decision stands alone.
        Relation::Conflicts(&DRAWING, &HEADLESS),
        Relation::Conflicts(&DRAWING, &DEVICE),
        Relation::Conflicts(&DRAWING, &BUS),
        Relation::Conflicts(&DRAWING, &SESSION_TARGET),
        Relation::Conflicts(&DRAWING, &ADMINISTRATOR_KEY),
        Relation::Conflicts(&DRAWING, &BLANK_AFTER),
        Relation::Conflicts(&DRAWING, &LOGIN_SOCKET),
        Relation::Conflicts(&DRAWING, &KIOSK),
        Relation::Conflicts(&DRAWING, &GREETER),
        // One screen.
        Relation::Conflicts(&HEADLESS, &DEVICE),
        // One profile, each option its own profile's.
        Relation::Conflicts(&KIOSK, &GREETER),
        Relation::Requires(&ADMINISTRATOR_KEY, &KIOSK),
        Relation::Requires(&BLANK_AFTER, &KIOSK),
        Relation::Requires(&GREETER, &LOGIN_SOCKET),
        Relation::Requires(&LOGIN_SOCKET, &GREETER),
        // A person's session started on its bus, by a desktop's alone.
        Relation::Requires(&SESSION_TARGET, &BUS),
        Relation::Conflicts(&SESSION_TARGET, &KIOSK),
        Relation::Conflicts(&SESSION_TARGET, &GREETER),
    ],
    examples: &[
        Example {
            line: "atomos-compositor --bus unix:path=/run/atomos-desktop/bus --session-target \
                   atomos-desktop.target",
            says: "serve a person's desktop on the first DRM device, and start her session's \
                   apps on her bus once it serves",
        },
        Example {
            line: "atomos-compositor --administrator-key Ctrl+Alt+F12 --blank-after 600 --kiosk",
            says: "serve a kiosk's program, its monitors off after ten minutes without input",
        },
        Example {
            line: "atomos-compositor --drawing /run/atomos-drawing/drawing.env",
            says: "decide what the machine draws with, for the session's units",
        },
    ],
    exits: &EXITS,
    ..Command::named("atomos-compositor", "Serve the atomos Desktop's screen")
};

/// A path from the root, as `--greeter` names the greeter's program: a
/// program is never looked for along `PATH` (CONTRIBUTING.md §15.16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbsolutePath(pub PathBuf);

/// A path read as [`PathBuf`] reads one, and from the root.
impl FromArgument for AbsolutePath {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let path = PathBuf::from_argument(word)?;
        if path.is_absolute() {
            Ok(Self(path))
        } else {
            Err(Unreadable::because("not an absolute path"))
        }
    }
}

/// The screen the command line asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum Screen {
    /// A 1920x1080 framebuffer at 60 Hz, with no seat (`--headless`).
    Headless,
    /// The displays of this DRM device (`--device`).
    Device(PathBuf),
}

/// What the compositor is: a desktop's, whose shell's components connect
/// to it from their own units; a kiosk's; or a greeter's, with the
/// greeter's program and the login daemon's socket -- `Login` its path as
/// asked, the connection made to it as served.
#[derive(Debug, PartialEq, Eq)]
pub enum Profile<Login = PathBuf> {
    /// A person's desktop.
    Desktop,
    /// A kiosk's (`--kiosk`), with its options.
    Kiosk(Kiosk),
    /// The login screen's (`--greeter`).
    Greeter {
        /// The greeter's program.
        program: PathBuf,
        /// The login daemon's socket, or the connection made to it.
        login: Login,
    },
}

/// The compositor the command line asked for: the screen, what the
/// compositor is on it, the session's bus where it names one, and the
/// session's target started on it, where it names one.
#[derive(Debug, PartialEq, Eq)]
pub struct Compositor {
    /// What it draws on.
    pub screen: Screen,
    /// What it is on the screen.
    pub profile: Profile,
    /// The session's bus, where its privileged interfaces are served.
    pub bus: Option<String>,
    /// The session's target it starts on the session's bus once it serves.
    pub session_target: Option<String>,
}

/// What the command line asked for: what the machine draws with, decided
/// for the session's units (`--drawing PATH`), or the compositor.
#[derive(Debug, PartialEq, Eq)]
enum Asked {
    /// The drawing step's: the environment written to this path.
    Drawing(PathBuf),
    /// The compositor.
    Compositor(Compositor),
}

/// A value the compositor cannot take from an invocation: one of a flag
/// given that its type refuses, or none where a flag given needs one. No
/// command line the tree reads gives one -- the reader checks every
/// argument by the type it is read as and holds every relation --; a
/// hand-made invocation alone does.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the value of {flag} is not read")]
struct Unread {
    /// The flag, as a message writes it.
    flag: String,
    /// Why.
    #[source]
    why: Unreadable,
}

/// Runs what `invocation`, read by [`COMMAND_LINE`], asks, and gives its
/// exit status: `drawing` with the path of `--drawing`, or `serve` with
/// the compositor asked for. An invocation whose values cannot be read --
/// a hand-made one alone -- is said at error priority and ends with the
/// usage status, neither run.
pub fn dispatched(
    invocation: &Invocation,
    drawing: impl FnOnce(&Path) -> u8,
    serve: impl FnOnce(Compositor) -> u8,
) -> u8 {
    match asked(invocation) {
        Ok(Asked::Drawing(path)) => drawing(&path),
        Ok(Asked::Compositor(compositor)) => serve(compositor),
        Err(unread) => {
            say(Priority::Error, &atomos_error::said(&unread));
            USAGE.status
        }
    }
}

/// What `invocation` asks: the drawing step's decision, where it gives
/// `--drawing`; else the compositor on the screen it names -- the DRM
/// device `--device` names, or its default, unless `--headless` is given
/// --, a greeter's where it gives `--greeter`, a kiosk's where it gives
/// `--kiosk`, a desktop's otherwise, with the session's bus and target
/// where it names them.
///
/// # Errors
///
/// [`Unread`]: an invocation no reading of the tree gives.
fn asked(invocation: &Invocation) -> Result<Asked, Unread> {
    if let Some(path) = value::<PathBuf>(invocation, &DRAWING)? {
        return Ok(Asked::Drawing(path));
    }
    let screen = if invocation.flag(&HEADLESS) {
        Screen::Headless
    } else {
        Screen::Device(given(invocation, &DEVICE)?)
    };
    let profile = if invocation.flag(&GREETER) {
        Profile::Greeter {
            program: given::<AbsolutePath>(invocation, &GREETER)?.0,
            login: given(invocation, &LOGIN_SOCKET)?,
        }
    } else if invocation.flag(&KIOSK) {
        Profile::Kiosk(Kiosk {
            administrator_key: value(invocation, &ADMINISTRATOR_KEY)?,
            blank_after_us: value::<BlankAfter>(invocation, &BLANK_AFTER)?
                .map(BlankAfter::microseconds),
        })
    } else {
        Profile::Desktop
    };
    Ok(Asked::Compositor(Compositor {
        screen,
        profile,
        bus: value(invocation, &BUS)?,
        session_target: value(invocation, &SESSION_TARGET)?,
    }))
}

/// The value of `flag` in `invocation`, its default where it is not
/// given, read as `T`; none where it has neither.
///
/// # Errors
///
/// [`Unread`]: `T` refuses it.
fn value<T: FromArgument>(invocation: &Invocation, flag: &Flag) -> Result<Option<T>, Unread> {
    invocation.value::<T>(flag).map_err(|why| Unread {
        flag: flag.spelled(),
        why,
    })
}

/// The value of `flag`, which `invocation` gives, read as `T`.
///
/// # Errors
///
/// [`Unread`]: `T` refuses it, or there is none.
fn given<T: FromArgument>(invocation: &Invocation, flag: &Flag) -> Result<T, Unread> {
    value(invocation, flag)?.ok_or_else(|| Unread {
        flag: flag.spelled(),
        why: Unreadable::because("none is given"),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::ffi::{OsStr, OsString};
    use std::path::{Path, PathBuf};

    use atomos_arguments::{
        Flag, FromArgument as _, Given, Invocation, Source, Unreadable, faults,
    };
    use atomos_kiosk_options::Chord;
    use atomos_testkit::command_line::started;

    use super::{
        ADMINISTRATOR_KEY, AbsolutePath, Asked, BLANK_AFTER, BUS, COMMAND_LINE, Compositor, DEVICE,
        DRAWING, FIRST_DEVICE, GREETER, HEADLESS, KIOSK, LOGIN_SOCKET, Profile, SESSION_TARGET,
        Screen, Unread, asked, dispatched,
    };
    use crate::kiosk::{BlankAfter, Kiosk};

    /// The invocation `words` start, or the test fails with why not.
    fn run(words: &[&str]) -> Invocation {
        started(&COMMAND_LINE, words).unwrap_or_else(|why| panic!("{why}"))
    }

    /// Why `words` are refused, as `started` says it.
    fn refused(words: &[&str]) -> String {
        started(&COMMAND_LINE, words).map_or_else(
            |why| why.to_string(),
            |invocation| panic!("{words:?} started {invocation:?}"),
        )
    }

    /// The refusal of `words`, as `started` words `text`.
    fn refusal(words: &[&str], text: &str) -> String {
        format!("atomos-compositor {words:?} is refused by its tree: {text}")
    }

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no word, each
    /// screen, the desktop's bus and target, the kiosk's options, the
    /// greeter's, the drawing step's -- each in GNU's two spellings and in
    /// another order. Oracle: specification (the tree: every option in any
    /// order, the last given counting; the first DRM device where none is
    /// named).
    #[test]
    fn every_start_reaches_the_compositor_with_the_values_it_names() {
        let none = run(&[]);
        assert!(std::ptr::eq(none.command(), COMMAND_LINE.root));
        assert!(none.given.is_empty() && none.operands.is_empty());
        assert_eq!(
            none.value::<PathBuf>(&DEVICE),
            Ok(Some(PathBuf::from(FIRST_DEVICE)))
        );
        assert!(run(&["--headless"]).flag(&HEADLESS));
        for words in [
            &["--device", "/dev/dri/card1"][..],
            &["--device=/dev/dri/card1"],
            &["--device=/dev/dri/card9", "--device", "/dev/dri/card1"],
        ] {
            assert_eq!(
                run(words).value::<PathBuf>(&DEVICE),
                Ok(Some(PathBuf::from("/dev/dri/card1"))),
                "{words:?}"
            );
        }
        let bus = "unix:path=/run/atomos-desktop/bus";
        for words in [
            &["--bus", bus, "--session-target", "atomos-desktop.target"][..],
            &[
                "--session-target=atomos-desktop.target",
                "--headless",
                "--bus",
                bus,
            ],
        ] {
            let desktop = run(words);
            assert_eq!(desktop.value::<String>(&BUS), Ok(Some(bus.to_owned())));
            assert_eq!(
                desktop.value::<String>(&SESSION_TARGET),
                Ok(Some("atomos-desktop.target".to_owned()))
            );
        }
        for words in [
            &[
                "--administrator-key",
                "Ctrl+Alt+F12",
                "--blank-after",
                "600",
                "--kiosk",
            ][..],
            &[
                "--kiosk",
                "--blank-after=600",
                "--administrator-key=Ctrl+Alt+F12",
            ],
        ] {
            let kiosk = run(words);
            assert!(kiosk.flag(&KIOSK), "{words:?}");
            assert_eq!(
                kiosk.value::<Chord>(&ADMINISTRATOR_KEY),
                Ok(Chord::read("Ctrl+Alt+F12").ok())
            );
            assert_eq!(
                kiosk
                    .value::<BlankAfter>(&BLANK_AFTER)
                    .map(|blank| blank.map(BlankAfter::microseconds)),
                Ok(Some(600_000_000))
            );
        }
        for words in [
            &[
                "--login-socket",
                "/run/atomos-login/socket",
                "--greeter",
                "/usr/lib/atomos/atomos-greeter",
            ][..],
            &[
                "--greeter=/usr/lib/atomos/atomos-greeter",
                "--login-socket=/run/atomos-login/socket",
            ],
        ] {
            let greeter = run(words);
            assert_eq!(
                greeter.value::<AbsolutePath>(&GREETER),
                Ok(Some(AbsolutePath(PathBuf::from(
                    "/usr/lib/atomos/atomos-greeter"
                ))))
            );
            assert_eq!(
                greeter.value::<PathBuf>(&LOGIN_SOCKET),
                Ok(Some(PathBuf::from("/run/atomos-login/socket")))
            );
        }
        assert_eq!(
            run(&["--drawing", "/run/atomos-drawing/drawing.env"]).value::<PathBuf>(&DRAWING),
            Ok(Some(PathBuf::from("/run/atomos-drawing/drawing.env")))
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- an option it does not
    /// know, an argument missing, a word that is no option, an argument its
    /// type refuses, an option with an argument it takes none of. Oracle:
    /// specification (glibc's `getopt_long` and coreutils' words, quoted
    /// by gnulib's `quote`).
    #[test]
    fn a_word_it_does_not_take_is_refused_in_gnu_s_words() {
        let cases: &[(&[&str], &str)] = &[
            (&["--fullscreen"], "unrecognized option '--fullscreen'"),
            (&["--device"], "option '--device' requires an argument"),
            (
                &["--headless", "--greeter"],
                "option '--greeter' requires an argument",
            ),
            (&["--headless", "word"], "extra operand 'word'"),
            (
                &["--kiosk", "/usr/bin/foot"],
                "extra operand '/usr/bin/foot'",
            ),
            (
                &["--kiosk=yes"],
                "option '--kiosk' doesn't allow an argument",
            ),
            (
                &["--device="],
                "invalid argument '' for '--device': an empty path",
            ),
            (
                &["--blank-after", "0", "--kiosk"],
                "invalid argument '0' for '--blank-after': not a number of seconds from 1 to \
                 86400",
            ),
            (
                &["--blank-after", "86401", "--kiosk"],
                "invalid argument '86401' for '--blank-after': not a number of seconds from 1 \
                 to 86400",
            ),
            (
                &["--administrator-key", "Ctrl+F2", "--kiosk"],
                "invalid argument 'Ctrl+F2' for '--administrator-key': not a key chord: two or \
                 more of Ctrl, Alt, Shift and Super, in that order, and a function key from F1 \
                 to F12, joined by + -- Ctrl+Alt+F12",
            ),
            (
                &["--login-socket", "/s", "--greeter", "atomos-greeter"],
                "invalid argument 'atomos-greeter' for '--greeter': not an absolute path",
            ),
        ];
        for &(words, text) in cases {
            assert_eq!(refused(words), refusal(words, text));
        }
    }

    /// Verifies: REQ-ARG-6. Technique: partition -- each relation of the
    /// tree broken. Oracle: specification (the drawing step alone; one
    /// screen; one profile, each option its profile's; the session's
    /// target a desktop's, on its bus), in coreutils' words.
    #[test]
    fn what_cannot_stand_together_is_refused_by_its_relation() {
        let bus = "unix:path=/run/atomos-desktop/bus";
        let cases: &[(&[&str], &str)] = &[
            (
                &["--drawing", "/d", "--headless"],
                "options '--drawing' and '--headless' are mutually exclusive",
            ),
            (
                &["--drawing", "/d", "--kiosk"],
                "options '--drawing' and '--kiosk' are mutually exclusive",
            ),
            (
                &["--headless", "--device", "/dev/dri/card0"],
                "options '--headless' and '--device' are mutually exclusive",
            ),
            (
                &["--kiosk", "--login-socket", "/s", "--greeter", "/g"],
                "options '--kiosk' and '--greeter' are mutually exclusive",
            ),
            (
                &["--blank-after", "5"],
                "option '--blank-after' requires '--kiosk'",
            ),
            (
                &["--administrator-key", "Ctrl+Alt+F2"],
                "option '--administrator-key' requires '--kiosk'",
            ),
            (
                &["--greeter", "/usr/lib/atomos/atomos-greeter"],
                "option '--greeter' requires '--login-socket'",
            ),
            (
                &["--login-socket", "/s", "--kiosk"],
                "option '--login-socket' requires '--greeter'",
            ),
            (
                &["--session-target", "atomos-desktop.target"],
                "option '--session-target' requires '--bus'",
            ),
            (
                &[
                    "--bus",
                    bus,
                    "--session-target",
                    "atomos-desktop.target",
                    "--kiosk",
                ],
                "options '--session-target' and '--kiosk' are mutually exclusive",
            ),
            (
                &[
                    "--bus",
                    bus,
                    "--session-target",
                    "atomos-desktop.target",
                    "--login-socket",
                    "/s",
                    "--greeter",
                    "/g",
                ],
                "options '--session-target' and '--greeter' are mutually exclusive",
            ),
        ];
        for &(words, text) in cases {
            assert_eq!(refused(words), refusal(words, text));
        }
    }

    /// Verifies: REQ-ARG-6. Technique: partition -- a path from the root,
    /// one from here, an empty one. Oracle: specification (the greeter's
    /// program is never looked for along `PATH`).
    #[test]
    fn the_greeter_s_program_is_named_from_the_root() {
        assert_eq!(
            AbsolutePath::from_argument(OsStr::new("/g")),
            Ok(AbsolutePath(PathBuf::from("/g")))
        );
        assert_eq!(
            AbsolutePath::from_argument(OsStr::new("bin/g")),
            Err(Unreadable::because("not an absolute path"))
        );
        assert_eq!(
            AbsolutePath::from_argument(OsStr::new("")),
            Err(Unreadable::because("an empty path"))
        );
    }

    /// What `words` ask, read by the compositor's tree.
    fn read(words: &[&str]) -> Result<Asked, Unread> {
        asked(&run(words))
    }

    /// The compositor `words` ask for.
    fn compositor(words: &[&str]) -> Compositor {
        match read(words) {
            Ok(Asked::Compositor(compositor)) => compositor,
            other => panic!("{words:?} asked {other:?}"),
        }
    }

    /// A desktop's compositor on `screen`, with no session's bus.
    fn desktop(screen: Screen) -> Compositor {
        Compositor {
            screen,
            profile: Profile::Desktop,
            bus: None,
            session_target: None,
        }
    }

    /// The first DRM device.
    fn first_device() -> Screen {
        Screen::Device(PathBuf::from(FIRST_DEVICE))
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no word, each
    /// screen, a desktop's bus and target, a kiosk with its options and
    /// without, a greeter, the drawing step. Oracle: specification (the
    /// first DRM device where none is named; a desktop's where neither
    /// `--kiosk` nor `--greeter` is given; each value as given).
    #[test]
    fn each_command_line_asks_for_the_compositor_it_names() {
        assert_eq!(compositor(&[]), desktop(first_device()));
        assert_eq!(compositor(&["--headless"]), desktop(Screen::Headless));
        assert_eq!(
            compositor(&["--device", "/dev/dri/card1"]),
            desktop(Screen::Device(PathBuf::from("/dev/dri/card1")))
        );
        let bus = "unix:path=/run/atomos-desktop/bus";
        assert_eq!(
            compositor(&["--bus", bus, "--session-target", "atomos-desktop.target"]),
            Compositor {
                bus: Some(bus.to_owned()),
                session_target: Some("atomos-desktop.target".to_owned()),
                ..desktop(first_device())
            }
        );
        assert_eq!(
            compositor(&["--headless", "--bus", bus, "--kiosk"]),
            Compositor {
                profile: Profile::Kiosk(Kiosk::default()),
                bus: Some(bus.to_owned()),
                ..desktop(Screen::Headless)
            }
        );
        assert_eq!(
            compositor(&[
                "--kiosk",
                "--blank-after",
                "600",
                "--administrator-key",
                "Ctrl+Alt+F12"
            ]),
            Compositor {
                profile: Profile::Kiosk(Kiosk {
                    administrator_key: Chord::read("Ctrl+Alt+F12").ok(),
                    blank_after_us: Some(600_000_000),
                }),
                ..desktop(first_device())
            }
        );
        assert_eq!(
            compositor(&[
                "--headless",
                "--login-socket",
                "/run/atomos-login/io.atomos.Login",
                "--greeter",
                "/usr/lib/atomos/atomos-greeter"
            ]),
            Compositor {
                profile: Profile::Greeter {
                    program: PathBuf::from("/usr/lib/atomos/atomos-greeter"),
                    login: PathBuf::from("/run/atomos-login/io.atomos.Login"),
                },
                ..desktop(Screen::Headless)
            }
        );
        assert_eq!(
            read(&["--drawing", "/run/atomos-drawing/drawing.env"]),
            Ok(Asked::Drawing(PathBuf::from(
                "/run/atomos-drawing/drawing.env"
            )))
        );
    }

    /// `flag` given by its whole name, with `argument`.
    fn given(flag: &'static Flag, argument: Option<&str>) -> Given {
        Given {
            flag,
            argument: argument.map(OsString::from),
            source: Source::Name,
        }
    }

    /// An invocation of the compositor with `given`, made by hand.
    fn hand_made(given: Vec<Given>) -> Invocation {
        Invocation {
            path: vec![COMMAND_LINE.root],
            given,
            operands: Vec::new(),
            assigned: Vec::new(),
        }
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- invocations only a
    /// hand-made one is: a value its type refuses, a greeter with no login
    /// daemon's socket. Oracle: specification (refused, naming the flag
    /// and why, never taken for another compositor).
    #[test]
    fn an_invocation_the_tree_never_gives_is_refused_naming_its_flag() {
        assert_eq!(
            asked(&hand_made(vec![given(&DEVICE, Some(""))])),
            Err(Unread {
                flag: "--device".to_owned(),
                why: Unreadable::because("an empty path"),
            })
        );
        let greeter = hand_made(vec![given(
            &GREETER,
            Some("/usr/lib/atomos/atomos-greeter"),
        )]);
        assert_eq!(
            asked(&greeter).map_err(|unread| atomos_error::said(&unread)),
            Err("the value of --login-socket is not read: none is given".to_owned())
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- the drawing step, the
    /// compositor, and an invocation only a hand-made one is. Oracle:
    /// specification (each runs what it asks and ends with its status; a
    /// value not read runs nothing and ends with the usage status, 2).
    #[test]
    fn each_invocation_runs_what_it_asks_and_one_not_read_ends_with_the_usage_status() {
        let drawn = Cell::new(None);
        let served = Cell::new(None);
        let ran = |invocation: &Invocation| {
            dispatched(
                invocation,
                |path: &Path| {
                    drawn.set(Some(path.to_path_buf()));
                    7
                },
                |compositor| {
                    served.set(Some(compositor));
                    9
                },
            )
        };
        assert_eq!(ran(&run(&["--drawing", "/d"])), 7);
        assert_eq!(drawn.take(), Some(PathBuf::from("/d")));
        assert_eq!(ran(&run(&["--headless"])), 9);
        assert_eq!(served.take(), Some(desktop(Screen::Headless)));
        let unread = hand_made(vec![given(&GREETER, Some("/g"))]);
        assert_eq!(ran(&unread), 2);
        assert_eq!((drawn.take(), served.take()), (None, None));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-ARG-6. Technique: property -- every chord there
        /// is. Oracle: specification (every chord a kiosk's configuration
        /// accepts, and writes as its module hands it on, is the chord the
        /// compositor takes: one grammar for both, `atomos_kiosk_options`).
        #[test]
        fn every_chord_the_configuration_writes_is_the_kiosk_s_chord(
            held in proptest::array::uniform4(proptest::prelude::any::<bool>()),
            function in 1_u8..=12,
        ) {
            if let Some(chord) = Chord::new(held, function) {
                let written = chord.to_string();
                let asked = compositor(&["--administrator-key", &written, "--kiosk"]);
                proptest::prop_assert_eq!(
                    asked.profile,
                    Profile::Kiosk(Kiosk {
                        administrator_key: Some(chord),
                        blank_after_us: None,
                    })
                );
            }
        }
    }
}
