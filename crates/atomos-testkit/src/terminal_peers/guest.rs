// SPDX-License-Identifier: Apache-2.0

//! The recorder, inside the machine: the virtual keyboard and mouse made,
//! each peer started with the capture as its program, every key typed
//! with every combination of the modifiers in every mode, and the queries
//! asked; then what came written to the recordings' disk, which the test
//! reads once the machine is gone ([`unbundled`]).
//!
//! Before each peer the recorder waits until it hears the keyboard -- a
//! sentinel typed until its `z` comes -- since a terminal emulator just
//! started may not have the keyboard's focus yet; and the compositor's
//! clipboard and primary selection are cleared before each peer and after
//! each paste, so that no peer pastes what was copied for another.

use std::fs::File;
use std::io::Write as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use atomos_event_loop::EventLoop;
use atomos_serving::accepting::{Accepted, Accepting};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::uinput::{
    BUS_VIRTUAL, BUTTON_LEFT, BUTTON_MIDDLE, BUTTON_RIGHT, Description, Device, Emitter, Event,
    Kind, RELATIVE_WHEEL, RELATIVE_X, RELATIVE_Y,
};

use super::capture::{SOCKET, framed, now, unframed};
use super::keys::{
    COMBINATIONS, FOCUS, KEY_MODES, KEYS, MODIFIERS, MOUSE, Mode, NUM_LOCK, PASTE, PASTED, QUERIES,
    SENTINEL, STATUS, STATUS_ANSWER, input,
};
use super::relay::{self, BYTE, Crossed};
use super::{RECORDINGS, ROLE, Read, Recorded, Recording, Row, TEST};
use crate::run::{command, ended, ended_with_its_group, orphanless};
use crate::timeout::Timeout;

atomos_error::error! {
    /// Why a row or a peer was not recorded, or the recordings' disk not read.
    #[derive(Debug)]
    pub(super) enum Error {
        /// A program could not be started, or waited for.
        #[error("{program} could not be run")]
        Unstarted {
            /// The program.
            program: String,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// A program ended other than well.
        #[error("{program} ended {status}")]
        Failed {
            /// The program.
            program: String,
            /// How it ended.
            status: std::process::ExitStatus,
        },
        /// A file, a socket or the line to the capture could not be reached.
        #[error("{what} could not be reached")]
        Unreached {
            /// What.
            what: &'static str,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// A wait for the capture could not be made.
        #[error("{what} could not be waited for")]
        Unwaited {
            /// What was waited for.
            what: &'static str,
            /// What the kernel said.
            #[source]
            source: atomos_syscall_process::Errno,
        },
        /// The capture did not connect or greet within its time.
        #[error("the capture did not {what} within {within:?}")]
        Unheard {
            /// What it did not do.
            what: &'static str,
            /// The time it had.
            within: Duration,
        },
        /// The capture greeted with other bytes, or ended first.
        #[error("the capture greeted with {0:?}")]
        Misgreeted(Option<Vec<u8>>),
        /// What was awaited did not come.
        #[error("{awaited} did not come within {within:?}; came: {came}")]
        Unanswered {
            /// The bytes awaited, in hexadecimal.
            awaited: String,
            /// The time they had.
            within: Duration,
            /// What came instead, in hexadecimal.
            came: String,
        },
        /// The capture's line ended, its peer with it.
        #[error("the capture ended before {awaited} came, its peer with it; came: {came}")]
        Gone {
            /// The bytes awaited, in hexadecimal.
            awaited: String,
            /// What came, in hexadecimal.
            came: String,
        },
        /// Keys in a row were lost: the peer no longer hears them.
        #[error("the rest not recorded: {lost} keys in a row lost, the last {mode} {input}")]
        GivenUp {
            /// How many.
            lost: u32,
            /// The mode.
            mode: &'static str,
            /// The last key lost.
            input: String,
        },
        /// A peer that is drawn named without its compositor.
        #[error("a terminal emulator was started without its compositor")]
        Undrawn,
        /// The recordings' disk holds nothing the recorder wrote.
        #[error("the recordings' disk holds no recordings: the recorder wrote nothing")]
        Unwritten,
        /// The recordings' disk ends before what it says it holds.
        #[error("the recordings' disk ends {0} bytes short")]
        Short(usize),
        /// A text of the recordings is no UTF-8: where, said by the place it
        /// was read from, not by the bytes, which a recording of a paste may
        /// hold.
        #[error("a text of the recordings is no UTF-8 from its byte {0} on")]
        NotText(usize),
    }
}

/// `error` as a header says it, every cause under it.
fn said_of(error: &Error) -> String {
    atomos_error::said(error)
}

/// The recorder's own directory in the machine.
const HERE: &str = "/run/terminal-peers";

/// What the recordings' disk begins with.
const MAGIC: &[u8] = b"ATOMOS-TERMINAL-PEERS\n";

/// `KEY_V`: with Shift and Control, the paste of foot, kitty and VTE.
const KEY_V: u16 = 47;

/// `KEY_INSERT`: with Shift, xterm's paste of the primary selection.
const KEY_INSERT: u16 = 110;

/// How many keys in a row may be lost before a peer is given up: one a
/// peer takes for itself, a menu it opens, is lost once and closed by
/// Escape; three in a row is a peer that no longer hears the keys.
const GIVEN_UP: u32 = 3;

/// How often a peer that ended while its keys were typed in one mode is
/// started again, that mode set again, before it is given up: xterm ends
/// by a fault of its own at a key now and then, never the same one.
const RESTARTS: u32 = 4;

/// The bit of Alt among the modifiers held ([`MODIFIERS`]' order).
const ALT: u8 = 0b010;

/// `KEY_ESCAPE`: what closes whatever a peer opened for itself.
const KEY_ESCAPE: u16 = 1;

/// The recorder played, for the test `test` of this program.
///
/// # Panics
///
/// Where the devices cannot be made, the compositor does not start or the
/// recordings' disk cannot be written: the machine says so on its console.
pub(super) fn played(test: &str) {
    std::fs::create_dir_all(Path::new(HERE).join("runtime")).expect("the recorder's directory");
    let devices = Devices::made();
    let mut recordings = Vec::new();
    let console = recorded("linux-console", &devices, test, &Peer::Console);
    recordings.push(console);
    let sway = Sway::started();
    for (peer, kind) in [
        ("foot", Peer::Foot),
        ("kitty", Peer::Kitty),
        ("xterm", Peer::Xterm),
        ("vte", Peer::Vte),
        ("tmux", Peer::Tmux),
        ("ssh", Peer::Ssh),
        ("serial", Peer::Serial),
    ] {
        let peer_recorded = recorded(peer, &devices, test, &kind.on(&sway));
        recordings.push(peer_recorded);
    }
    drop(sway);
    let documents = documents();
    let rows: usize = recordings
        .iter()
        .map(|recording| recording.rows.len())
        .sum();
    let bundle = bundled(&Recorded {
        recordings,
        documents,
    });
    let mut disk = File::options()
        .write(true)
        .open(format!("/dev/disk/by-id/virtio-{RECORDINGS}"))
        .expect("the recordings' disk");
    disk.write_all(&bundle)
        .and_then(|()| disk.sync_all())
        .expect("the recordings written");
    said(&format!(
        "the recorder wrote {rows} rows, {} bytes",
        bundle.len()
    ));
}

/// `line` said on the recorder's standard output, which its unit hands
/// the machine's journal and console: what the test shows where the
/// machine did not record.
#[expect(
    clippy::print_stdout,
    reason = "the recorder in the machine answers its unit, whose output is the console the test reads"
)]
fn said(line: &str) {
    println!("{line}");
}

/// A peer, as it is started.
#[derive(Debug, Clone)]
enum Peer {
    /// The Linux virtual terminal 1, which the kernel's keyboard types on.
    Console,
    /// foot.
    Foot,
    /// kitty.
    Kitty,
    /// xterm, on Xwayland.
    Xterm,
    /// VTE, as GNOME Terminal draws it.
    Vte,
    /// tmux, in foot.
    Tmux,
    /// An SSH session to the machine itself, in foot.
    Ssh,
    /// A serial line, its far end's bytes foot's, handed on by the relay
    /// ([`relay`]).
    Serial,
    /// A peer with its compositor.
    Drawn(Box<Peer>, Surroundings),
}

/// What a peer on the compositor is started in.
#[derive(Debug, Clone)]
struct Surroundings {
    /// The compositor's Wayland display's name.
    wayland: String,
    /// Its control socket, for `swaymsg`.
    control: PathBuf,
}

impl Peer {
    /// The peer, drawn on `sway`.
    fn on(self, sway: &Sway) -> Self {
        Self::Drawn(
            Box::new(self),
            Surroundings {
                wayland: sway.wayland.clone(),
                control: sway.control.clone(),
            },
        )
    }

    /// The peer itself, and what it is drawn in, if anything.
    fn parts(&self) -> (&Self, Option<&Surroundings>) {
        match self {
            Self::Drawn(peer, surroundings) => (peer, Some(surroundings)),
            peer => (peer, None),
        }
    }

    /// The packages whose versions the recording names.
    fn packages(&self) -> &'static [&'static str] {
        match self.parts().0 {
            Self::Console | Self::Drawn(..) => &["kbd"],
            Self::Foot | Self::Serial => &["foot", "sway"],
            Self::Kitty => &["kitty", "sway"],
            Self::Xterm => &["xterm", "xwayland", "sway"],
            Self::Vte => &["gnome-terminal", "libvte-2.91-0", "sway"],
            Self::Tmux => &["tmux", "foot", "sway"],
            Self::Ssh => &["openssh-client", "openssh-server", "foot", "sway"],
        }
    }
}

/// `peer`'s recording, named `name`; one that says why where it could not
/// be made.
fn recorded(name: &str, devices: &Devices, test: &str, peer: &Peer) -> Recording {
    let mut header = vec![format!("peer: {name}")];
    header.extend(versions(peer.packages()));
    header.extend(system());
    header.push(match peer.parts().0 {
        Peer::Console => "keymap: the kernel's own, us".to_owned(),
        _ => "keymap: xkb's us, sway's default".to_owned(),
    });
    header.push(
        "written by: atomos-terminal-input's tests/recording.rs, through \
         atomos_testkit::terminal_peers"
            .to_owned(),
    );
    header.push(
        "regenerated by: ATOMOS_BLESS=1 cargo test --locked -p atomos-terminal-input --test \
         recording -- --ignored"
            .to_owned(),
    );
    match peer.parts() {
        (Peer::Kitty, _) => header.push(
            "kitty: started with clear_all_shortcuts, so that no key is kitty's own".to_owned(),
        ),
        (Peer::Tmux, _) => header.push(
            "tmux: started with focus-events and mouse on, so that it passes the focus and the \
             mouse on to the program; its settings otherwise tmux's own"
                .to_owned(),
        ),
        (Peer::Vte, Some(surroundings)) => header.push(match menu_accelerator_off(surroundings) {
            Ok(()) => "vte: GNOME Terminal's menu accelerator switched off \
                       (org.gnome.Terminal.Legacy.Settings menu-accelerator-enabled false), so \
                       that F10 is the program's"
                .to_owned(),
            Err(error) => format!(
                "vte: GNOME Terminal's menu accelerator could not be switched off: {}",
                said_of(&error)
            ),
        }),
        (Peer::Serial, _) => header.extend(serial_header()),
        _ => {}
    }
    if let (_, Some(surroundings)) = peer.parts()
        && let Err(error) = cleared(surroundings)
    {
        header.push(format!(
            "the clipboard and the primary selection could not be cleared: {}",
            said_of(&error)
        ));
    }
    let mut rows = Vec::new();
    let started =
        Session::started(name, test, peer).and_then(|mut session| match session.ready(devices) {
            Ok(()) => Ok(session),
            Err(error) => {
                session.ended();
                Err(error)
            }
        });
    match started {
        Ok(mut session) => {
            rows_of(
                &mut session,
                (name, test),
                devices,
                peer,
                &mut header,
                &mut rows,
            );
            session.ended();
        }
        Err(error) => header.push(format!(
            "not recorded: the peer did not start: {}",
            said_of(&error)
        )),
    }
    said(&format!("{name}: {} rows", rows.len()));
    Recording {
        peer: name.to_owned(),
        header,
        rows,
    }
}

/// Every row of `peer`, at `session`, into `rows`; what was not recorded
/// into `header`. `started` is the session's name and test, by which it is
/// started again where its peer ended.
fn rows_of(
    session: &mut Session,
    started: (&str, &str),
    devices: &Devices,
    peer: &Peer,
    header: &mut Vec<String>,
    rows: &mut Vec<Row>,
) {
    for (name, query) in QUERIES {
        match session.asked(query) {
            Ok(reads) => rows.push(row("normal", name, reads)),
            Err(error) => header.push(format!("not recorded: normal {name}: {}", said_of(&error))),
        }
    }
    for mode in KEY_MODES {
        if let Err(error) = session.asked(mode.set) {
            header.push(format!(
                "not recorded: {}: its setting: {}",
                mode.name,
                said_of(&error)
            ));
            continue;
        }
        if mode.name == "kitty-disambiguate" {
            match session.asked(b"\x1b[?u") {
                Ok(reads) => header.push(format!(
                    "kitty-disambiguate: the flags asked after the push: {}",
                    written(&reads)
                )),
                Err(error) => header.push(format!(
                    "kitty-disambiguate: the flags: {}",
                    said_of(&error)
                )),
            }
        }
        if let Err(error) = keys_in(session, started, devices, peer, mode, header, rows) {
            header.push(said_of(&error));
            return;
        }
        if let Err(error) = session.asked(mode.reset) {
            header.push(format!("{}: its reset: {}", mode.name, said_of(&error)));
        }
    }
    match peer.parts() {
        (peer, Some(surroundings)) => {
            let paste = if matches!(peer, Peer::Xterm) {
                (KEY_INSERT, 0b001, true)
            } else {
                // foot's, kitty's and VTE's, and foot's again for tmux, the
                // SSH session and the serial line, which foot draws.
                (KEY_V, 0b101, false)
            };
            surrounded(session, devices, surroundings, paste, header, rows);
        }
        _ => header.push(
            "not recorded: paste, mouse and focus: the Linux virtual terminal has no bracketed \
             paste, no SGR mouse report and no focus report, and the machine runs no mouse \
             daemon (gpm) that would hand it a mouse"
                .to_owned(),
        ),
    }
}

/// Every key with every combination of the modifiers in `mode`, the
/// keypad's again with Num Lock on; a session whose peer ended started
/// again by its name and test, `started`, at most [`RESTARTS`] times.
fn keys_in(
    session: &mut Session,
    started: (&str, &str),
    devices: &Devices,
    peer: &Peer,
    mode: Mode,
    header: &mut Vec<String>,
    rows: &mut Vec<Row>,
) -> Result<(), Error> {
    let mut lost = 0;
    let mut restarts = 0;
    for num_lock in [false, true] {
        if num_lock {
            devices.typed(NUM_LOCK, 0);
            let _ = session.drained(devices, peer);
        }
        for key in KEYS.iter().filter(|key| key.keypad || !num_lock) {
            for held in COMBINATIONS {
                let named = input(key, held, num_lock);
                let start = now();
                devices.typed(key.code, held);
                if matches!(peer.parts().0, Peer::Console) && held & ALT != 0 {
                    // The kernel's keymap switches the virtual terminal by
                    // Alt with a function key or an arrow, the switch
                    // scheduled, not made: the first made the one wanted
                    // again before the sentinel, which it then gets.
                    let _ = command("/usr/bin/chvt").arg("1").status();
                }
                devices.typed(SENTINEL, 0);
                match session.awaited(start, b"z") {
                    Ok(reads) => {
                        lost = 0;
                        rows.push(row(mode.name, &named, reads));
                    }
                    Err(error) => {
                        header.push(format!(
                            "not recorded: {} {named}: {}",
                            mode.name,
                            said_of(&error)
                        ));
                        if session.gone() && restarts < RESTARTS {
                            restarts += 1;
                            let status = session.ended();
                            header.push(format!(
                                "{} {named}: the peer ended, {}; started again, its mode set again",
                                mode.name,
                                status.map_or_else(
                                    || "how unknown".to_owned(),
                                    |status| status.to_string()
                                )
                            ));
                            *session = Session::started(started.0, started.1, peer)?;
                            session.ready(devices)?;
                            session.asked(mode.set)?;
                            lost = 0;
                            continue;
                        }
                        lost += 1;
                        if lost == GIVEN_UP || session.gone() {
                            return Err(Error::GivenUp {
                                lost,
                                mode: mode.name,
                                input: named,
                            });
                        }
                        let _ = session.drained(devices, peer);
                    }
                }
            }
        }
        if num_lock {
            devices.typed(NUM_LOCK, 0);
            let _ = session.drained(devices, peer);
        }
    }
    Ok(())
}

/// The paste, the mouse and the focus of a peer on the compositor, its
/// paste key `paste` -- a key, the modifiers held, and whether it pastes
/// the primary selection.
fn surrounded(
    session: &mut Session,
    devices: &Devices,
    surroundings: &Surroundings,
    paste: (u16, u8, bool),
    header: &mut Vec<String>,
    rows: &mut Vec<Row>,
) {
    let mut done = |mode: Mode, act: &str, outcome: Result<Vec<Read>, Error>| match outcome {
        Ok(reads) => rows.push(row(mode.name, act, reads)),
        Err(error) => header.push(format!(
            "not recorded: {} {act}: {}",
            mode.name,
            said_of(&error)
        )),
    };
    let (key, held, primary) = paste;
    let pasted = copied(surroundings, primary).and_then(|()| {
        session.asked(PASTE.set)?;
        let start = now();
        devices.typed(key, held);
        devices.typed(SENTINEL, 0);
        let reads = session.awaited(start, b"z");
        session.asked(PASTE.reset)?;
        reads
    });
    done(PASTE, "paste", pasted);
    // Nothing left to paste: a click of a peer's own, xterm's middle
    // button among them, pastes nothing into the mouse's rows.
    let uncleared = cleared(surroundings).err();

    let _ = session.asked(MOUSE.set);
    let acts: [(&str, &[Event]); 5] = [
        ("press-left", &[key_event(BUTTON_LEFT, 1)]),
        (
            "motion-left",
            &[relative(RELATIVE_X, 24), relative(RELATIVE_Y, 16)],
        ),
        ("release-left", &[key_event(BUTTON_LEFT, 0)]),
        ("wheel-up", &[relative(RELATIVE_WHEEL, 1)]),
        ("wheel-down", &[relative(RELATIVE_WHEEL, -1)]),
    ];
    for (act, events) in acts {
        let start = now();
        devices.pointed(events);
        devices.typed(SENTINEL, 0);
        done(MOUSE, act, session.awaited(start, b"z"));
    }
    let _ = session.asked(MOUSE.reset);

    let _ = session.asked(FOCUS.set);
    for (act, workspace) in [("focus-out", "2"), ("focus-in", "1")] {
        let moved = swaymsg(surroundings, &["workspace", workspace]);
        let outcome = moved.and_then(|()| session.asked(b""));
        done(FOCUS, act, outcome);
    }
    let _ = session.asked(FOCUS.reset);
    if let Some(error) = uncleared {
        header.push(format!(
            "the clipboard and the primary selection could not be cleared after the paste: {}",
            said_of(&error)
        ));
    }
}

/// A row of what came.
fn row(mode: &str, input: &str, reads: Vec<Read>) -> Row {
    Row {
        mode: mode.to_owned(),
        input: input.to_owned(),
        reads,
    }
}

/// The reads' bytes in hexadecimal, as a header says them.
fn written(reads: &[Read]) -> String {
    let bytes: Vec<u8> = reads.iter().flat_map(|read| read.bytes.clone()).collect();
    if bytes.is_empty() {
        "nothing".to_owned()
    } else {
        atomos_hexadecimal::encode(bytes)
    }
}

/// [`PASTED`] put on the compositor's clipboard, or on its primary
/// selection where `primary`.
fn copied(surroundings: &Surroundings, primary: bool) -> Result<(), Error> {
    let mut copy = command("/usr/bin/wl-copy");
    if primary {
        copy.arg("--primary");
    }
    let mut child = drawn_on(&mut copy, surroundings)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|source| Error::Unstarted {
            program: "wl-copy".to_owned(),
            source,
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(PASTED.as_bytes())
            .map_err(|source| Error::Unreached {
                what: "wl-copy's input",
                source,
            })?;
    }
    // wl-copy serves the selection from a child of its own and ends.
    let status = child.wait().map_err(|source| Error::Unstarted {
        program: "wl-copy".to_owned(),
        source,
    })?;
    if status.success() {
        Ok(())
    } else {
        Err(Error::Failed {
            program: "wl-copy".to_owned(),
            status,
        })
    }
}

/// The compositor's clipboard and its primary selection both cleared.
fn cleared(surroundings: &Surroundings) -> Result<(), Error> {
    for selection in [&["--clear"][..], &["--primary", "--clear"][..]] {
        let mut clear = command("/usr/bin/wl-copy");
        clear.args(selection);
        ran(drawn_on(&mut clear, surroundings), "wl-copy")?;
    }
    Ok(())
}

/// GNOME Terminal's menu accelerator, F10, switched off in its settings,
/// as its preferences switch it off: written by gsettings to dconf, which
/// GNOME Terminal reads as it starts.
fn menu_accelerator_off(surroundings: &Surroundings) -> Result<(), Error> {
    let mut set = command("/usr/bin/dbus-run-session");
    set.args([
        "--",
        "/usr/bin/gsettings",
        "set",
        "org.gnome.Terminal.Legacy.Settings",
        "menu-accelerator-enabled",
        "false",
    ]);
    ran(drawn_on(&mut set, surroundings), "gsettings")
}

/// `command` run to its end, its output let go: well, or how it ended.
fn ran(command: &mut Command, program: &str) -> Result<(), Error> {
    let status = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|source| Error::Unstarted {
            program: program.to_owned(),
            source,
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(Error::Failed {
            program: program.to_owned(),
            status,
        })
    }
}

/// What the serial peer's recording says of its line: the line, the
/// relay, and what a burst of bytes across the line showed of QEMU's pace.
fn serial_header() -> Vec<String> {
    let byte = BYTE.as_micros();
    vec![
        "line: ttyS2 to ttyS1, two 16550A UARTs of QEMU's joined on the host by a Unix \
         socket, each set raw, 9600 baud, eight bits, no parity, one stop bit"
            .to_owned(),
        format!(
            "relay: foot runs the test's program as the relay, which writes foot's bytes to \
             ttyS2 each no sooner than {byte} us after the one before -- ten bits at 9600 \
             baud -- and hands foot what comes from ttyS2 at once; the capture reads ttyS1"
        ),
        match relay::measured() {
            Ok(Crossed {
                bytes,
                reads,
                first,
                last,
            }) => format!(
                "loop: {bytes} bytes written to ttyS2 at once came on ttyS1 in {reads} reads, \
                 the first after {} us, the last after {} us; 9600 baud carries them in {} us",
                first.as_micros(),
                last.as_micros(),
                byte * u128::try_from(bytes).unwrap_or(u128::MAX),
            ),
            Err(error) => format!("loop: not measured: {}", atomos_error::said(&error)),
        },
    ]
}

/// `swaymsg` asked `arguments`.
fn swaymsg(surroundings: &Surroundings, arguments: &[&str]) -> Result<(), Error> {
    let mut message = command("/usr/bin/swaymsg");
    message.args(arguments);
    ran(drawn_on(&mut message, surroundings), "swaymsg")
}

/// `command` given the compositor's environment.
fn drawn_on<'c>(command: &'c mut Command, surroundings: &Surroundings) -> &'c mut Command {
    command
        .env("XDG_RUNTIME_DIR", Path::new(HERE).join("runtime"))
        .env("WAYLAND_DISPLAY", &surroundings.wayland)
        .env("SWAYSOCK", &surroundings.control)
        .env("DISPLAY", ":0")
        .env("HOME", "/root")
        .env("XDG_STATE_HOME", "/root/.local/state")
        .env("LANG", "C.UTF-8")
}

/// The virtual keyboard and mouse.
struct Devices {
    /// The keyboard: every key typed, the modifiers, the sentinel and Num
    /// Lock.
    keyboard: Device,
    /// The mouse: three buttons, motion and a wheel.
    mouse: Device,
}

impl Devices {
    /// Both made, and settled by udev, so that the kernel's keyboard
    /// handler and libinput have them.
    fn made() -> Self {
        let mut keys: Vec<u16> = KEYS.iter().map(|key| key.code).collect();
        keys.extend(MODIFIERS.iter().map(|(_, code)| *code));
        keys.extend([SENTINEL, NUM_LOCK, KEY_V, KEY_INSERT, KEY_ESCAPE]);
        keys.sort_unstable();
        keys.dedup();
        let keyboard = device(&Description {
            name: "atomos terminal peers keyboard".to_owned(),
            bus: BUS_VIRTUAL,
            vendor: 0x1d6b,
            product: 0x0104,
            keys,
            relative: Vec::new(),
            absolute: Vec::new(),
            switches: Vec::new(),
            properties: Vec::new(),
        });
        let mouse = device(&Description {
            name: "atomos terminal peers mouse".to_owned(),
            bus: BUS_VIRTUAL,
            vendor: 0x1d6b,
            product: 0x0105,
            keys: vec![BUTTON_LEFT, BUTTON_RIGHT, BUTTON_MIDDLE],
            relative: vec![RELATIVE_X, RELATIVE_Y, RELATIVE_WHEEL],
            absolute: Vec::new(),
            switches: Vec::new(),
            properties: Vec::new(),
        });
        let settled = command("/usr/bin/udevadm")
            .args(["settle", "--timeout=60"])
            .status()
            .expect("udevadm settles");
        assert!(settled.success(), "udevadm settle ended {settled}");
        Self { keyboard, mouse }
    }

    /// `code` typed with the modifiers `held` (the bits of
    /// [`COMBINATIONS`]): each modifier pressed, the key pressed and let
    /// go, the modifiers let go -- each a frame of its own.
    fn typed(&self, code: u16, held: u8) {
        let modifiers: Vec<u16> = MODIFIERS
            .iter()
            .enumerate()
            .filter(|(bit, _)| held & (1 << bit) != 0)
            .map(|(_, (_, code))| *code)
            .collect();
        for modifier in &modifiers {
            self.key(*modifier, 1);
        }
        self.key(code, 1);
        self.key(code, 0);
        for modifier in modifiers.iter().rev() {
            self.key(*modifier, 0);
        }
    }

    /// One key's change, in a frame of its own.
    fn key(&self, code: u16, value: i32) {
        self.keyboard
            .emit(&[key_event(code, value)])
            .expect("the keyboard types");
    }

    /// The mouse's `events`, in one frame.
    fn pointed(&self, events: &[Event]) {
        self.mouse.emit(events).expect("the mouse moves");
    }
}

/// The device `description` describes.
fn device(description: &Description) -> Device {
    let uinput = File::options()
        .read(true)
        .write(true)
        .open("/dev/uinput")
        .expect("/dev/uinput, uinput loaded");
    Device::create(uinput.into(), description).expect("the virtual device made")
}

/// A key's or a button's event.
const fn key_event(code: u16, value: i32) -> Event {
    Event {
        kind: Kind::Key,
        code,
        value,
    }
}

/// A relative axis's event.
const fn relative(code: u16, value: i32) -> Event {
    Event {
        kind: Kind::Relative,
        code,
        value,
    }
}

/// sway, running on a headless output with libinput's devices -- the
/// virtual keyboard and mouse -- as root through libseat's own seat.
struct Sway {
    /// Its process.
    child: Child,
    /// Its Wayland display's name.
    wayland: String,
    /// Its control socket.
    control: PathBuf,
}

impl Sway {
    /// Started, once it said it runs on its display.
    ///
    /// # Panics
    ///
    /// Where it does not start, or says nothing of its display within
    /// [`Timeout::Start`].
    fn started() -> Self {
        let config = Path::new(HERE).join("sway.config");
        std::fs::write(
            &config,
            "output HEADLESS-1 resolution 1280x800\nxwayland force\ndefault_border none\n\
             focus_follows_mouse no\n",
        )
        .expect("sway's configuration");
        let control = Path::new(HERE).join("runtime/sway.sock");
        let mut sway = orphanless("/usr/bin/sway");
        sway.args(["--debug", "--config"])
            .arg(&config)
            .env("XDG_RUNTIME_DIR", Path::new(HERE).join("runtime"))
            .env("SWAYSOCK", &control)
            .env("WLR_BACKENDS", "headless,libinput")
            .env("WLR_HEADLESS_OUTPUTS", "1")
            .env("WLR_RENDERER", "pixman")
            .env("LIBSEAT_BACKEND", "noop")
            .env("HOME", "/root")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        std::os::unix::process::CommandExt::process_group(&mut sway, 0);
        let mut child = sway.spawn().expect("sway starts");
        let stderr = child.stderr.take().expect("sway's standard error");
        let (lines, heard) = channel();
        std::thread::spawn(move || {
            use std::io::BufRead as _;
            let mut log = File::create(Path::new(HERE).join("sway.log")).ok();
            for line in std::io::BufReader::new(stderr)
                .lines()
                .map_while(Result::ok)
            {
                if let Some(log) = log.as_mut() {
                    let _ = writeln!(log, "{line}");
                }
                let _ = lines.send(line);
            }
        });
        let mut wayland = None;
        let deadline = std::time::Instant::now() + Timeout::Start.duration();
        while wayland.is_none() {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let Ok(line) = heard.recv_timeout(left) else {
                break;
            };
            if let Some((_, display)) = line.split_once("Running compositor on wayland display '") {
                wayland = display.split('\'').next().map(str::to_owned);
            }
        }
        std::thread::spawn(move || while heard.recv().is_ok() {});
        let wayland = wayland.unwrap_or_else(|| {
            panic!(
                "sway said nothing of its display: {}",
                std::fs::read_to_string(Path::new(HERE).join("sway.log")).unwrap_or_default()
            )
        });
        said(&format!("sway runs on {wayland}"));
        Self {
            child,
            wayland,
            control,
        }
    }
}

impl Drop for Sway {
    fn drop(&mut self) {
        ended_with_its_group(&mut self.child);
    }
}

/// A peer running the capture, and the line to it.
struct Session {
    /// The line to the capture.
    socket: UnixStream,
    /// Each read the capture handed on: the time it ended, its bytes.
    reads: Receiver<(u64, Vec<u8>)>,
    /// What was started for the peer.
    child: Child,
    /// Whether the capture's line ended: its peer is gone.
    gone: bool,
}

/// The capture's connection to `listener`, which waits for none, accepted
/// by atomos-serving's one paused accept (decision 0381) within
/// [`Timeout::Start`]: none where none came.
fn connected(listener: UnixListener) -> Result<Option<UnixStream>, Error> {
    let looped = |error: atomos_event_loop::Error| Error::Unreached {
        what: "the capture's connection",
        source: std::io::Error::other(error),
    };
    let mut event_loop = EventLoop::<Option<UnixStream>>::new().map_err(looped)?;
    event_loop
        .handle()
        .insert_source(
            Accepting::new(listener, "the capture's socket"),
            |accepted, taken: &mut Option<UnixStream>| {
                if let Accepted::Connection(stream) = accepted {
                    *taken = Some(stream);
                }
            },
        )
        .map_err(looped)?;
    let deadline = Instant::now() + Timeout::Start.duration();
    let mut taken = None;
    while taken.is_none() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        event_loop
            .dispatch(Some(left), &mut taken)
            .map_err(looped)?;
    }
    Ok(taken)
}

impl Session {
    /// `peer` started, running the capture of the test `test`, named
    /// `name`, once it greeted.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    fn started(name: &str, test: &str, peer: &Peer) -> Result<Self, Error> {
        let path = Path::new(HERE).join(format!("{name}.sock"));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)
            .and_then(|listener| listener.set_nonblocking(true).map(|()| listener))
            .map_err(|source| Error::Unreached {
                what: "the capture's socket",
                source,
            })?;
        let program = std::env::current_exe().map_err(|source| Error::Unreached {
            what: "this program's path",
            source,
        })?;
        let capture: Vec<String> = vec![
            program.display().to_string(),
            "--exact".to_owned(),
            test.to_owned(),
            "--ignored".to_owned(),
            "--nocapture".to_owned(),
            "--test-threads=1".to_owned(),
        ];
        let mut child = started_peer(peer, &capture, &path, test)?;
        let Some(mut socket) = connected(listener)? else {
            ended_with_its_group(&mut child);
            return Err(Error::Unheard {
                what: "connect",
                within: Timeout::Start.duration(),
            });
        };
        // The greeting waited for by poll with its deadline, then read whole:
        // the capture writes it in one frame.
        let mut greeted = [PollFd::new(&socket, PollFlags::IN)];
        let bound = atomos_syscall::time::Timespec::from(Timeout::Start.duration());
        let heard = atomos_syscall::event::poll(&mut greeted, Some(&bound)).map_err(|source| {
            Error::Unwaited {
                what: "the capture's greeting",
                source,
            }
        })?;
        if heard == 0 {
            ended_with_its_group(&mut child);
            return Err(Error::Unheard {
                what: "greet",
                within: Timeout::Start.duration(),
            });
        }
        match unframed(&mut socket) {
            Ok(Some(greeting)) if greeting == b"ready" => {}
            other => {
                ended_with_its_group(&mut child);
                return Err(Error::Misgreeted(other.ok().flatten()));
            }
        }
        let mut reading = socket.try_clone().map_err(|source| Error::Unreached {
            what: "the capture's connection",
            source,
        })?;
        let (handed, reads) = channel();
        std::thread::spawn(move || {
            while let Ok(Some(frame)) = unframed(&mut reading) {
                let Some((time, bytes)) = frame.split_first_chunk::<8>() else {
                    break;
                };
                if handed
                    .send((u64::from_le_bytes(*time), bytes.to_vec()))
                    .is_err()
                {
                    break;
                }
            }
        });
        Ok(Self {
            socket,
            reads,
            child,
            gone: false,
        })
    }

    /// `query` written, then [`STATUS`]: the reads that came before its
    /// answer.
    fn asked(&mut self, query: &[u8]) -> Result<Vec<Read>, Error> {
        let start = now();
        let mut written = query.to_vec();
        written.extend_from_slice(STATUS);
        framed(&mut self.socket, &written).map_err(|source| Error::Unreached {
            what: "the capture's connection",
            source,
        })?;
        self.awaited(start, STATUS_ANSWER)
    }

    /// The reads from `start` until what came ends with `end`, which is
    /// taken off them; each read's time from the one before it.
    fn awaited(&mut self, start: u64, end: &[u8]) -> Result<Vec<Read>, Error> {
        let mut came: Vec<(u64, Vec<u8>)> = Vec::new();
        loop {
            let whole: Vec<u8> = came.iter().flat_map(|(_, bytes)| bytes.clone()).collect();
            if whole.ends_with(end) {
                break;
            }
            match self.reads.recv_timeout(Timeout::Answer.duration()) {
                Ok(read) => came.push(read),
                Err(RecvTimeoutError::Disconnected) => {
                    self.gone = true;
                    return Err(Error::Gone {
                        awaited: atomos_hexadecimal::encode(end),
                        came: atomos_hexadecimal::encode(whole),
                    });
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err(Error::Unanswered {
                        awaited: atomos_hexadecimal::encode(end),
                        within: Timeout::Answer.duration(),
                        came: atomos_hexadecimal::encode(whole),
                    });
                }
            }
        }
        let mut left = end.len();
        while left > 0 {
            let Some((_, last)) = came.last_mut() else {
                break;
            };
            let taken = left.min(last.len());
            last.truncate(last.len() - taken);
            left -= taken;
            if last.is_empty() {
                came.pop();
            }
        }
        let mut before = start;
        Ok(came
            .into_iter()
            .map(|(time, bytes)| {
                let after = Duration::from_nanos(time.saturating_sub(before));
                before = time;
                Read { bytes, after }
            })
            .collect())
    }

    /// Whatever the peer opened for itself closed -- Escape typed, and on
    /// the console its first terminal made the one shown again -- and
    /// everything up to a sentinel's `z` read and let go.
    fn drained(&mut self, devices: &Devices, peer: &Peer) -> Result<(), Error> {
        if matches!(peer.parts().0, Peer::Console) {
            let _ = command("/usr/bin/chvt").arg("1").status();
        }
        devices.typed(KEY_ESCAPE, 0);
        let start = now();
        devices.typed(SENTINEL, 0);
        self.awaited(start, b"z").map(drop)
    }

    /// The peer heard to hear the keyboard: a sentinel typed until its `z`
    /// comes, at most [`GIVEN_UP`] times -- a terminal emulator just
    /// started may not have the keyboard's focus yet, and loses what is
    /// typed before it has.
    fn ready(&mut self, devices: &Devices) -> Result<(), Error> {
        let mut tries = 1;
        loop {
            let start = now();
            devices.typed(SENTINEL, 0);
            match self.awaited(start, b"z") {
                Ok(_) => return Ok(()),
                Err(Error::Unanswered { .. }) if tries < GIVEN_UP => tries += 1,
                Err(error) => return Err(error),
            }
        }
    }

    /// Whether the capture's line ended, its peer with it.
    fn gone(&self) -> bool {
        self.gone
    }

    /// The capture told to end, and the peer waited for: how it ended,
    /// where that could be learnt.
    fn ended(&mut self) -> Option<std::process::ExitStatus> {
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
        if !matches!(ended(&self.child, Timeout::Start), Ok(true)) {
            ended_with_its_group(&mut self.child);
        }
        self.child.wait().ok()
    }
}

/// `peer` started, running `capture`, which is told the socket `socket`
/// and the test `test`.
fn started_peer(
    peer: &Peer,
    capture: &[String],
    socket: &Path,
    test: &str,
) -> Result<Child, Error> {
    let (peer, surroundings) = peer.parts();
    // The serial line's capture is started by the relay, on the line.
    let part = if matches!(peer, Peer::Serial) {
        "relay"
    } else {
        "capture"
    };
    let role = [
        (ROLE, part.to_owned()),
        (SOCKET, socket.display().to_string()),
        (TEST, test.to_owned()),
    ];
    let mut words: Vec<String> = match peer {
        Peer::Console => Vec::new(),
        Peer::Foot | Peer::Serial => vec!["/usr/bin/foot".to_owned(), "--".to_owned()],
        Peer::Kitty => vec![
            "/usr/bin/kitty".to_owned(),
            "--config=NONE".to_owned(),
            "--override=clear_all_shortcuts=yes".to_owned(),
        ],
        Peer::Xterm => vec!["/usr/bin/xterm".to_owned(), "-e".to_owned()],
        Peer::Vte => vec![
            "/usr/bin/dbus-run-session".to_owned(),
            "--".to_owned(),
            "/usr/bin/gnome-terminal".to_owned(),
            "--wait".to_owned(),
            "--".to_owned(),
        ],
        Peer::Tmux => {
            // tmux asks its terminal for the focus and the mouse, and hands
            // them on to a program that asked for them, only where told.
            let config = Path::new(HERE).join("tmux.conf");
            std::fs::write(&config, "set -g focus-events on\nset -g mouse on\n").map_err(
                |source| Error::Unreached {
                    what: "tmux's configuration",
                    source,
                },
            )?;
            vec![
                "/usr/bin/foot".to_owned(),
                "--".to_owned(),
                "/usr/bin/tmux".to_owned(),
                "-L".to_owned(),
                "terminal-peers".to_owned(),
                "-f".to_owned(),
                config.display().to_string(),
                "new-session".to_owned(),
            ]
        }
        Peer::Ssh => ssh_words(&role)?,
        Peer::Drawn(..) => return Err(Error::Undrawn),
    };
    words.extend(capture.iter().cloned());
    if matches!(peer, Peer::Console) {
        return console_started(&words, &role);
    }
    let surroundings = surroundings.ok_or(Error::Undrawn)?;
    let mut started = orphanless(&words[0]);
    started.args(&words[1..]);
    drawn_on(&mut started, surroundings)
        .env("LIBGL_ALWAYS_SOFTWARE", "1")
        .env("GSK_RENDERER", "cairo")
        .env("GDK_BACKEND", "wayland")
        .env("NO_AT_BRIDGE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (name, value) in &role {
        started.env(name, value);
    }
    std::os::unix::process::CommandExt::process_group(&mut started, 0);
    started.spawn().map_err(|source| Error::Unstarted {
        program: words[0].clone(),
        source,
    })
}

/// The capture started on the first virtual terminal, made the one shown.
fn console_started(capture: &[String], role: &[(&str, String)]) -> Result<Child, Error> {
    let _ = command("/usr/bin/chvt").arg("1").status();
    let terminal = File::options()
        .read(true)
        .write(true)
        .open("/dev/tty1")
        .map_err(|source| Error::Unreached {
            what: "the first virtual terminal",
            source,
        })?;
    let written = terminal.try_clone().map_err(|source| Error::Unreached {
        what: "the first virtual terminal",
        source,
    })?;
    let mut started = orphanless(&capture[0]);
    started
        .args(&capture[1..])
        .stdin(terminal)
        .stdout(written)
        .stderr(Stdio::null());
    for (name, value) in role {
        started.env(name, value);
    }
    started.spawn().map_err(|source| Error::Unstarted {
        program: capture[0].clone(),
        source,
    })
}

/// The words that open an SSH session to the machine itself, as root by a
/// key made for it, its remote command the capture told `role`.
fn ssh_words(role: &[(&str, String)]) -> Result<Vec<String>, Error> {
    let key = Path::new(HERE).join("key");
    if !key.exists() {
        let made = command("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .map_err(|source| Error::Unstarted {
                program: "ssh-keygen".to_owned(),
                source,
            })?;
        if !made.success() {
            return Err(Error::Failed {
                program: "ssh-keygen".to_owned(),
                status: made,
            });
        }
        let keys = |source| Error::Unreached {
            what: "root's authorised keys",
            source,
        };
        let public = std::fs::read_to_string(key.with_extension("pub")).map_err(keys)?;
        std::fs::create_dir_all("/root/.ssh").map_err(keys)?;
        // The keys root has already, where it has any, and the new one
        // after them, written whole.
        let authorised = Path::new("/root/.ssh/authorized_keys");
        let mut written = match std::fs::read_to_string(authorised) {
            Ok(held) => held,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(keys(error)),
        };
        written.push_str(&public);
        std::fs::write(authorised, written).map_err(keys)?;
        // The image holds no host keys: cloud-init makes them on a first
        // boot, which this machine does not run.
        for (program, arguments) in [
            ("/usr/bin/ssh-keygen", &["-A"][..]),
            ("/usr/bin/systemctl", &["start", "ssh.service"][..]),
        ] {
            let ran = command(program)
                .args(arguments)
                .status()
                .map_err(|source| Error::Unstarted {
                    program: program.to_owned(),
                    source,
                })?;
            if !ran.success() {
                return Err(Error::Failed {
                    program: program.to_owned(),
                    status: ran,
                });
            }
        }
        // The machine's own host key, the one a session to it is to meet.
        let host =
            std::fs::read_to_string("/etc/ssh/ssh_host_ed25519_key.pub").map_err(|source| {
                Error::Unreached {
                    what: "the machine's host key",
                    source,
                }
            })?;
        std::fs::write(
            Path::new(HERE).join("known_hosts"),
            format!("127.0.0.1 {host}"),
        )
        .map_err(|source| Error::Unreached {
            what: "the machine's host key",
            source,
        })?;
    }
    let mut words: Vec<String> = [
        "/usr/bin/foot",
        "--",
        "/usr/bin/ssh",
        "-tt",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "LogLevel=ERROR",
        "-i",
    ]
    .map(str::to_owned)
    .to_vec();
    words.push(key.display().to_string());
    words.push("-o".to_owned());
    words.push(format!(
        "UserKnownHostsFile={}",
        Path::new(HERE).join("known_hosts").display()
    ));
    words.push("root@127.0.0.1".to_owned());
    words.push("/usr/bin/env".to_owned());
    words.push("LANG=C.UTF-8".to_owned());
    words.extend(role.iter().map(|(name, value)| format!("{name}={value}")));
    Ok(words)
}

/// Each of `packages` with the version installed, as dpkg's status file
/// lists it.
fn versions(packages: &[&str]) -> Vec<String> {
    let status = std::fs::read_to_string("/var/lib/dpkg/status").unwrap_or_default();
    packages
        .iter()
        .map(|package| {
            let version = status
                .split("\n\n")
                .find(|paragraph| {
                    paragraph
                        .lines()
                        .any(|line| line == format!("Package: {package}"))
                })
                .and_then(|paragraph| {
                    paragraph
                        .lines()
                        .find_map(|line| line.strip_prefix("Version: "))
                })
                .unwrap_or("not installed");
            format!("package: {package} {version}")
        })
        .collect()
}

/// The system's release and its kernel's.
fn system() -> Vec<String> {
    let release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let name = release
        .lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))
        .unwrap_or("unknown")
        .trim_matches('"')
        .to_owned();
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    vec![
        format!("system: {name}"),
        format!("kernel: Linux {}", kernel.trim()),
    ]
}

/// kitty's specification of its keyboard protocol, as its documentation's
/// package lays it.
fn documents() -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    // kitty-doc lays its pages out under kitty's directory of documents,
    // its own holding its copyright and changes alone.
    let mut directories = vec![
        PathBuf::from("/usr/share/doc/kitty-doc"),
        PathBuf::from("/usr/share/doc/kitty"),
    ];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory)
            .into_iter()
            .flatten()
            .flatten()
        {
            let path = entry.path();
            if path.is_dir() {
                directories.push(path);
            } else if path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("keyboard-protocol"))
                && let Ok(bytes) = std::fs::read(&path)
            {
                found.push((path.display().to_string(), bytes));
            }
        }
    }
    found
}

/// `recorded` as the recordings' disk holds it: [`MAGIC`], the length of
/// the rest, then each recording and each document, every text and every
/// read's bytes after their length.
pub(super) fn bundled(recorded: &Recorded) -> Vec<u8> {
    let mut body = Vec::new();
    let count = |body: &mut Vec<u8>, count: usize| {
        body.extend(u32::try_from(count).unwrap_or(u32::MAX).to_le_bytes());
    };
    let bytes = |body: &mut Vec<u8>, bytes: &[u8]| {
        body.extend(u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes());
        body.extend_from_slice(bytes);
    };
    count(&mut body, recorded.recordings.len());
    for recording in &recorded.recordings {
        bytes(&mut body, recording.peer.as_bytes());
        count(&mut body, recording.header.len());
        for line in &recording.header {
            bytes(&mut body, line.as_bytes());
        }
        count(&mut body, recording.rows.len());
        for row in &recording.rows {
            bytes(&mut body, row.mode.as_bytes());
            bytes(&mut body, row.input.as_bytes());
            count(&mut body, row.reads.len());
            for read in &row.reads {
                bytes(&mut body, &read.bytes);
                body.extend(
                    u64::try_from(read.after.as_nanos())
                        .unwrap_or(u64::MAX)
                        .to_le_bytes(),
                );
            }
        }
    }
    count(&mut body, recorded.documents.len());
    for (name, document) in &recorded.documents {
        bytes(&mut body, name.as_bytes());
        bytes(&mut body, document);
    }
    let mut bundle = MAGIC.to_vec();
    bundle.extend(u64::try_from(body.len()).unwrap_or(u64::MAX).to_le_bytes());
    bundle.extend(body);
    bundle
}

/// What [`bundled`] wrote at the start of `disk`.
///
/// # Errors
///
/// Where the disk does not begin with [`MAGIC`], or ends inside what it
/// says it holds.
pub(super) fn unbundled(disk: &[u8]) -> Result<Recorded, Error> {
    let rest = disk.strip_prefix(MAGIC).ok_or(Error::Unwritten)?;
    let mut taken = Taken { rest };
    let length = taken.number::<8>()?;
    let body = taken.slice(usize::try_from(length).unwrap_or(usize::MAX))?;
    let mut taken = Taken { rest: body };
    let mut recordings = Vec::new();
    for _ in 0..taken.number::<4>()? {
        let peer = taken.text()?;
        let header = (0..taken.number::<4>()?)
            .map(|_| taken.text())
            .collect::<Result<_, _>>()?;
        let mut rows = Vec::new();
        for _ in 0..taken.number::<4>()? {
            let mode = taken.text()?;
            let input = taken.text()?;
            let mut reads = Vec::new();
            for _ in 0..taken.number::<4>()? {
                let bytes = taken.bytes()?.to_vec();
                let after = Duration::from_nanos(taken.number::<8>()?);
                reads.push(Read { bytes, after });
            }
            rows.push(Row { mode, input, reads });
        }
        recordings.push(Recording { peer, header, rows });
    }
    let mut documents = Vec::new();
    for _ in 0..taken.number::<4>()? {
        let name = taken.text()?;
        documents.push((name, taken.bytes()?.to_vec()));
    }
    Ok(Recorded {
        recordings,
        documents,
    })
}

/// What is left of a bundle to read.
struct Taken<'b> {
    /// The bytes not read yet.
    rest: &'b [u8],
}

impl<'b> Taken<'b> {
    /// The next `length` bytes.
    fn slice(&mut self, length: usize) -> Result<&'b [u8], Error> {
        if self.rest.len() < length {
            return Err(Error::Short(length - self.rest.len()));
        }
        let (taken, rest) = self.rest.split_at(length);
        self.rest = rest;
        Ok(taken)
    }

    /// A little-endian number of `N` bytes, 4 or 8.
    fn number<const N: usize>(&mut self) -> Result<u64, Error> {
        let taken = self.slice(N)?;
        let mut wide = [0; 8];
        wide[..N].copy_from_slice(taken);
        Ok(u64::from_le_bytes(wide))
    }

    /// Bytes after their 32-bit length.
    fn bytes(&mut self) -> Result<&'b [u8], Error> {
        let length = self.number::<4>()?;
        self.slice(usize::try_from(length).unwrap_or(usize::MAX))
    }

    /// A text after its 32-bit length.
    fn text(&mut self) -> Result<String, Error> {
        String::from_utf8(self.bytes()?.to_vec())
            .map_err(|error| Error::NotText(error.utf8_error().valid_up_to()))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Error, bundled, unbundled};
    use crate::terminal_peers::{Read, Recorded, Recording, Row};

    #[test]
    fn a_bundle_reads_back_as_the_recordings_it_was_written_from() {
        let recorded = Recorded {
            recordings: vec![Recording {
                peer: "foot".to_owned(),
                header: vec!["peer: foot".to_owned()],
                rows: vec![Row {
                    mode: "normal".to_owned(),
                    input: "shift+control+f5".to_owned(),
                    reads: vec![
                        Read {
                            bytes: b"\x1b[15".to_vec(),
                            after: Duration::ZERO,
                        },
                        Read {
                            bytes: b";6~".to_vec(),
                            after: Duration::from_nanos(u64::from(u32::MAX)),
                        },
                    ],
                }],
            }],
            documents: vec![("keyboard-protocol.html".to_owned(), b"<html>".to_vec())],
        };
        let mut disk = bundled(&recorded);
        disk.resize(disk.len() + 512, 0);
        assert_eq!(unbundled(&disk).ok(), Some(recorded));
    }

    #[test]
    fn a_disk_the_recorder_never_wrote_is_said_to_hold_nothing() {
        assert!(matches!(unbundled(&[0; 64]), Err(Error::Unwritten)));
    }
}
