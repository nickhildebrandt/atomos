// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-compositor`: the atomos Desktop's compositor.
//!
//! `atomos-compositor` draws on the first DRM device's displays, in the
//! logind session it was started in, which opens the device
//! and the keyboards, mice and touchpads of its seat for it: it needs no
//! right of its own to any of them, and runs as the person whose session
//! it is. Every monitor connected to it is shown, side by side, the
//! built-in panel first, and a monitor plugged in or out is followed.
//! `--device PATH` names the DRM device; `--headless` draws on a
//! 1920x1080 framebuffer at 60 Hz instead, with no seat. A desktop's
//! compositor starts no program: the shell's components and the clipboard
//! history are units of their own, started with the session, and a client
//! is given a component's role by its unit (`shell::grant`). `--kiosk` makes it a
//! kiosk's (`kiosk`): it serves one client at a time on `wayland-0` -- the
//! program its own unit starts -- full screen on the primary monitor,
//! keeps no key but the chord `--administrator-key CHORD` names, and turns
//! every monitor off after `--blank-after SECONDS` without input where
//! that is given; both come before `--kiosk`. `--greeter` makes it the
//! login screen's: it serves the greeter alone -- the login screen's unit,
//! `atomos-greeter.service`, as its own user in that user's session slice
//! (`shell::grant`) --, closes every other connection before a byte of it
//! is read, keeps no key but the virtual terminals', serves no privileged
//! interface, and starts no program: its unit and the login screen's are
//! bound to each other, and the service manager ends either with the
//! other. The keyboard's layout is the
//! machine's, as `/etc/default/keyboard` says it. On a DRM device it takes the
//! screen through the handover frame (decision 0269) -- black, with the
//! firmware's logo where the firmware drew it, as `/sys/firmware/acpi/bgrt`
//! describes it -- and reveals its content once a client draws; asked to stop,
//! it conceals the content again before it ends. A switch of the virtual
//! terminal, the desktop's Ctrl+Alt+F1 to F12 and the kiosk's administrator's
//! chord alike, is asked of logind (decision 0293). It serves Wayland on the
//! first free `wayland-N` in its runtime directory, a kiosk on `wayland-0` --
//! the directory systemd makes for its unit and names in `$RUNTIME_DIRECTORY`
//! (`RuntimeDirectory=`), never the session's `XDG_RUNTIME_DIR`, which PAM
//! sets last of all to a directory its confinement hides -- and names it in
//! its entry `compositor-serving`, `serving wayland-N on ...` -- a kiosk's
//! `serving the kiosk on ..., at PATH`, a greeter's `serving wayland-N to
//! the greeter alone on ...` -- said once it is ready, when it also tells
//! systemd it is
//! (`READY=1`, where `NOTIFY_SOCKET` names where), and that it is alive
//! (`WATCHDOG=1`, every half of `WATCHDOG_USEC` while it works, where
//! systemd watches it), that it rests after half of that with nothing to do
//! and is watched again first as it wakes (`atomos_journal::notify::Watch`); it
//! stops cleanly on SIGTERM, SIGINT or SIGHUP, telling systemd it stops
//! (`STOPPING=1`) once its content is concealed -- as its session's display
//! server, the person's graphical session ended first (`ending`). Before it,
//! it says what a failure in one client's request
//! ends: that client alone, built to unwind as the `release-compositor`
//! profile builds it, or, as a warning, the whole compositor where it was
//! built to abort. No signal but those three does anything: what a test
//! asks is asked at the start by the first words of its command line, which
//! a test image's drop-in gives and the shipped unit never does --
//! `--check-every-frame` checks every frame drawn by its damage against it
//! drawn whole (`atomos_compositor::compose`), and `--count-keys` counts the
//! presses and releases of keys read and handed on, which a test that typed
//! reads (`atomos_compositor::session::KeysCounted`, roadmap M0.622) and
//! which no debug detail includes. Where its detail is debug as it starts --
//! systemd's `DEBUG_INVOCATION`, which the image's `diagnostics` block tells
//! its unit, read by atomos-journal's one gate (decision 0352) -- it says
//! each frame's record (`atomos_compositor::frame_record`), the diagnosis of
//! clients' ends and of each frame, and the attribution of its frames to
//! whom they are for (`atomos_compositor::attribution`). It serves its
//! privileged interfaces on the session's bus `--bus ADDRESS` names, where
//! it names one (`interfaces`), which comes after the screen; and once it serves and its
//! first frame is on every monitor, as its session's display server, a
//! desktop's starts on that bus the session's target `--session-target
//! UNIT` names, which comes after the bus (`starting`). `--state
//! DIRECTORY`, after them, names the person's state directory, where it
//! keeps each window's last layout and gives it back (`restoration`,
//! decision 0361); without it, the layouts are kept for the run alone. A
//! desktop's keeps whether its session is locked in its
//! unit's file descriptor store, and one that comes back after a crash
//! starts locked where the session was locked (`lock_record`); its program
//! is laid executable alone, so that the kernel starts it undumpable, and
//! it does not take back a record handed to it where the kernel did not.
//! Every entry it says is a message of its catalogue,
//! `atomos_journal::message::compositor` (decision 0256), said through
//! atomos-journal: by journald's native protocol where its standard error
//! is journald's stream, as `sd-daemon(3)` text elsewhere, the message's
//! name before it; Mesa may write its own lines on that standard error
//! before it.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs::File;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_compositor::console;
use atomos_compositor::drawing;
use atomos_compositor::ending;
use atomos_compositor::firmware_logo;
use atomos_compositor::frame_clock::FALLBACK_REFRESH_MILLIHERTZ;
use atomos_compositor::headless::Headless;
use atomos_compositor::input::composition::{self, ComposeTable};
use atomos_compositor::input::keyboard::{self, Keyboard};
use atomos_compositor::input::{capabilities, layout};
use atomos_compositor::interfaces;
use atomos_compositor::interfaces::callers::Callers;
use atomos_compositor::journal;
use atomos_compositor::kiosk::{self, KIOSK_SOCKET, Kiosk};
use atomos_compositor::kms::{self, Kms};
use atomos_compositor::lock_record::{self, Record};
use atomos_compositor::logind::{self, Logind};
use atomos_compositor::session::{self, Seat, Session, SessionLocations};
use atomos_compositor::starting;
use atomos_display_scale::Scale;
use atomos_event_loop::{LoopHandle, Signals};
use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::compositor::{
    COMPOSITOR_BUILT_TO_ABORT, COMPOSITOR_BUS_NOT_HERS, COMPOSITOR_CLIENT_CHARGING,
    COMPOSITOR_CLIENT_FAILURES_CONTAINED, COMPOSITOR_CONSOLE_SWITCHES_FILTERED,
    COMPOSITOR_DRAWING_DECIDED, COMPOSITOR_DRAWING_NOT_WRITTEN, COMPOSITOR_FAILED,
    COMPOSITOR_SERVING, COMPOSITOR_STARTS_LOCKED, COMPOSITOR_STARTS_UNLOCKED,
    COMPOSITOR_STATE_NOT_HERS, COMPOSITOR_SYSTEMD_NOT_TOLD, OUTPUT, OUTPUT_SIZE, SOCKET,
    STALLS_FROM, STEAL_FROM,
};
use atomos_journal::notify::{Systemd, last_words, last_words_on};
use atomos_journal::{record, say};
use atomos_kiosk_options::Chord;
use atomos_monotonic::Monotonic;
use atomos_wayland::clients::machine::{self, Machine};
use atomos_wayland::socket::ListeningSocketSource;

/// The screen the command line asked for.
#[derive(Debug, PartialEq, Eq)]
enum Screen {
    Headless,
    Device(PathBuf),
}

/// What the compositor is: a desktop's, whose shell's components connect
/// to it from their own units; a kiosk's; or a greeter's, whose one
/// client, the login screen, connects from its own unit.
#[derive(Debug, PartialEq, Eq)]
enum Profile {
    Desktop,
    Kiosk(Kiosk),
    Greeter,
}

impl Profile {
    /// What its screen, taken over, waits for: a client of its own -- a
    /// desktop's shell, a greeter's login screen; a kiosk's program is
    /// none --, and a top bar, a desktop's alone: the shell draws one, and
    /// a greeter's login screen never does, so a greeter that waited for
    /// one held its screen for the bar's whole deadline and said it late
    /// at every start (clarity-r69 N69-2, 2026-12-31).
    const fn awaits(&self) -> Awaits {
        Awaits {
            a_client: matches!(self, Self::Desktop | Self::Greeter),
            its_bar: matches!(self, Self::Desktop),
        }
    }
}

/// What a profile's screen, taken over, waits for ([`Profile::awaits`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Awaits {
    /// A client of its own, before the content is revealed.
    a_client: bool,
    /// A top bar, before an application's window is placed.
    its_bar: bool,
}

/// What the compositor was asked for: by its command line the screen, the
/// session's bus where it names one, and what the compositor is on the
/// screen; by systemd the runtime directory of its unit.
#[derive(Debug, PartialEq, Eq)]
struct Asked {
    /// What a test asked of it at its start ([`Tested`]).
    tested: Tested,
    screen: Screen,
    profile: Profile,
    /// Where it binds its socket and where the session's bus is, as its
    /// unit told it.
    locations: SessionLocations,
    /// The session's target it starts on the session's bus once it serves
    /// and its first frame is on every monitor, where the command line
    /// names one.
    session_target: Option<String>,
    /// The person's state directory the windows' layouts are kept in,
    /// `--state`; `None` where they are kept for the run alone.
    state: Option<PathBuf>,
}

/// What a test asks of the compositor at its start, by the first words of
/// its command line, never by a signal while it runs (the coordinator's
/// ruling of 2026-12-27, D-20261224-1421). A test image's drop-in of the
/// unit gives them; the shipped unit gives none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Tested {
    /// `--check-every-frame`: each frame drawn by its damage is checked
    /// against it drawn whole (`atomos_compositor::compose`).
    check: bool,
    /// `--count-keys`: the presses and releases of keys read from the
    /// seat's keyboards and handed to the client with the focus are
    /// counted and said, counts alone (`atomos_compositor::session`'s
    /// `keys_counted`, roadmap M0.622). A test's alone: no debug detail
    /// `DEBUG_INVOCATION` switches on includes it.
    keys: bool,
}

atomos_error::error! {
    /// Why the compositor did not start or stopped.
    #[derive(Debug)]
    enum Error {
        /// An argument it does not know.
        #[error(
            "unknown argument {0:?}; known: --check-every-frame, --count-keys, --headless, \
             --device PATH, --bus ADDRESS, --session-target UNIT, --state DIRECTORY, \
             --administrator-key CHORD, --blank-after SECONDS, --kiosk, --greeter, --drawing PATH"
        )]
        Unknown(String),
        /// `--device` without the path after it.
        #[error("--device needs the path of a DRM device")]
        NoDevicePath,
        /// `--bus` without the address after it.
        #[error("--bus needs the session bus's address, a D-Bus address such as unix:path=...")]
        NoBusAddress,
        /// `--session-target` without the unit after it.
        #[error("--session-target needs the session's target, a unit such as atomos-desktop.target")]
        NoSessionTarget,
        /// A session's target named to a kiosk's compositor.
        #[error("--session-target is a desktop's: a kiosk's program is started by its own unit")]
        KioskSessionTarget,
        /// A session's target named to a greeter's compositor.
        #[error(
            "--session-target is a desktop's: a greeter's session starts no person's session, the \
             compositor of the session the login opens does"
        )]
        GreeterSessionTarget,
        /// `--state` without the directory after it.
        #[error("--state needs the directory the windows' layouts are kept in")]
        NoStateDirectory,
        /// `--state` with a directory that is not absolute.
        #[error("--state needs an absolute path, not {0:?}")]
        RelativeStateDirectory(PathBuf),
        /// No runtime directory named.
        #[error(
            "no runtime directory: RUNTIME_DIRECTORY, which systemd sets to the directory of the \
             unit's RuntimeDirectory=, is unset"
        )]
        NoRuntimeDirectory,
        /// A runtime directory that is no absolute path.
        #[error("RUNTIME_DIRECTORY needs an absolute path, not {0:?}")]
        RelativeRuntimeDirectory(PathBuf),
        /// Several runtime directories, which systemd joins with `:` where a
        /// unit names more than one: the compositor binds in one alone.
        #[error(
            "RUNTIME_DIRECTORY names more than one directory, {0:?}, as systemd joins a unit's \
             RuntimeDirectory= entries with ':': the compositor's unit names one"
        )]
        JoinedRuntimeDirectories(PathBuf),
        /// `--administrator-key` without the chord after it.
        #[error("--administrator-key needs a chord, as in Ctrl+Alt+F12")]
        NoChord,
        /// `--administrator-key` with what is no chord.
        #[error(transparent)]
        Chord(#[from] atomos_kiosk_options::Malformed),
        /// `--blank-after` without the seconds after it.
        #[error("--blank-after needs a number of seconds")]
        NoSeconds,
        /// `--blank-after` with what is no number of seconds.
        #[error(transparent)]
        Seconds(#[from] kiosk::NoSeconds),
        /// An option of a kiosk's with no `--kiosk` after it.
        #[error("{0} is a kiosk's, and needs --kiosk after it")]
        NotKiosk(&'static str),
        /// An argument after the one asked.
        #[error("unexpected argument {0:?}")]
        Unexpected(String),
        /// The headless screen could not be made.
        #[error(transparent)]
        Headless(session::Error),
        /// The DRM device could not be set up.
        #[error(transparent)]
        Kms(#[from] kms::Error),
        /// No keymap could be compiled.
        #[error(transparent)]
        Keyboard(#[from] keyboard::Error),
        /// The session in logind could not be had.
        #[error(transparent)]
        Logind(#[from] logind::Error),
        /// The session failed.
        #[error(transparent)]
        Session(#[from] session::Error),
        /// The filter against switching the consoles was not put in place.
        #[error(transparent)]
        Console(#[from] console::Error),
        /// The process could not be made undumpable.
        #[error("the compositor could not be made undumpable")]
        Undumpable(#[source] atomos_syscall_process::Errno),
        /// The C library's allocator did not take the threshold of what it
        /// maps on its own.
        #[error(
            "the allocator did not take {} bytes as its threshold of what it maps alone", MAPPED_FROM
        )]
        Allocator(#[source] atomos_syscall_process::Errno),
        /// A desktop's lock's record could not be kept where its unit keeps
        /// one: the session is not served without it.
        #[error(transparent)]
        Unkept(#[from] lock_record::Unkept),
        /// The monotonic clock, which the headless screen's frames are timed
        /// by, did not read.
        #[error("the monotonic clock could not be read")]
        Clock(#[from] atomos_syscall_process::Errno),
        /// No socket could be bound.
        #[error("no Wayland socket could be bound")]
        Socket(#[source] atomos_wayland::socket::Unbound),
        /// A kiosk's socket could not be opened to its group.
        #[error("the kiosk's socket could not be opened to its group")]
        SocketMode(#[source] std::io::Error),
    }
}

fn main() -> ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    if let [option, path] = words.as_slice()
        && option == "--drawing"
    {
        return drawn_as_found(Path::new(path));
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Its last words, whether it served or not: they go by its
            // stream and keep its unit, though it ends at once (decision
            // 0256 §1).
            last_words(&mut Systemd::of_the_process(), || {
                say(
                    Priority::Error,
                    &COMPOSITOR_FAILED,
                    atomos_error::said(&error),
                );
            });
            ExitCode::FAILURE
        }
    }
}

/// `--drawing PATH`, `atomos-drawing.service`'s: what the machine draws
/// with, decided by [`drawing::decided`], said,
/// and written to `PATH` as the environment the session's drawing units
/// start with -- none for the GPU, [`drawing::SOFTWARE`] otherwise. Then
/// it tells systemd it is ready, and the session starts; the render node it
/// opened to decide is held until the compositor has the card
/// ([`drawing::until_opened`]), so that no close of its is the device's
/// last before then -- which would put the console's own picture on the
/// screen ([`drawing`]).
fn drawn_as_found(path: &Path) -> ExitCode {
    // Watched before anything is decided: the compositor starts once the
    // step is ready, and its open of the card is not missed.
    let watch = drawing::watched(Path::new(drawing::NODES));
    let uevents = kms::udev::open().ok();
    let found = drawing::decided(Path::new(drawing::CARD), drawing::AWAITED, uevents.as_ref());
    say(
        Priority::Info,
        &COMPOSITOR_DRAWING_DECIDED,
        found.drawing.said(),
    );
    if let Err(error) = drawing::write_environment(path, found.drawing.environment()) {
        // Named by what it is: a line of the session's journal names no
        // path (CONTRIBUTING §12d, C-JOURNAL-3).
        last_words(&mut Systemd::of_the_process(), || {
            say(
                Priority::Error,
                &COMPOSITOR_DRAWING_NOT_WRITTEN,
                format_args!(
                    "the drawing's environment could not be written: {}",
                    atomos_error::said(&error)
                ),
            );
        });
        return ExitCode::FAILURE;
    }
    told("READY=1", "ready");
    let (priority, message, line) = drawing::let_go(found, watch, Path::new(drawing::CARD));
    // It ends right after its last line, which goes by its stream and keeps
    // its unit (decision 0256 §1).
    last_words(&mut Systemd::of_the_process(), || {
        say(priority, message, line);
    });
    ExitCode::SUCCESS
}

/// What a failure in one client's request ends, as the build decides it:
/// built to unwind -- the `release-compositor` profile, and every test's
/// build -- the compositor catches it and ends that client alone
/// (`atomos_wayland::clients`); built to abort, as the workspace's
/// `release` profile is, the process ends with every client.
const ISOLATION: (Priority, &atomos_catalogue::Entry, &str) = if cfg!(panic = "unwind") {
    (
        Priority::Info,
        &COMPOSITOR_CLIENT_FAILURES_CONTAINED,
        "a failure in one client's request ends that client alone: built to unwind",
    )
} else {
    (
        Priority::Warning,
        &COMPOSITOR_BUILT_TO_ABORT,
        "a failure in one client's request ends the compositor: built to abort, not with the \
         release-compositor profile",
    )
};

/// Runs the compositor as it was asked, to its end.
fn run() -> Result<(), Error> {
    // Before anything else: whether the kernel started the compositor
    // undumpable -- its program not readable by its person -- so that what
    // systemd handed it at 3 was out of reach of the person's other
    // processes from the exec on (`lock_record::FromExec`).
    let from_exec = lock_record::FromExec::of(atomos_syscall::process::dumpable());
    // What was asked, read from the command line and nothing else: no
    // thread, no descriptor, no library.
    let asked = asked(
        std::env::args().skip(1),
        std::env::var_os("RUNTIME_DIRECTORY"),
    )?;
    // Then, on a device's screen -- the console's -- before any thread or
    // client (decision 0293, rule 2): no compositor there serves without
    // its filter. A headless screen has no console to guard.
    if let Screen::Device(_) = asked.screen {
        console::refuse_console_switches()?;
        say(
            Priority::Info,
            &COMPOSITOR_CONSOLE_SWITCHES_FILTERED,
            console::REFUSED,
        );
    }
    let (priority, message, line) = ISOLATION;
    say(priority, message, line);
    // Undumpable before the lock's record is made, whatever the program's
    // mode: no other process of the person's opens it anew through this
    // process's `/proc/<pid>/fd`, or changes its mode there, nor reads this
    // process's memory -- as the secret service keeps its own
    // (`lock_record`). That holds because PID 1 executes it in the
    // machine's user namespace: in one of the person's own she would hold
    // the capability the kernel asks of a tracer.
    atomos_syscall::process::set_dumpable(false).map_err(Error::Undumpable)?;
    // What a client's window took given back when it goes
    // (REQ-COMPOSITOR-10, desktop-quality ST-5): every allocation of a
    // window's size mapped on its own and unmapped when freed. The threshold
    // named, glibc no longer raises it to the size of each such block freed,
    // so a window's pixels -- 2.5 MiB for a window of 1082x602 -- are given
    // back whole when the window goes, never kept in the heap for a window
    // that never comes back: 24 MiB of the first windows' textures were
    // held for good. The program's own, so it holds however the compositor
    // is started, and no child inherits it. Its memory takes no transparent
    // huge pages without a call of its own: every image backs only memory a
    // program advises with them, and the compositor advises none (decision
    // 0443, REQ-COMPOSITOR-11).
    atomos_syscall::process::set_mapped_allocation_threshold(MAPPED_FROM)
        .map_err(Error::Allocator)?;
    // Then, before anything of the process's makes a descriptor: what
    // systemd kept for the compositor before this one, its lock's record --
    // in doubt where the kernel started it dumpable. The names read first:
    // the take removes them, a refused one too.
    let names = std::env::var("LISTEN_FDNAMES").ok();
    let mut inherited = atomos_journal::notify::inherited(
        atomos_syscall::io::take_inherited(&[]).map(|mut taken| taken.listening()),
        names.as_deref(),
    );
    // The processors' times, which its walls hide, opened for it by its
    // manager before they stood (`OpenFile=`, REQ-COMPOSITOR-24).
    let processors = inherited.as_mut().ok().and_then(machine::processors_handed);
    let handed = lock_record::handed(inherited, from_exec)?;
    // Whatever is served: a kiosk and a greeter keep no record, but what
    // they were handed and could not take is said all the same.
    if let Some((priority, message, line)) = handed.said() {
        say(priority, message, line);
    }
    let profile = asked.profile;
    // Before the screen is taken: a desktop's lock's record kept, or the
    // compositor ends with the screen and the seat as they are -- a record
    // that cannot be kept takes no screen at each restart only to let it go.
    let record = match &profile {
        Profile::Desktop => Some(Record::kept(
            std::env::var("NOTIFY_SOCKET").ok().as_deref(),
            std::env::var("FDSTORE").ok().as_deref(),
            handed,
        )?),
        Profile::Kiosk(_) | Profile::Greeter => None,
    };
    // Before the screen, whose driver starts threads of its own.
    let signals = session::signals()?;
    let serving = Serving {
        tested: asked.tested,
        signals,
        keyboard: machine_keyboard()?,
        profile,
        locations: asked.locations,
        session_target: asked.session_target,
        state: asked.state,
        firmware: None,
        record,
        processors,
    };
    match asked.screen {
        Screen::Headless => {
            let size = atomos_graphics::Size {
                width: 1920,
                height: 1080,
            };
            let screen = Headless::new(size, Scale::ONE, FALLBACK_REFRESH_MILLIHERTZ, Monotonic)
                .map_err(Error::Headless)?;
            let (priority, message, line) = screen.said();
            say(priority, message, &line);
            serve(screen, serving, None)
        }
        Screen::Device(path) => {
            // The card waited for where it is not there yet, or is still
            // the firmware's framebuffer, as the drawing unit waits for it
            // -- a kiosk's, which none precedes, among them --; what it
            // found is the renderer's to say, made on the card itself. The
            // compositor opens no node of the GPU before the card: the
            // first it holds is the one logind hands over.
            let uevents = kms::udev::open().ok();
            if let Some((priority, message, line)) =
                drawing::awaited(&path, drawing::AWAITED, uevents.as_ref())
            {
                say(priority, message, line);
            }
            // Told where it is not what the session's units were started
            // for (`atomos-drawing.service`) -- a desktop's, whose units
            // read that unit's file. A kiosk's units read none until the
            // kiosk is given the drawing unit too (roadmap M22.389): there
            // is nothing to compare with.
            let told = drawing::Told::of(
                matches!(serving.profile, Profile::Desktop),
                std::env::var(drawing::MESA_VARIABLE).ok().as_deref(),
            );
            let seat = Seat::new(Logind::connect(None)?)?;
            let (card, number) = seat.take_device(&path)?;
            // The screen was the firmware's, or another session's.
            let serving = Serving {
                firmware: Some(PathBuf::from(firmware_logo::DIRECTORY)),
                ..serving
            };
            serve(Kms::new(card, &path, number, told)?, serving, Some(seat))
        }
    }
}

/// The machine's keyboard, what was said of it said.
fn machine_keyboard() -> Result<Keyboard, Error> {
    let locale = composition::session_locale(|name| std::env::var(name).ok());
    let (keyboard, said) = Keyboard::machine(
        std::fs::read_to_string(layout::PATH),
        capabilities::of_devices(Path::new(capabilities::DEVICES)),
        ComposeTable::for_locale(Path::new(composition::LOCALE_DATA), &locale),
    )?;
    for (priority, message, line) in said {
        say(priority, message, line);
    }
    Ok(keyboard)
}

/// What every screen is served with, whichever the command line asked for.
struct Serving {
    /// What a test asked of it at its start.
    tested: Tested,
    /// SIGTERM, SIGINT and SIGHUP, and the signals it reads to do nothing
    /// with them (`session::signals`), blocked before the screen's driver
    /// starts its threads.
    signals: Signals,
    /// The machine's keyboard layout.
    keyboard: Keyboard,
    /// What the compositor is.
    profile: Profile,
    /// Its runtime directory, and the session's bus where the command line
    /// named one.
    locations: SessionLocations,
    /// The session's target it starts once it serves and its first frame is
    /// on every monitor, where the command line named one.
    session_target: Option<String>,
    /// Where the windows' layouts are kept, where the command line named it.
    state: Option<PathBuf>,
    /// The directory of the firmware's BGRT, for a screen the firmware or
    /// another session handed over: a DRM device's (decision 0269).
    firmware: Option<PathBuf>,
    /// A desktop's lock's record, kept.
    record: Option<Record>,
    /// The processors' times, `/proc/stat`, as its manager opened them for
    /// it, where it did.
    processors: Option<File>,
}

/// Switches on in `session` what a test asked at the compositor's start,
/// `tested`: the check of every frame, the keys counted.
fn asked_by_a_test<S: session::Screen + 'static>(session: &mut Session<S>, tested: Tested) {
    if tested.check {
        session.set_checking(true);
    }
    if tested.keys {
        session.count_keys();
    }
}

/// Serves Wayland on `screen`, its keys read by `serving`'s keyboard from
/// `seat`'s devices where it has one, as the desktop's -- its lock kept
/// across a restart --, as a kiosk's, or as a greeter's, and its
/// privileged interfaces served on `serving`'s bus where it names one and
/// it is the person's own -- a greeter's serves none --, until SIGTERM,
/// SIGINT or SIGHUP, then ended ([`ending`]); a desktop's session's target
/// started once it serves and its first frame is on every monitor
/// ([`starting`]), where it names one, locked or not; says that it serves
/// first, and the outputs it serves on -- what the screen found of its
/// monitors follows among the session's lines -- and tells systemd.
fn serve<S: session::Screen + 'static>(
    screen: S,
    serving: Serving,
    seat: Option<Seat>,
) -> Result<(), Error> {
    let Serving {
        tested,
        signals,
        keyboard,
        profile,
        locations,
        session_target,
        state,
        firmware,
        record: lock,
        processors,
    } = serving;
    // Each monitor as the entry that it serves says it, and its name and
    // size as that entry's fields.
    let (shown, outputs): (Vec<String>, Vec<(String, String)>) = screen
        .heads()
        .iter()
        .map(|head| {
            (
                format!(
                    "{}, {} at {}.{:03} Hz",
                    head.name,
                    head.size,
                    head.refresh_millihertz / 1000,
                    head.refresh_millihertz % 1000
                ),
                (head.name.clone(), head.size.to_string()),
            )
        })
        .unzip();
    let machine = Machine::of_this_process_handed(processors);
    let mut session = Session::on_machine(screen, keyboard, seat, machine)?;
    asked_by_a_test(&mut session, tested);
    // Each frame's record, the diagnosis and the attribution where the
    // compositor's detail is debug as it starts (decision 0352).
    if atomos_journal::detail::process() == atomos_journal::detail::Detail::Debug {
        session.set_debug_detail(true);
    }
    // Before any client is served and any frame drawn: a desktop that comes
    // back to a session left locked starts locked.
    if let Some(lock) = lock {
        keep_lock(&mut session, lock);
    }
    // Before any client: each window is given back its layout from its
    // first configure (decision 0361).
    if let Some(directory) = &state {
        keep_layouts(&mut session, directory);
    }
    // The shell's overview is a unit of the desktop's session: Super
    // pressed before it first connects awaits it too.
    if profile == Profile::Desktop {
        session.desktop_mut().await_overview_component();
    }
    let (priority, message, line) = session.serve_dmabuf();
    say(priority, message, line);
    // The screen is taken through the handover frame (decision 0269), which
    // waits for the shell or the greeter -- each started by its unit once
    // the compositor serves, and the frame's deadline holding where none
    // comes --; a kiosk, whose program is no shell, reveals the content
    // from the first frame.
    let Awaits { a_client, its_bar } = profile.awaits();
    session.take_screen_from(firmware.as_deref(), (a_client, its_bar), session.now_us()?);
    let (socket, serving) = bound(
        &mut session,
        &profile,
        &locations.runtime_directory,
        &shown.join("; "),
    )?;
    let socket_name = socket.name().to_owned();
    // The loop first: from here SIGTERM, SIGINT and SIGHUP are its own, and
    // stop the compositor cleanly, socket removed, however soon they come.
    let mut event_loop = session::event_loop(&mut session, signals)?;
    let listening = session::listen(&event_loop.handle(), socket)?;
    let bus = handed_bus(
        locations.bus.clone(),
        atomos_syscall::process::geteuid(),
        session_target.as_deref(),
    )
    .unwrap_or_else(|not_hers| {
        say(
            Priority::Error,
            &COMPOSITOR_BUS_NOT_HERS,
            atomos_error::said(&not_hers),
        );
        None
    });
    serve_interfaces(&event_loop.handle(), bus.clone(), &profile)?;
    observe_a_desktop(&event_loop.handle(), &mut session, &profile, &locations)?;
    say_charging(session.machine());
    // Said at once: what starts the compositor waits for this entry, or
    // for systemd to be told.
    say_serving(&serving, Some(&socket_name), &outputs);
    told("READY=1", "ready");
    // Once its first frame is on every monitor: the apps the session's
    // target starts connect to it, and take no processor from that frame.
    // Its end closes the start before it asks for the session's end.
    let start = starting::Interlock::new();
    // The person's manager is anchored by PID 1's answer on the system bus
    // at its fixed place, never where a variable of the environment says:
    // the session's start and its end ask her manager only as anchored so.
    let system = atomos_dbus::address::SYSTEM_BUS.to_owned();
    if let (Some(address), Some(target)) = (bus.clone(), session_target) {
        let asked = (address, system.clone(), target);
        starting::begin(&mut session, asked, start.clone(), record);
    }
    session::serve(
        &mut session,
        &mut event_loop,
        record,
        &mut atomos_journal::Process,
        &mut atomos_journal::notify::Systemd::of_the_process(),
    )?;
    // Asked to stop, its content concealed: systemd is told it stops, so
    // that the units bound to it -- the shell's parts -- are stopped now,
    // behind the handover frame, and not found ended later while it still
    // looked up; then the session ends.
    // What it says from now on goes by its stream, and keeps its unit
    // though it ends at once (decision 0256 §1).
    let socket = std::env::var("NOTIFY_SOCKET").ok();
    let unheard = |error: &std::io::Error| not_told("stopping", error);
    last_words_on(socket.as_deref(), unheard, || {
        ending::end(
            &mut session,
            &mut event_loop,
            listening,
            (bus.as_deref(), &system, &start),
            record,
            &mut atomos_journal::Process,
        )
    })?;
    Ok(())
}

/// What a client is charged of its processor time, and where what is left
/// out of it is read from -- the processors' steal from the `/proc/stat` its
/// manager handed it (REQ-COMPOSITOR-24), the control group's stalls --:
/// said once, as the compositor serves.
fn say_charging(machine: &Machine) {
    let steal = machine.steal_from().map(|path| path.display().to_string());
    let stalls = machine.stalls_from().map(|path| path.display().to_string());
    let charging: Vec<Field> = [(STEAL_FROM, &steal), (STALLS_FROM, &stalls)]
        .into_iter()
        .filter_map(|(name, path)| Some(Field::new(name, &Technical(path.as_deref()?))))
        .collect();
    record(
        &Entry::new(Priority::Info, &COMPOSITOR_CLIENT_CHARGING, &machine.said()).with(&charging),
    );
}

/// Says that the compositor serves, `serving` its words, with its socket,
/// where it has one, and each monitor of `outputs` -- its name and its size
/// -- in fields of their own, which a reader picks the entry by.
fn say_serving(serving: &str, socket: Option<&str>, outputs: &[(String, String)]) {
    let fields: Vec<Field> = socket
        .map(|name| Field::new(SOCKET, &Technical(name)))
        .into_iter()
        .chain(outputs.iter().flat_map(|(name, size)| {
            [
                Field::new(OUTPUT, &Technical(name)),
                Field::new(OUTPUT_SIZE, &Technical(size)),
            ]
        }))
        .collect();
    record(&Entry::new(Priority::Info, &COMPOSITOR_SERVING, serving).with(&fields));
}

/// A desktop's session (`profile`) told to the test agent, where the
/// machine's test fitting declares the road (D-20261227-1526-4): served in
/// its runtime directory of `locations`, in the loop of `handle`. No other
/// profile's session is observed.
fn observe_a_desktop<S: session::Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    session: &mut Session<S>,
    profile: &Profile,
    locations: &SessionLocations,
) -> Result<(), Error> {
    if *profile == Profile::Desktop {
        session::observe_where_declared(
            handle,
            session,
            Path::new("/"),
            &locations.runtime_directory,
        )?;
    }
    Ok(())
}

/// The windows' layouts kept in `directory`, the one the unit handed as the
/// person's own -- judged by the object, as the bus is (`handed_bus`): one
/// that is not hers is neither read nor written, and that is said.
fn keep_layouts<S: session::Screen + 'static>(session: &mut Session<S>, directory: &Path) {
    match atomos_syscall::fs::handed(
        directory,
        atomos_syscall::fs::FileType::Directory,
        atomos_syscall::process::geteuid(),
    ) {
        Ok(()) => session.keep_layouts_in(directory),
        Err(unfit) => say(
            Priority::Error,
            &COMPOSITOR_STATE_NOT_HERS,
            format_args!(
                "the state directory handed is not the person's own ({}), so no window's \
                 place is kept",
                atomos_error::said(&unfit)
            ),
        ),
    }
}

/// Keeps a desktop's lock's `record` in `session`, which starts locked
/// where the record says the session was left locked; says what was read
/// of the record, and how the session starts.
fn keep_lock<S: session::Screen + 'static>(session: &mut Session<S>, mut record: Record) {
    for (priority, message, line) in record.take_said() {
        say(priority, message, line);
    }
    let start = record.start();
    let (priority, message) = if start.is_locked() {
        (Priority::Notice, &COMPOSITOR_STARTS_LOCKED)
    } else {
        (Priority::Info, &COMPOSITOR_STARTS_UNLOCKED)
    };
    say(priority, message, start.said());
    session.keep_lock(record);
}

/// The socket `session` serves as `profile` says, in its unit's
/// `runtime_directory`, on the outputs `shown`, and the line that says it
/// serves: the first free `wayland-N` for a desktop's, and for a greeter's,
/// which serves the greeter alone on it ([`Session::set_greeter`]) --
/// each found there by the units of its clients; `wayland-0`, open to its
/// group, for a kiosk's, whose program finds the compositor at that name,
/// as its unit names it.
fn bound<S: session::Screen + 'static>(
    session: &mut Session<S>,
    profile: &Profile,
    runtime_directory: &Path,
    shown: &str,
) -> Result<(ListeningSocketSource, String), Error> {
    Ok(match profile {
        Profile::Desktop => {
            let socket =
                ListeningSocketSource::bind_free(runtime_directory).map_err(Error::Socket)?;
            let serving = format!("serving {} on {shown}", socket.name());
            (socket, serving)
        }
        Profile::Greeter => {
            session.set_greeter();
            let socket =
                ListeningSocketSource::bind_free(runtime_directory).map_err(Error::Socket)?;
            let serving = format!("serving {} to the greeter alone on {shown}", socket.name());
            (socket, serving)
        }
        Profile::Kiosk(kiosk) => {
            session.set_kiosk(*kiosk, session.now_us()?);
            let socket = ListeningSocketSource::bind(runtime_directory, KIOSK_SOCKET)
                .map_err(Error::Socket)?;
            let path = runtime_directory.join(KIOSK_SOCKET);
            // The program runs as an account of its own, in the
            // compositor's group: the socket is the group's to connect to,
            // which connect(2) asks write permission on it for. Everything
            // else the compositor makes stays its own.
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the kiosk's socket, just bound, gets its group mode"
            )]
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(KIOSK_SOCKET_MODE))
                .map_err(Error::SocketMode)?;
            let serving = format!("serving the kiosk on {shown}, at {}", path.display());
            (socket, serving)
        }
    })
}

/// What a greeter's compositor says of the privileged interfaces: it
/// serves none, whatever bus it is given -- nobody but its greeter is
/// answered.
const NO_INTERFACE_FOR_A_GREETER: &str =
    "the privileged interfaces are not served: a greeter's compositor answers its greeter alone";

/// Tells systemd `state`, where `NOTIFY_SOCKET` names where; says that it
/// could not be told the compositor is `what`, where it could not.
fn told(state: &str, what: &str) {
    let socket = std::env::var("NOTIFY_SOCKET").ok();
    if let Err(error) = atomos_journal::notify::notify(socket.as_deref(), state) {
        not_told(what, &error);
    }
}

/// That systemd could not be told the compositor is `what`, as `error`
/// says: the compositor serves on.
fn not_told(what: &str, error: &std::io::Error) {
    say(
        Priority::Warning,
        &COMPOSITOR_SYSTEMD_NOT_TOLD,
        format_args!(
            "systemd could not be told the compositor is {what}: {}",
            atomos_error::said(error)
        ),
    );
}

/// The session's bus at `address`, where the unit was handed the person's
/// own: the object bound at its path a socket, and `user`'s, the
/// compositor's own ([`atomos_syscall::fs::handed`]). systemd binds the bus
/// in as root from her runtime directory, where she may lay a link to a
/// socket that is not hers; once the unit's namespace is made the bind no
/// longer changes, and the connection reaches what was judged. An address
/// of no path -- an abstract socket, or one not read -- names nothing
/// bound, and is kept.
///
/// # Errors
///
/// [`NotHers`]: a bus that is not hers, which is not reached.
fn handed_bus(
    address: Option<String>,
    user: atomos_syscall::process::Uid,
    target: Option<&str>,
) -> Result<Option<String>, NotHers> {
    let path = address
        .as_deref()
        .and_then(|address| atomos_dbus::address::read(address).ok())
        .and_then(|addresses| {
            addresses.iter().find_map(|one| match one.place() {
                Ok(atomos_dbus::address::Place::Path(path)) => Some(path),
                Ok(atomos_dbus::address::Place::Abstract(_)) | Err(_) => None,
            })
        });
    let Some(path) = path else {
        return Ok(address);
    };
    atomos_syscall::fs::handed(&path, atomos_syscall::fs::FileType::Socket, user)
        .map(|()| address)
        .map_err(|unfit| NotHers {
            started: target.map_or_else(String::new, |target| {
                format!(", and does not start {target}: the graphical session does not start")
            }),
            path,
            unfit,
        })
}

atomos_error::error! {
    /// A bus the unit was handed that is not the person's own: said as an
    /// error, as the compositor then serves its privileged interfaces on no
    /// bus, and the session's target, where it was to start one, is not
    /// started -- so that the person's graphical session, and the session's
    /// infrastructure with it, is not.
    #[error(
        "the bus handed at {} is not the person's own socket, so the compositor serves its \
         privileged interfaces on no bus{started}",
        path.display()
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct NotHers {
        /// Where it was bound.
        path: PathBuf,
        /// What is not started on it, said after the interfaces: nothing where
        /// no session's target was to be.
        started: String,
        /// Why it is not hers.
        #[source]
        unfit: atomos_syscall::fs::Unfit,
    }
}

/// Serves the privileged interfaces on the session's bus at `address`, in
/// the loop of `handle`, once a thread of their own opened them. A
/// greeter's compositor (`profile`) serves nobody but its greeter: no
/// interface either. Without a bus -- a headless run outside a session --
/// the compositor runs without them. Either way it says so.
fn serve_interfaces<S: session::Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    address: Option<String>,
    profile: &Profile,
) -> Result<(), Error> {
    if *profile == Profile::Greeter {
        record(&journal::interfaces_not_served(
            Priority::Info,
            NO_INTERFACE_FOR_A_GREETER,
        ));
        return Ok(());
    }
    let Some(address) = address else {
        record(&journal::interfaces_not_served(
            Priority::Notice,
            "no session bus (--bus): the privileged interfaces are not served",
        ));
        return Ok(());
    };
    // The anchoring of the person's manager, which judges every caller,
    // asks PID 1 on the system bus at its fixed place, never where a
    // variable of the environment says.
    let system = atomos_dbus::address::SYSTEM_BUS.to_owned();
    interfaces::start(handle, (address, system), Callers::machine(), record)?;
    Ok(())
}

/// The mode of a kiosk's socket: the compositor's, and its group's -- the
/// program's -- to connect to; nobody else's.
const KIOSK_SOCKET_MODE: u32 = 0o660;

/// The size in bytes from which the C library's allocator maps an
/// allocation on its own, fixed: its own first threshold, 128 KiB, below
/// the texture of any but the smallest window.
const MAPPED_FROM: u32 = 128 * 1024;

/// An option a kiosk takes before `--kiosk`, each once. Each knows its
/// word: neither hangs on an order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Preceding {
    /// `--administrator-key CHORD`.
    AdministratorKey,
    /// `--blank-after SECONDS`.
    BlankAfter,
}

impl Preceding {
    /// Every one.
    const ALL: [Self; 2] = [Self::AdministratorKey, Self::BlankAfter];

    /// Its word on the command line.
    const fn word(self) -> &'static str {
        match self {
            Self::AdministratorKey => "--administrator-key",
            Self::BlankAfter => "--blank-after",
        }
    }

    /// The one whose word `argument` is.
    fn named(argument: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|option| option.word() == argument)
    }
}

/// The state directory `--state` names next among `arguments`, if it
/// does: an absolute path.
fn state_asked(
    arguments: &mut std::iter::Peekable<impl Iterator<Item = String>>,
) -> Result<Option<PathBuf>, Error> {
    if arguments
        .next_if(|argument| argument == "--state")
        .is_none()
    {
        return Ok(None);
    }
    let directory = PathBuf::from(arguments.next().ok_or(Error::NoStateDirectory)?);
    if !directory.is_absolute() {
        return Err(Error::RelativeStateDirectory(directory));
    }
    Ok(Some(directory))
}

/// What the compositor was asked: by the command line's `arguments`, the
/// screen first, where they name one; then the session's bus, where they
/// name one, and the session's target after it, where they name one -- a
/// desktop's alone; then the state directory, where they name one; then a
/// kiosk's options, each once, where they name them; then the kiosk or
/// the greeter, where they name one; by systemd, the unit's `runtime`
/// directory (`$RUNTIME_DIRECTORY`), which it needs.
fn asked(
    arguments: impl Iterator<Item = String>,
    runtime: Option<OsString>,
) -> Result<Asked, Error> {
    let mut arguments = arguments.peekable();
    // A test's asks first, each once and in this order.
    let tested = Tested {
        check: arguments
            .next_if(|argument| argument == "--check-every-frame")
            .is_some(),
        keys: arguments
            .next_if(|argument| argument == "--count-keys")
            .is_some(),
    };
    let screen = if arguments
        .next_if(|argument| argument == "--headless")
        .is_some()
    {
        Screen::Headless
    } else if arguments
        .next_if(|argument| argument == "--device")
        .is_some()
    {
        Screen::Device(PathBuf::from(arguments.next().ok_or(Error::NoDevicePath)?))
    } else {
        Screen::Device(PathBuf::from("/dev/dri/card0"))
    };
    let bus = if arguments.next_if(|argument| argument == "--bus").is_some() {
        Some(arguments.next().ok_or(Error::NoBusAddress)?)
    } else {
        None
    };
    // Started on the session's bus: named after it alone.
    let session_target = if bus.is_some()
        && arguments
            .next_if(|argument| argument == "--session-target")
            .is_some()
    {
        Some(arguments.next().ok_or(Error::NoSessionTarget)?)
    } else {
        None
    };
    let state = state_asked(&mut arguments)?;
    let mut kiosk = Kiosk::default();
    let mut options = Vec::new();
    while let Some(option) = arguments
        .peek()
        .and_then(|argument| Preceding::named(argument))
        .filter(|option| !options.contains(option))
    {
        arguments.next();
        match option {
            Preceding::AdministratorKey => {
                let chord = arguments.next().ok_or(Error::NoChord)?;
                kiosk.administrator_key = Some(Chord::read(&chord)?);
            }
            Preceding::BlankAfter => {
                let seconds = arguments.next().ok_or(Error::NoSeconds)?;
                kiosk.blank_after_us = Some(kiosk::blank_after_us(&seconds)?);
            }
        }
        options.push(option);
    }
    let profile = match arguments.next().as_deref() {
        None => Profile::Desktop,
        Some("--kiosk") => Profile::Kiosk(kiosk),
        Some("--greeter") => Profile::Greeter,
        Some(other) => return Err(unread(other)),
    };
    // Each option read is a kiosk's.
    if let Some(option) = options
        .first()
        .filter(|_| !matches!(profile, Profile::Kiosk(_)))
    {
        return Err(Error::NotKiosk(option.word()));
    }
    // A person's session is started by a desktop's compositor alone.
    match (&profile, &session_target) {
        (Profile::Kiosk(_), Some(_)) => return Err(Error::KioskSessionTarget),
        (Profile::Greeter, Some(_)) => return Err(Error::GreeterSessionTarget),
        (Profile::Desktop, _) | (_, None) => {}
    }
    if let Some(extra) = arguments.next() {
        return Err(unread(&extra));
    }
    Ok(Asked {
        tested,
        screen,
        profile,
        locations: SessionLocations {
            runtime_directory: runtime_directory(runtime)?,
            bus,
        },
        session_target,
        state,
    })
}

/// The runtime directory systemd named, `runtime`: an absolute path, or
/// none.
fn runtime_directory(runtime: Option<OsString>) -> Result<PathBuf, Error> {
    let runtime = PathBuf::from(runtime.ok_or(Error::NoRuntimeDirectory)?);
    if runtime.as_os_str().as_encoded_bytes().contains(&b':') {
        Err(Error::JoinedRuntimeDirectories(runtime))
    } else if runtime.is_absolute() {
        Ok(runtime)
    } else {
        Err(Error::RelativeRuntimeDirectory(runtime))
    }
}

/// Why `argument` was not read where it stands: an option the compositor
/// knows, or a word, out of its place; or an option it does not know.
fn unread(argument: &str) -> Error {
    let known = [
        "--check-every-frame",
        "--count-keys",
        "--headless",
        "--device",
        "--bus",
        "--session-target",
        "--state",
        "--kiosk",
        "--greeter",
    ];
    if argument.starts_with("--")
        && !known.contains(&argument)
        && Preceding::named(argument).is_none()
    {
        Error::Unknown(argument.to_owned())
    } else {
        Error::Unexpected(argument.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_compositor::kiosk::Kiosk;
    use atomos_compositor::session::SessionLocations;
    use atomos_kiosk_options::Chord;

    use super::{Asked, Awaits, Error, Preceding, Profile, Screen, Tested, asked, handed_bus};

    /// The runtime directory the tests' systemd names.
    const RUNTIME: &str = "/run/atomos-desktop";

    fn read(arguments: &[&str]) -> Result<Asked, Error> {
        asked(
            arguments.iter().map(|argument| (*argument).to_owned()),
            Some(RUNTIME.into()),
        )
    }

    /// The locations of a session in [`RUNTIME`], with `bus`.
    fn located(bus: Option<&str>) -> SessionLocations {
        SessionLocations {
            runtime_directory: PathBuf::from(RUNTIME),
            bus: bus.map(str::to_owned),
        }
    }

    fn refused(arguments: &[&str]) -> String {
        read(arguments).err().map_or_else(
            || panic!("{arguments:?} was read"),
            |error| error.to_string(),
        )
    }

    /// Verifies: the coordinator's ruling of 2026-12-27 (no signal turns
    /// work on), roadmap M0.622 (the keys counted on a test's word).
    /// Technique: decision table. Oracle: the ruling -- a test's asks come
    /// first, each once and in their order, and only there.
    #[test]
    fn a_test_asks_the_check_and_the_keys_counted_by_the_first_words_alone() {
        let tested = |arguments: &[&str]| read(arguments).ok().map(|asked| asked.tested);
        assert_eq!(tested(&["--headless"]), Some(Tested::default()));
        assert_eq!(
            tested(&["--check-every-frame", "--count-keys", "--headless"]),
            Some(Tested {
                check: true,
                keys: true
            })
        );
        assert_eq!(
            tested(&["--count-keys", "--headless"]),
            Some(Tested {
                check: false,
                keys: true
            })
        );
        assert!(read(&["--count-keys", "--check-every-frame"]).is_err());
        assert!(read(&["--headless", "--check-every-frame"]).is_err());
        assert!(read(&["--headless", "--count-keys"]).is_err());
        assert!(read(&["--check-every-frame", "--check-every-frame"]).is_err());
    }

    fn desktop(screen: Screen) -> Asked {
        Asked {
            tested: Tested::default(),
            screen,
            profile: Profile::Desktop,
            locations: located(None),
            session_target: None,
            state: None,
        }
    }

    #[test]
    fn no_argument_draws_on_the_first_drm_device() {
        let card = Screen::Device(PathBuf::from("/dev/dri/card0"));
        assert_eq!(read(&[]).ok(), Some(desktop(card)));
        assert_eq!(read(&["--headless"]).ok(), Some(desktop(Screen::Headless)));
    }

    #[test]
    fn the_session_s_bus_follows_the_screen_beside_whatever_the_command_line_asks() {
        let bus = "unix:path=/run/atomos-desktop/bus";
        for (arguments, screen, profile) in [
            (
                &["--bus", bus][..],
                Screen::Device(PathBuf::from("/dev/dri/card0")),
                Profile::Desktop,
            ),
            (
                &["--headless", "--bus", bus][..],
                Screen::Headless,
                Profile::Desktop,
            ),
            (
                &["--headless", "--bus", bus, "--kiosk"][..],
                Screen::Headless,
                Profile::Kiosk(Kiosk::default()),
            ),
        ] {
            assert_eq!(
                read(arguments).ok(),
                Some(Asked {
                    tested: Tested::default(),
                    screen,
                    profile,
                    locations: located(Some(bus)),
                    session_target: None,
                    state: None,
                }),
                "{arguments:?}"
            );
        }
        for (arguments, said) in [
            (
                &["--bus"][..],
                "--bus needs the session bus's address, a D-Bus address such as unix:path=...",
            ),
            (
                &["--bus", bus, "--headless"][..],
                "unexpected argument \"--headless\"",
            ),
            (
                &["--headless", "--bus", bus, "--bus", bus][..],
                "unexpected argument \"--bus\"",
            ),
        ] {
            assert_eq!(refused(arguments), said, "{arguments:?}");
        }
    }

    #[test]
    fn the_session_s_target_follows_the_session_s_bus_on_a_desktop() {
        let bus = "unix:path=/run/atomos-desktop/bus";
        let target = "atomos-desktop.target";
        assert_eq!(
            read(&["--bus", bus, "--session-target", target]).ok(),
            Some(Asked {
                tested: Tested::default(),
                screen: Screen::Device(PathBuf::from("/dev/dri/card0")),
                profile: Profile::Desktop,
                locations: located(Some(bus)),
                session_target: Some(target.to_owned()),
                state: None,
            })
        );
        for (arguments, said) in [
            (
                &["--bus", bus, "--session-target"][..],
                "--session-target needs the session's target, a unit such as \
                 atomos-desktop.target",
            ),
            // Started on the session's bus: never without one.
            (
                &["--session-target", target][..],
                "unexpected argument \"--session-target\"",
            ),
            (
                &["--bus", bus, "--session-target", target, "--kiosk"][..],
                "--session-target is a desktop's: a kiosk's program is started by its own unit",
            ),
            (
                &["--bus", bus, "--session-target", target, "--greeter"][..],
                "--session-target is a desktop's: a greeter's session starts no person's session, \
                 the compositor of the session the login opens does",
            ),
        ] {
            assert_eq!(refused(arguments), said, "{arguments:?}");
        }
    }

    #[test]
    fn the_runtime_directory_is_the_one_systemd_names_for_the_unit() {
        // Systemd's for the unit, whatever else the command line asks.
        for runtime in ["/run/atomos-desktop", "/run/atomos-kiosk"] {
            assert_eq!(
                asked(
                    ["--headless".to_owned(), "--kiosk".to_owned()].into_iter(),
                    Some(runtime.into())
                )
                .ok()
                .map(|asked| asked.locations.runtime_directory),
                Some(PathBuf::from(runtime))
            );
        }
        // Read after the command line, whose errors come first.
        for (runtime, said) in [
            (
                None,
                "no runtime directory: RUNTIME_DIRECTORY, which systemd sets to the directory of \
                 the unit's RuntimeDirectory=, is unset",
            ),
            (
                Some("run/atomos-desktop"),
                "RUNTIME_DIRECTORY needs an absolute path, not \"run/atomos-desktop\"",
            ),
            // Two RuntimeDirectory= entries, as systemd joins them.
            (
                Some("/run/atomos-desktop:/run/atomos-shader-cache"),
                "RUNTIME_DIRECTORY names more than one directory, \
                 \"/run/atomos-desktop:/run/atomos-shader-cache\", as systemd joins a unit's \
                 RuntimeDirectory= entries with ':': the compositor's unit names one",
            ),
        ] {
            let error = asked(
                ["--headless".to_owned()].into_iter(),
                runtime.map(Into::into),
            )
            .err()
            .map(|error| error.to_string());
            assert_eq!(error.as_deref(), Some(said), "{runtime:?}");
        }
        assert_eq!(
            asked(["--device".to_owned()].into_iter(), None)
                .err()
                .map(|error| error.to_string())
                .as_deref(),
            Some("--device needs the path of a DRM device")
        );
    }

    #[test]
    fn a_desktop_s_device_is_the_one_named_and_nothing_follows_it() {
        assert_eq!(
            read(&["--device", "/dev/dri/card1"]).ok(),
            Some(desktop(Screen::Device(PathBuf::from("/dev/dri/card1"))))
        );
        for (arguments, said) in [
            (&["--device"][..], "--device needs the path of a DRM device"),
            (
                &["--headless", "--headless"][..],
                "unexpected argument \"--headless\"",
            ),
            (
                &["--headless", "--kiosk", "more"][..],
                "unexpected argument \"more\"",
            ),
            (&["--headless", "word"][..], "unexpected argument \"word\""),
            (
                &["--window"][..],
                "unknown argument \"--window\"; known: --check-every-frame, --count-keys, \
                 --headless, --device PATH, --bus ADDRESS, --session-target UNIT, \
                 --state DIRECTORY, --administrator-key CHORD, --blank-after SECONDS, \
                 --kiosk, --greeter, --drawing PATH",
            ),
        ] {
            assert_eq!(refused(arguments), said, "{arguments:?}");
        }
    }

    #[test]
    fn the_state_directory_follows_the_bus_and_its_target_and_is_absolute() {
        let bus = "unix:path=/run/atomos-desktop/bus";
        assert_eq!(
            read(&[
                "--headless",
                "--bus",
                bus,
                "--state",
                "/run/atomos-desktop/state"
            ])
            .ok(),
            Some(Asked {
                tested: Tested::default(),
                screen: Screen::Headless,
                profile: Profile::Desktop,
                locations: located(Some(bus)),
                session_target: None,
                state: Some(PathBuf::from("/run/atomos-desktop/state")),
            })
        );
        assert_eq!(
            read(&[
                "--bus",
                bus,
                "--session-target",
                "atomos-desktop.target",
                "--state",
                "/srv/state"
            ])
            .ok()
            .and_then(|asked| asked.state),
            Some(PathBuf::from("/srv/state"))
        );
        for (arguments, said) in [
            (
                &["--state"][..],
                "--state needs the directory the windows' layouts are kept in",
            ),
            (
                &["--state", "state"][..],
                "--state needs an absolute path, not \"state\"",
            ),
            (
                &["--state", "/srv/state", "--bus", bus][..],
                "unexpected argument \"--bus\"",
            ),
        ] {
            assert_eq!(refused(arguments), said, "{arguments:?}");
        }
    }

    #[test]
    fn a_kiosk_comes_last_with_its_options_before_it() {
        assert_eq!(
            read(&[
                "--headless",
                "--blank-after",
                "600",
                "--administrator-key",
                "Ctrl+Alt+F12",
                "--kiosk"
            ])
            .ok(),
            Some(Asked {
                tested: Tested::default(),
                screen: Screen::Headless,
                profile: Profile::Kiosk(Kiosk {
                    administrator_key: Chord::read("Ctrl+Alt+F12").ok(),
                    blank_after_us: Some(600_000_000),
                }),
                locations: located(None),
                session_target: None,
                state: None,
            })
        );
        // Without a screen named, and without the kiosk's options.
        assert_eq!(
            read(&["--kiosk"]).ok(),
            Some(Asked {
                tested: Tested::default(),
                screen: Screen::Device(PathBuf::from("/dev/dri/card0")),
                profile: Profile::Kiosk(Kiosk::default()),
                locations: located(None),
                session_target: None,
                state: None,
            })
        );
    }

    #[test]
    fn a_kiosk_s_options_are_read_once_each_and_only_for_a_kiosk() {
        for (arguments, said) in [
            (
                &["--kiosk", "/usr/bin/foot"][..],
                "unexpected argument \"/usr/bin/foot\"",
            ),
            (
                &["--kiosk", "--headless"][..],
                "unexpected argument \"--headless\"",
            ),
            (
                &["--administrator-key"][..],
                "--administrator-key needs a chord, as in Ctrl+Alt+F12",
            ),
            (
                &["--administrator-key", "Ctrl+F2", "--kiosk"][..],
                "\"Ctrl+F2\" is not a key chord: two or more of Ctrl, Alt, Shift and Super, in \
                 that order, and a function key from F1 to F12, joined by + -- Ctrl+Alt+F12",
            ),
            (
                &["--blank-after"][..],
                "--blank-after needs a number of seconds",
            ),
            (
                &["--blank-after", "0", "--kiosk"][..],
                "\"0\" is no number of seconds from 1 to 86400",
            ),
            (
                &["--blank-after", "5", "--blank-after", "6", "--kiosk"][..],
                "unexpected argument \"--blank-after\"",
            ),
            (
                &["--blank-after", "5"][..],
                "--blank-after is a kiosk's, and needs --kiosk after it",
            ),
            (
                &["--administrator-key", "Ctrl+Alt+F2"][..],
                "--administrator-key is a kiosk's, and needs --kiosk after it",
            ),
        ] {
            assert_eq!(refused(arguments), said, "{arguments:?}");
        }
    }

    #[test]
    fn a_greeter_comes_last_with_nothing_after_it() {
        assert_eq!(
            read(&["--headless", "--greeter"]).ok(),
            Some(Asked {
                tested: Tested::default(),
                screen: Screen::Headless,
                profile: Profile::Greeter,
                locations: located(None),
                session_target: None,
                state: None,
            })
        );
        // Partition: a word after it, and a kiosk's option before it.
        for (arguments, said) in [
            (
                &["--greeter", "/usr/lib/atomos/atomos-greeter"][..],
                "unexpected argument \"/usr/lib/atomos/atomos-greeter\"",
            ),
            (
                &["--blank-after", "5", "--greeter"][..],
                "--blank-after is a kiosk's, and needs --kiosk after it",
            ),
        ] {
            assert_eq!(refused(arguments), said, "{arguments:?}");
        }
    }

    #[test]
    fn each_preceding_option_is_named_by_its_word() {
        // Partition of the options before a kiosk's word: each read by its
        // own word, whatever the order of `ALL`; a word of none is no
        // option.
        for (word, option) in [
            ("--administrator-key", Preceding::AdministratorKey),
            ("--blank-after", Preceding::BlankAfter),
        ] {
            assert_eq!(Preceding::named(word), Some(option), "{word}");
            assert_eq!(option.word(), word);
        }
        assert_eq!(Preceding::ALL.len(), 2);
        for word in ["--kiosk", "--greeter", "blank-after"] {
            assert_eq!(Preceding::named(word), None, "{word}");
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Every chord a kiosk's configuration accepts -- and writes, as its
        // module hands it on -- is the chord the compositor takes: one
        // grammar for both (atomos_kiosk_options).
        #[test]
        fn every_chord_the_configuration_writes_is_the_kiosk_s_chord(
            held in proptest::array::uniform4(proptest::prelude::any::<bool>()),
            function in 1_u8..=12,
        ) {
            if let Some(chord) = Chord::new(held, function) {
                let written = chord.to_string();
                let asked = read(&["--administrator-key", &written, "--kiosk"]).ok();
                proptest::prop_assert_eq!(
                    asked.map(|asked| asked.profile),
                    Some(Profile::Kiosk(Kiosk {
                        administrator_key: Some(chord),
                        blank_after_us: None,
                    }))
                );
            }
        }
    }

    /// Requirement: the session's bus the unit was handed is reached only
    /// where the socket bound there is the person's own -- the
    /// compositor's user's. Technique: equivalence classes. Oracle: a
    /// socket of its own is kept, and so is a place with nothing there --
    /// nothing was bound, and connecting says so; a link to it, or another
    /// kind, is not; an address that names no path, or none, is kept as it
    /// is.
    #[test]
    fn the_bus_is_reached_only_where_the_socket_handed_is_the_person_s_own() {
        let directory =
            atomos_testkit::shallow::directory("compositor-bus").expect("a test's directory");
        let own = atomos_syscall::process::geteuid();
        let socket = directory.path().join("bus");
        let _listening = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&socket, &link).expect("a link");
        let at = |path: &std::path::Path| Some(format!("unix:path={}", path.display()));
        assert_eq!(handed_bus(at(&socket), own, None), Ok(at(&socket)));
        let absent = directory.path().join("absent");
        assert_eq!(handed_bus(at(&absent), own, None), Ok(at(&absent)));
        // The directory where it lies, another kind: its path is a link,
        // the case above.
        for place in [&link, directory.place()] {
            assert!(
                handed_bus(at(place), own, None).is_err(),
                "{}",
                place.display()
            );
        }
        let abstract_ = Some("unix:abstract=atomos-test".to_owned());
        assert_eq!(handed_bus(abstract_.clone(), own, None), Ok(abstract_));
        assert_eq!(handed_bus(None, own, None), Ok(None));
    }

    /// Requirement: a bus not the person's that is dropped drops what the
    /// compositor starts on it -- the session's target, its apps -- and
    /// says both as an error. Technique: the line read, with a target to
    /// start and without. Oracle: the line names the bus, the interfaces
    /// served on no bus, the target not started where there is one, and
    /// why the socket is not hers.
    #[test]
    fn a_bus_not_hers_is_said_as_an_error_naming_what_is_not_started_on_it() {
        let directory =
            atomos_testkit::shallow::directory("compositor-bus").expect("a test's directory");
        let own = atomos_syscall::process::geteuid();
        let place = directory.path().join("bus");
        std::fs::create_dir(&place).expect("a directory where the socket would be");
        let address = Some(format!("unix:path={}", place.display()));
        assert_eq!(
            handed_bus(address.clone(), own, Some("atomos-desktop.target"))
                .map_err(|error| atomos_error::said(&error)),
            Err(format!(
                "the bus handed at {} is not the person's own socket, so the compositor serves \
                 its privileged interfaces on no bus, and does not start atomos-desktop.target: \
                 the graphical session does not start: it is a Directory, not a Socket",
                place.display()
            ))
        );
        assert_eq!(
            handed_bus(address, own, None).map_err(|error| atomos_error::said(&error)),
            Err(format!(
                "the bus handed at {} is not the person's own socket, so the compositor serves \
                 its privileged interfaces on no bus: it is a Directory, not a Socket",
                place.display()
            ))
        );
    }

    /// Verifies: M22.420 (a greeter's start says no bar late). Technique:
    /// equivalence classes -- each profile. Oracle: what each draws: a
    /// desktop's shell a client and its bar, a greeter's login screen a
    /// client and no bar, a kiosk's program neither of its own.
    /// Escape: ESC-98.
    #[test]
    fn a_greeter_awaits_its_login_screen_and_no_bar() {
        assert_eq!(
            Profile::Desktop.awaits(),
            Awaits {
                a_client: true,
                its_bar: true
            }
        );
        assert_eq!(
            Profile::Greeter.awaits(),
            Awaits {
                a_client: true,
                its_bar: false
            }
        );
        assert_eq!(
            Profile::Kiosk(Kiosk::default()).awaits(),
            Awaits {
                a_client: false,
                its_bar: false
            }
        );
    }
}
