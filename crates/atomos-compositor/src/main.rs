// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-compositor`: the atomos Desktop's compositor.
//!
//! `atomos-compositor` draws on the first DRM device's displays, in the
//! logind session it was started in, which opens the device
//! and the keyboards, mice and touchpads of its seat for it: it needs no
//! right of its own to any of them, and runs as the person whose session
//! it is. Every monitor connected to it is shown, side by side, the
//! built-in panel first, and a monitor plugged in or out is followed.
//!
//! It reads its words by its tree (`atomos_compositor::command_line`,
//! D-20261223-0659-4) before anything else it does: GNU's options in any
//! order, `--help` and `--version` answered, and a command line the tree
//! refuses said in GNU's words with the usage status 2. `--device PATH`
//! names the DRM device, `/dev/dri/card0` where none is named;
//! `--headless` draws on a 1920x1080 framebuffer at 60 Hz instead, with
//! no seat. A desktop's compositor starts no program: the shell's
//! components are units of their own, started with the session, and a
//! client is given a component's role by its unit (`shell::grant`).
//! `--kiosk` makes it a kiosk's (`kiosk`): it serves one client at a time
//! on `wayland-0` -- the program its own unit starts -- full screen on the
//! primary monitor,
//! keeps no key but the chord `--administrator-key CHORD` names, and turns
//! every monitor off after `--blank-after SECONDS` without input where
//! that is given; both are a kiosk's alone. `--greeter PATH` makes it the
//! login screen's (`shell::greeter`): it connects to the login daemon at
//! `--login-socket PATH`, which a greeter's needs and nothing else takes,
//! starts the greeter at `PATH` -- `/usr/lib/atomos/atomos-greeter` on a
//! machine -- on that connection and on a Wayland socket it connected itself, serves it
//! alone, binds no socket for anybody else, and ends when the greeter ends,
//! with the greeter's exit status as its own. The keyboard's layout is the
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
//! its line `<6>serving wayland-N on ...` -- a kiosk's `<6>serving the kiosk
//! on ..., at PATH`, a greeter's `<6>serving the greeter alone on ...` -- said
//! once it is ready, when it also tells systemd it is
//! (`READY=1`, where `NOTIFY_SOCKET` names where), and that it is alive
//! (`WATCHDOG=1`, every half of `WATCHDOG_USEC`, where systemd watches it); it
//! stops cleanly on SIGTERM, SIGINT or SIGHUP, telling systemd it stops
//! (`STOPPING=1`) once its content is concealed -- as its session's display
//! server, the person's graphical session ended first (`ending`). Before it,
//! it says what a failure in one client's request
//! ends: that client alone, built to unwind as the `release-compositor`
//! profile builds it, or, as a warning, the whole compositor where it was
//! built to abort. SIGUSR1 switches the check of every frame drawn by its
//! damage against it drawn whole on, and off again
//! (`atomos_compositor::compose`). It serves its privileged interfaces on
//! the session's bus `--bus ADDRESS` names, where it names one
//! (`interfaces`); and once it serves, as its session's display server, a
//! desktop's starts on that bus the session's target `--session-target
//! UNIT` names, which needs the bus and is a desktop's alone (`starting`).
//! `--drawing PATH`, which takes no other option, is the drawing step's
//! (`atomos-drawing.service`): what the machine draws with, decided and
//! written to `PATH` for the session's units, and nothing served (`drawing`).
//! A desktop's keeps whether its session is locked in its
//! unit's file descriptor store, and one that comes back after a crash
//! starts locked where the session was locked (`lock_record`). It says
//! its entries through atomos-journal (`journal`, decision 0256): by
//! journald's native protocol where its standard error is journald's
//! stream, as `sd-daemon(3)` text elsewhere; Mesa may write its own lines on
//! that standard error before it.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::ops::ControlFlow;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::{FAILURE, SUCCESS};
use atomos_compositor::command_line::{self, COMMAND_LINE, Compositor, Profile, Screen};
use atomos_compositor::console;
use atomos_compositor::drawing;
use atomos_compositor::ending;
use atomos_compositor::firmware_logo;
use atomos_compositor::frame_clock::FALLBACK_REFRESH_MILLIHERTZ;
use atomos_compositor::headless::Headless;
use atomos_compositor::input::keyboard::{self, Keyboard};
use atomos_compositor::input::{capabilities, layout};
use atomos_compositor::interfaces;
use atomos_compositor::interfaces::callers::Callers;
use atomos_compositor::journal::say;
use atomos_compositor::kiosk::KIOSK_SOCKET;
use atomos_compositor::kms::{self, Kms};
use atomos_compositor::lock_record::{self, Record};
use atomos_compositor::login_daemon::{self, Unreachable};
use atomos_compositor::logind::{self, Logind};
use atomos_compositor::session::{self, Seat, Session, SessionLocations};
use atomos_compositor::starting;
use atomos_compositor::time::Monotonic;
use atomos_event_loop::{LoopHandle, Signals};
use atomos_journal::Priority;
use atomos_wayland::output::Scale;
use atomos_wayland::socket::ListeningSocketSource;

/// The profile served: a greeter's connected to the login daemon at the
/// path asked, by this process, its session's leader
/// ([`login_daemon::connected`]).
fn connected(profile: Profile) -> Result<Profile<UnixStream>, Unreachable> {
    Ok(match profile {
        Profile::Desktop => Profile::Desktop,
        Profile::Kiosk(kiosk) => Profile::Kiosk(kiosk),
        Profile::Greeter { program, login } => Profile::Greeter {
            program,
            login: login_daemon::connected(&login)?,
        },
    })
}

/// Why the compositor did not start or stopped.
#[derive(Debug, thiserror::Error)]
enum Error {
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
    /// The session's start could not be asked on a thread of its own.
    #[error("the session's start could not be asked on a thread of its own")]
    Starting(#[source] std::io::Error),
    /// A kiosk's socket could not be opened to its group.
    #[error("the kiosk's socket could not be opened to its group")]
    SocketMode(#[source] std::io::Error),
    /// The login daemon could not be reached, for the greeter.
    #[error(transparent)]
    Login(#[from] Unreachable),
}

fn main() -> ExitCode {
    // Its words before anything else: no filter, no descriptor taken, no
    // line said for a command line that only asks for the help or the
    // version (decision 0068's line), and one that is refused said in the
    // journal at error, GNU's two lines.
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_arguments::invoked_with(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::Lines::new(&mut atomos_journal::Process, Priority::Error),
    ) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => return ExitCode::from(status),
    };
    ExitCode::from(command_line::dispatched(
        &invocation,
        drawn_as_found,
        |compositor| match run(compositor) {
            Ok(status) => status,
            Err(error) => {
                say(Priority::Error, &atomos_error::said(&error));
                FAILURE.status
            }
        },
    ))
}

/// `--drawing PATH`, `atomos-drawing.service`'s: what the machine draws
/// with, decided as the compositor decides it ([`drawing::decided`]), said,
/// and written to `PATH` as the environment the session's drawing units
/// start with -- none for the GPU, [`drawing::SOFTWARE`] otherwise. Then
/// it tells systemd it is ready, and the session starts; the render node it
/// opened to decide is held until the compositor has the card
/// ([`drawing::until_opened`]), so that no close of its is the device's
/// last before then -- which would put the console's own picture on the
/// screen ([`drawing`]). Its exit status.
fn drawn_as_found(path: &Path) -> u8 {
    // Watched before anything is decided: the compositor starts once the
    // step is ready, and its open of the card is not missed.
    let watch = drawing::watched(Path::new(drawing::NODES));
    let uevents = kms::udev::open(kms::udev::DRM).ok();
    let found = drawing::decided(Path::new(drawing::CARD), drawing::AWAITED, uevents.as_ref());
    say(Priority::Info, &found.drawing.said());
    if let Err(error) = drawing::write_environment(path, found.drawing.environment()) {
        say(
            Priority::Error,
            &format!(
                "{} could not be written: {}",
                path.display(),
                atomos_error::said(&error)
            ),
        );
        return FAILURE.status;
    }
    told("READY=1", "ready");
    let (priority, line) = drawing::let_go(found, watch, Path::new(drawing::CARD));
    say(priority, &line);
    SUCCESS.status
}

/// What a failure in one client's request ends, as the build decides it:
/// built to unwind -- the `release-compositor` profile, and every test's
/// build -- the compositor catches it and ends that client alone
/// (`atomos_wayland::clients`); built to abort, as the workspace's
/// `release` profile is, the process ends with every client.
const ISOLATION: (Priority, &str) = if cfg!(panic = "unwind") {
    (
        Priority::Info,
        "a failure in one client's request ends that client alone: built to unwind",
    )
} else {
    (
        Priority::Warning,
        "a failure in one client's request ends the compositor: built to abort, not with the \
         release-compositor profile",
    )
};

/// Runs the compositor as `asked`, to its end: its exit status, a
/// greeter's where it served one.
fn run(asked: Compositor) -> Result<u8, Error> {
    // First, before any thread or client (decision 0293, rule 2).
    console::refuse_console_switches()?;
    say(Priority::Info, console::REFUSED);
    say(ISOLATION.0, ISOLATION.1);
    // Undumpable before the lock's record is taken back or made: no other
    // process of the person's opens it anew through this process's
    // `/proc/<pid>/fd`, or changes its mode there, nor reads this process's
    // memory -- as the secret service keeps its own (`lock_record`).
    atomos_syscall::process::set_dumpable(false).map_err(Error::Undumpable)?;
    // Then, before anything of the process's makes a descriptor: what
    // systemd kept for the compositor before this one, its lock's record.
    let handed = lock_record::handed(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::env::var("LISTEN_FDNAMES").ok().as_deref(),
        std::process::id(),
    )?;
    // Whatever is served: a kiosk and a greeter keep no record, but what
    // they were handed and could not take is said all the same.
    if let Some((priority, line)) = handed.said() {
        say(priority, line);
    }
    // Where systemd made the unit's runtime directory, which it binds in.
    let locations = SessionLocations {
        runtime_directory: runtime_directory(std::env::var_os("RUNTIME_DIRECTORY"))?,
        bus: asked.bus,
    };
    // Before the screen is taken: a daemon not there leaves it as it is.
    let profile = connected(asked.profile)?;
    // Before the screen is taken too: a desktop's lock's record kept, or the
    // compositor ends with the screen and the seat as they are -- a record
    // that cannot be kept takes no screen at each restart only to let it go.
    let record = match &profile {
        Profile::Desktop => Some(Record::kept(
            std::env::var("NOTIFY_SOCKET").ok().as_deref(),
            std::env::var("FDSTORE").ok().as_deref(),
            handed,
        )?),
        Profile::Kiosk(_) | Profile::Greeter { .. } => None,
    };
    // Before the screen, whose driver starts threads of its own.
    let signals = session::signals()?;
    let serving = Serving {
        signals,
        keyboard: machine_keyboard()?,
        profile,
        locations,
        session_target: asked.session_target,
        firmware: None,
        record,
    };
    match asked.screen {
        Screen::Headless => {
            let size = atomos_graphics::Size {
                width: 1920,
                height: 1080,
            };
            let screen = Headless::new(size, Scale::ONE, FALLBACK_REFRESH_MILLIHERTZ, Monotonic)
                .map_err(Error::Headless)?;
            serve(screen, serving, None)
        }
        Screen::Device(path) => {
            // What it draws with, waited for where the card is not there
            // yet; told where it is not what the session's units were
            // started for (`atomos-drawing.service`) -- a desktop's, whose
            // units read that unit's file. A kiosk's units read none until
            // the kiosk is given the drawing unit too (roadmap M22.389):
            // there is nothing to compare with.
            let uevents = kms::udev::open(kms::udev::DRM).ok();
            // The render node opened to decide is held until the card is
            // the compositor's: no close of it is the device's last before
            // then, which would put the console's picture on the screen.
            let drawing::Found { drawing, held } =
                drawing::decided(&path, drawing::AWAITED, uevents.as_ref());
            let told = std::env::var(drawing::MESA_VARIABLE).ok();
            if matches!(serving.profile, Profile::Desktop)
                && let Some((priority, line)) = drawing.differs_from(told.as_deref())
            {
                say(priority, &line);
            }
            let seat = Seat::new(Logind::connect(None)?)?;
            let (card, number) = seat.take_device(&path)?;
            drop(held);
            // The screen was the firmware's, or another session's.
            let serving = Serving {
                firmware: Some(PathBuf::from(firmware_logo::DIRECTORY)),
                ..serving
            };
            serve(Kms::new(card, &path, number, drawing)?, serving, Some(seat))
        }
    }
}

/// The machine's keyboard, what was said of it said.
fn machine_keyboard() -> Result<Keyboard, Error> {
    let (keyboard, said) = Keyboard::machine(
        std::fs::read_to_string(layout::PATH),
        capabilities::of_devices(Path::new(capabilities::DEVICES)),
    )?;
    for (priority, line) in said {
        say(priority, &line);
    }
    Ok(keyboard)
}

/// What every screen is served with, whichever the command line asked for.
struct Serving {
    /// SIGTERM, SIGINT and SIGHUP, and the check's SIGUSR1, blocked before
    /// the screen's driver starts its threads.
    signals: Signals,
    /// The machine's keyboard layout.
    keyboard: Keyboard,
    /// What the compositor is.
    profile: Profile<UnixStream>,
    /// Its runtime directory, and the session's bus where the command line
    /// named one.
    locations: SessionLocations,
    /// The session's target it starts once it serves, where the command
    /// line named one.
    session_target: Option<String>,
    /// The directory of the firmware's BGRT, for a screen the firmware or
    /// another session handed over: a DRM device's (decision 0269).
    firmware: Option<PathBuf>,
    /// A desktop's lock's record, kept.
    record: Option<Record>,
}

/// Serves Wayland on `screen`, its keys read by `serving`'s keyboard from
/// `seat`'s devices where it has one, as the desktop's -- its lock kept
/// across a restart --, as a kiosk's, or as a greeter's, and its
/// privileged interfaces served on `serving`'s bus where it names one and
/// it is the person's own, until SIGTERM, SIGINT or SIGHUP -- or a
/// greeter's end --, then ended ([`ending`]); a desktop's session's target
/// started once it serves ([`starting`]), where it names one, locked or
/// not; says that it serves first, and the outputs it serves on -- what
/// the screen found of its monitors follows among the session's lines --
/// and tells systemd. Its exit status: a greeter's where it served one.
fn serve<S: session::Screen + 'static>(
    screen: S,
    serving: Serving,
    seat: Option<Seat>,
) -> Result<u8, Error> {
    let Serving {
        signals,
        keyboard,
        profile,
        locations,
        session_target,
        firmware,
        record,
    } = serving;
    let shown: Vec<String> = screen
        .heads()
        .iter()
        .map(|head| {
            format!(
                "{}, {} at {}.{:03} Hz",
                head.name,
                head.size,
                head.refresh_millihertz / 1000,
                head.refresh_millihertz % 1000
            )
        })
        .collect();
    let mut session = Session::new(screen, keyboard, seat)?;
    // Before any client is served and any frame drawn: a desktop that comes
    // back to a session left locked starts locked.
    if let Some(record) = record {
        keep_lock(&mut session, record);
    }
    let (priority, line) = session.serve_dmabuf();
    say(priority, &line);
    // The screen is taken through the handover frame (decision 0269), which
    // waits for the shell or the greeter -- the shell's components started
    // by their units once the compositor serves, the greeter by the
    // compositor itself, and the frame's deadline holding where none comes
    // --; a kiosk, whose program is no shell, reveals the content from the
    // first frame.
    let awaits_a_client = matches!(&profile, Profile::Desktop | Profile::Greeter { .. });
    session.take_screen_from(firmware.as_deref(), awaits_a_client, session.now_us()?);
    let (socket, serving) = bound(
        &mut session,
        &profile,
        &locations.runtime_directory,
        &shown.join("; "),
    )?;
    // The loop first: from here SIGTERM, SIGINT and SIGHUP are its own, and
    // stop the compositor cleanly, socket removed, however soon they come.
    let mut event_loop = session::event_loop(&mut session, signals)?;
    let listening = match socket {
        Some(socket) => Some(session::listen(&event_loop.handle(), socket)?),
        None => None,
    };
    let bus = handed_bus(
        locations.bus.clone(),
        atomos_syscall::process::geteuid(),
        session_target.as_deref(),
    )
    .unwrap_or_else(|not_hers| {
        say(Priority::Error, &atomos_error::said(&not_hers));
        None
    });
    // A greeter's serves nobody but its greeter: no interface either.
    if matches!(&profile, Profile::Greeter { .. }) {
        say(Priority::Info, NO_INTERFACE_FOR_A_GREETER);
    } else {
        serve_interfaces(&event_loop.handle(), bus.clone())?;
    }
    say(Priority::Info, &session.machine().said());
    // Said at once: what starts the compositor waits for this line, or for
    // systemd to be told.
    say(Priority::Info, &serving);
    told("READY=1", "ready");
    // After the loop, which watches the greeter's pidfd from its first turn
    // on.
    if let Profile::Greeter { program, login } = profile {
        session.start_greeter(&program, login, &locations);
    }
    // Once it serves: the apps the session's target starts connect to it.
    // Its end closes the start before it asks for the session's end.
    let start = starting::Interlock::new();
    if let (Some(address), Some(target)) = (bus.clone(), session_target) {
        starting::begin(&session, (address, target), start.clone(), say)
            .map_err(Error::Starting)?;
    }
    session::serve(
        &mut session,
        &mut event_loop,
        say,
        &mut atomos_journal::notify::Systemd::of_the_process(),
    )?;
    // Asked to stop, its content concealed: systemd is told it stops, so
    // that the units bound to it -- the shell's parts -- are stopped now,
    // behind the handover frame, and not found ended later while it still
    // looked up; then the session ends.
    told("STOPPING=1", "stopping");
    ending::end(
        &mut session,
        &mut event_loop,
        listening,
        (bus.as_deref(), &start),
        say,
    )?;
    Ok(session
        .greeter_ended()
        .map_or(0, atomos_compositor::shell::greeter::Ended::status))
}

/// Keeps a desktop's lock's `record` in `session`, which starts locked
/// where the record says the session was left locked; says what was read
/// of the record, and how the session starts.
fn keep_lock<S: session::Screen + 'static>(session: &mut Session<S>, mut record: Record) {
    for (priority, line) in record.take_said() {
        say(priority, &line);
    }
    let start = record.start();
    say(
        if start.is_locked() {
            Priority::Notice
        } else {
            Priority::Info
        },
        start.said(),
    );
    session.keep_lock(record);
}

/// The socket `session` serves as `profile` says, in its unit's
/// `runtime_directory`, on the outputs `shown`, and the line that says it
/// serves: the first free `wayland-N` for a desktop's; `wayland-0`, open to
/// its group, for a kiosk's, whose program finds the compositor at that
/// name, as its unit names it; none at all for a greeter's, whose one
/// client comes on the socket the compositor connected itself.
fn bound<S: session::Screen + 'static, Login>(
    session: &mut Session<S>,
    profile: &Profile<Login>,
    runtime_directory: &Path,
    shown: &str,
) -> Result<(Option<ListeningSocketSource>, String), Error> {
    Ok(match profile {
        Profile::Desktop => {
            let socket =
                ListeningSocketSource::bind_free(runtime_directory).map_err(Error::Socket)?;
            let serving = format!("serving {} on {shown}", socket.name());
            (Some(socket), serving)
        }
        Profile::Greeter { .. } => (None, format!("serving the greeter alone on {shown}")),
        Profile::Kiosk(kiosk) => {
            session.set_kiosk(*kiosk, session.now_us()?);
            let socket = ListeningSocketSource::bind(runtime_directory, KIOSK_SOCKET)
                .map_err(Error::Socket)?;
            let path = runtime_directory.join(KIOSK_SOCKET);
            // The program runs as an account of its own, in the
            // compositor's group: the socket is the group's to connect to,
            // which connect(2) asks write permission on it for. Everything
            // else the compositor makes stays its own.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(KIOSK_SOCKET_MODE))
                .map_err(Error::SocketMode)?;
            let serving = format!("serving the kiosk on {shown}, at {}", path.display());
            (Some(socket), serving)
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
        say(
            Priority::Warning,
            &format!(
                "systemd could not be told the compositor is {what}: {}",
                atomos_error::said(&error)
            ),
        );
    }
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
                format!(", and does not start {target}: none of the session's apps starts")
            }),
            path,
            unfit,
        })
}

/// A bus the unit was handed that is not the person's own: said as an
/// error, as the compositor then serves its privileged interfaces on no
/// bus, and the session's target, where it was to start one, is not
/// started -- so that none of the session's apps is.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the bus handed at {} is not the person's own socket, so the compositor serves its \
     privileged interfaces on no bus{started}",
    path.display()
)]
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

/// Serves the privileged interfaces on the session's bus at `address`, in
/// the loop of `handle`, once a thread of their own opened them. Without a
/// bus -- a headless run outside a session -- the compositor runs without
/// them, and says so.
fn serve_interfaces<S: session::Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    address: Option<String>,
) -> Result<(), Error> {
    let Some(address) = address else {
        say(
            Priority::Notice,
            "no session bus (--bus): the privileged interfaces are not served",
        );
        return Ok(());
    };
    interfaces::start(handle, address, Callers::machine(), say)?;
    Ok(())
}

/// The mode of a kiosk's socket: the compositor's, and its group's -- the
/// program's -- to connect to; nobody else's.
const KIOSK_SOCKET_MODE: u32 = 0o660;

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

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use atomos_compositor::command_line::Profile;
    use atomos_compositor::kiosk::Kiosk;

    use super::{connected, handed_bus, runtime_directory};

    /// Verifies: REQ-ARG-17. Technique: partition -- two units' directories,
    /// none, a relative one, two joined. Oracle: specification
    /// (systemd.exec(5): `RUNTIME_DIRECTORY` names the unit's
    /// `RuntimeDirectory=`, its entries joined by `:`).
    #[test]
    fn the_runtime_directory_is_the_one_systemd_names_for_the_unit() {
        for runtime in ["/run/atomos-desktop", "/run/atomos-kiosk"] {
            assert_eq!(
                runtime_directory(Some(runtime.into())).ok(),
                Some(PathBuf::from(runtime))
            );
        }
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
            let error = runtime_directory(runtime.map(OsString::from))
                .err()
                .map(|error| error.to_string());
            assert_eq!(error.as_deref(), Some(said), "{runtime:?}");
        }
    }

    /// Verifies: REQ-LOGIN-36. Technique: partition -- each profile, a
    /// greeter's daemon not there. Oracle: specification (a greeter's
    /// compositor, its session's leader, connects to the login daemon
    /// itself at the socket asked, and says that path where nobody
    /// listens; the other profiles connect to nothing).
    #[test]
    fn a_greeter_s_daemon_not_there_is_said_with_its_path() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("io.atomos.Login");
        let profile = Profile::Greeter {
            program: PathBuf::from("/usr/lib/atomos/atomos-greeter"),
            login: path.clone(),
        };
        let refused = connected(profile).expect_err("nobody listens");
        assert_eq!(
            refused.to_string(),
            format!(
                "the login daemon could not be reached at {}",
                path.display()
            )
        );
        // The other profiles connect to nothing.
        assert!(matches!(
            connected(Profile::Kiosk(Kiosk::default())),
            Ok(Profile::Kiosk(_))
        ));
        assert!(matches!(connected(Profile::Desktop), Ok(Profile::Desktop)));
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
        let directory = tempfile::tempdir().expect("a test's directory");
        let own = atomos_syscall::process::geteuid();
        let socket = directory.path().join("bus");
        let _listening = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&socket, &link).expect("a link");
        let at = |path: &std::path::Path| Some(format!("unix:path={}", path.display()));
        assert_eq!(handed_bus(at(&socket), own, None), Ok(at(&socket)));
        let absent = directory.path().join("absent");
        assert_eq!(handed_bus(at(&absent), own, None), Ok(at(&absent)));
        for place in [&link, directory.path()] {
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
        let directory = tempfile::tempdir().expect("a test's directory");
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
                 none of the session's apps starts: it is a Directory, not a Socket",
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
}
