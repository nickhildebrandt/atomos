// SPDX-License-Identifier: Apache-2.0

//! A login session on one of the machine's consoles, as a program runs in
//! it (Q-109): what the session is, how its program meets the screen
//! ([`Screen`]), and what its confinement holds of the machine -- its
//! devices, in a mount namespace of its own (Q-154), and, for a
//! compositor, how Mesa draws in it ([`MESA_ENVIRONMENT`]); and the
//! person's bus a program of the person's session is shown ([`PersonBus`]),
//! a session's or not, and what else of the person's own it sees
//! ([`PersonsOwn`]).

use atomos_programs::HomePlace;

/// A login session on one of the machine's consoles, which is what a program
/// that draws on the screen runs in (Q-109).
///
/// logind gives the session's account the console's display and input devices
/// and takes them away again when the session ends, so the program holds no
/// grant to any device for it: what it draws on is handed over, not opened.
/// The session is the account's, which is why it needs a
/// [`crate::User::Fixed`] one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The PAM service the session is opened through, a file under
    /// `/etc/pam.d` the caller writes.
    pub pam: String,
    /// The virtual console, by number: `1` is `/dev/tty1`.
    pub console: u8,
    /// What draws on the screen, and so what of the seat's devices its
    /// `/dev` holds.
    pub screen: Screen,
}

/// The person's session bus in a unit's confinement
/// ([`crate::ProgramManifest::person_bus`]): the socket of the
/// person's bus, under `/run/user/<uid>` -- which `ProtectHome` hides with
/// the rest of the person's runtime directory, its other sockets among
/// them -- bound in read-only at a path of the unit's own, and nothing else
/// of that directory (`BindReadOnlyPaths=`). Left out where the socket is
/// not there as the session starts: the program then runs without the
/// bus, and says so. systemd binds it as root and follows a link of the
/// person's in its place, so the program judges the socket bound, not the
/// path, before it connects (`atomos_syscall::fs::handed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonBus {
    /// The person's user id, whose runtime directory the socket is in.
    pub uid: u32,
    /// Where the program finds it.
    pub at: String,
}

/// The variables PAM sets in a session that name what its confinement
/// hides -- the person's runtime directory under `/run/user`, and the bus's
/// socket in it -- which a session's unit takes out of its program's
/// environment once PAM has set them (`UnsetEnvironment=`). That takes a
/// value of the unit's own with it, so no session's service sets one.
pub const SESSION_UNSET: [&str; 2] = ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];

/// What a compositor's unit takes out of its program's environment beside
/// [`SESSION_UNSET`] ([`Screen::NodesFromLogind`]): `HOME`, which systemd
/// sets to the account's home for its `User=`. A compositor sees every key
/// typed into the protected dialog and reads the system's keymaps, cursors
/// and fonts alone (decision 0297, point 2); every library it loads looks
/// in the home `HOME` names -- libxkbcommon in `~/.xkb` and
/// `~/.config/xkb`, the cursor themes in `~/.icons`, Mesa in `~/.drirc`,
/// fontconfig in `~/.config/fontconfig` --, where the person's own
/// programs could lay what changes what it reads. So its environment names
/// no place of the person's home, whatever its confinement hides, and it
/// is told what it keeps there by a variable of its own (`PersonsOwn`).
/// Mesa's shader cache, which falls back to the account's home in the
/// password database where `HOME` is unset, is off in a compositor's
/// confinement ([`MESA_ENVIRONMENT`]).
pub const COMPOSITOR_UNSET: [&str; 1] = ["HOME"];

/// What a compositor's process is told by those that start it
/// ([`Screen::NodesFromLogind`]), by name: with [`COMPOSITOR_OWN`] its
/// whole environment, and no other variable (decision 0297, point 2;
/// REQ-COMPOSITOR-22).
///
/// - systemd, for every process it starts (systemd.exec(5), "Environment
///   Variables in Spawned Processes"): `PATH`; the locale it read from
///   `/etc/locale.conf`, `LANG`; for its `User=`, `USER`, `LOGNAME` and
///   `SHELL` (and `HOME`, taken out: [`COMPOSITOR_UNSET`]); the run's
///   `INVOCATION_ID` and `SYSTEMD_EXEC_PID`; `JOURNAL_STREAM` for its
///   output to the journal; `TERM` for its `TTYPath=`; `RUNTIME_DIRECTORY`;
///   `NOTIFY_SOCKET` and `WATCHDOG_PID` and `WATCHDOG_USEC`, as it says it
///   is ready and is watched; the memory pressure it is told of
///   (`MEMORY_PRESSURE_WATCH`, `MEMORY_PRESSURE_WRITE`); where its unit
///   keeps a store of descriptors for it, the store's size (`FDSTORE`:
///   the desktop's, for its lock's record), and, started again, the
///   descriptor it stored ([`HANDED_BACK`]);
/// - PAM's session (`pam_systemd`, the one module of the stack that sets
///   any): the session, its seat and its console (and the person's runtime
///   directory and bus, taken out: [`SESSION_UNSET`]).
///
/// None names a place of the person's home, a library or a module to load.
pub const COMPOSITOR_TOLD: [&str; 22] = [
    "PATH",
    "LANG",
    "USER",
    "LOGNAME",
    "SHELL",
    "INVOCATION_ID",
    "SYSTEMD_EXEC_PID",
    "JOURNAL_STREAM",
    "TERM",
    "RUNTIME_DIRECTORY",
    "NOTIFY_SOCKET",
    "WATCHDOG_PID",
    "WATCHDOG_USEC",
    "MEMORY_PRESSURE_WATCH",
    "MEMORY_PRESSURE_WRITE",
    "FDSTORE",
    HANDED_BACK[0],
    HANDED_BACK[1],
    HANDED_BACK[2],
    "XDG_SESSION_ID",
    "XDG_SEAT",
    "XDG_VTNR",
];

/// What systemd tells a compositor started again of the descriptor it
/// stored, its lock's record (decision 0365): none at its first start.
pub const HANDED_BACK: [&str; 3] = ["LISTEN_FDS", "LISTEN_PID", "LISTEN_FDNAMES"];

/// What a compositor's unit may say itself ([`Screen::NodesFromLogind`]),
/// by name, in its own lines (`Environment=`) or the file of its drawing
/// unit's (`EnvironmentFile=`) -- with [`COMPOSITOR_TOLD`] its whole
/// environment (decision 0297, point 2; REQ-COMPOSITOR-22): the session's
/// class, type and desktop, which logind reads; glibc's threshold for
/// serving an allocation by mmap(2) (the desktop's, desktop-quality ST-5);
/// where its own state is bound (`XDG_STATE_HOME`, below its runtime
/// directory: [`PersonsOwn`]); and how Mesa draws ([`MESA_ENVIRONMENT`],
/// [`SOFTWARE_RASTERISER`]), with GTK's renderer beside it in the drawing
/// unit's file. The unit's writer refuses any other (`sayable`).
pub const COMPOSITOR_OWN: [&str; 8] = [
    "XDG_SESSION_CLASS",
    "XDG_SESSION_TYPE",
    "XDG_SESSION_DESKTOP",
    "GLIBC_TUNABLES",
    "XDG_STATE_HOME",
    MESA_ENVIRONMENT[0].0,
    SOFTWARE_RASTERISER.0,
    "GSK_RENDERER",
];

/// What draws on a session's screen.
///
/// logind opens the seat's devices for the session -- a graphics card's
/// primary node and every input device -- and hands each descriptor to the
/// session's controller, which it takes back while another session is in
/// front. What differs is how the program names a device to logind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// A program that draws in text on the console: what it writes is the
    /// screen, and it opens no device but the console.
    Text,
    /// A compositor that reads each device's numbers from `/sys` and takes
    /// it from logind by them alone: no card and no input device is in its
    /// `/dev`, so the one descriptor it holds of a card or a keyboard is the
    /// one logind hands over and takes back at a switch -- never one it
    /// opened itself, with the rights a person in front of the seat has to
    /// the nodes: the atomos Desktop's compositor (M12.1), a desktop's and
    /// a kiosk's. What its `/dev` does hold are the GPUs' render nodes
    /// ([`RENDER_NODES`]), which it draws on: the interface for drawing
    /// alone, which sets no mode and shows nothing on a screen.
    NodesFromLogind,
}

/// The render nodes a compositor that takes its devices from logind
/// ([`Screen::NodesFromLogind`]) draws on, bound into its `/dev` where they
/// are: every number DRM gives a GPU's render node, `renderD128` to
/// `renderD191`, one per GPU in the order the kernel found them. Mesa
/// names a GPU's driver by the node of the descriptor it draws on, which
/// libdrm looks for in `/dev/dri`; with none there, it falls back to a
/// software rasteriser (measured on the test laptop, the inputlag block's
/// report).
pub const RENDER_NODES: std::ops::RangeInclusive<u16> = 128..=191;

/// The software rasteriser Mesa draws with where a program draws in
/// software under `MemoryDenyWriteExecute`: softpipe, which interprets,
/// never llvmpipe, which compiles each shader into machine code as it runs
/// and so needs memory both writable and executable, and dies of the
/// directive. Mesa (25.0.7) reads `GALLIUM_DRIVER` only where it makes a
/// software screen (`sw_screen_create_vk`) -- a GPU without a driver, or
/// with no render node -- and, where a GPU's driver failed, to skip the
/// fallback to zink (`eglapi.c`). A GPU's own driver is named by its render
/// node's kernel driver and never reads it: on the test laptop the
/// compositor draws with iris while it is set (measurement 0237). Said by
/// a compositor's confinement ([`MESA_ENVIRONMENT`]) and by the kiosk's
/// application, which runs under the same directive.
pub const SOFTWARE_RASTERISER: (&str, &str) = ("GALLIUM_DRIVER", "softpipe");

/// How Mesa draws in the confinement of a compositor that takes its devices
/// from logind ([`Screen::NodesFromLogind`]) -- the desktop's and the
/// kiosk's, and the greeter's once it exists -- said in its unit's
/// environment, after the unit's own (measurement 0237). The software
/// rasteriser is not among it: the desktop's drawing unit says it where
/// the machine draws in software (`desktop::DRAWING_FILE`), and the
/// kiosk's compositor says it itself ([`SOFTWARE_RASTERISER`]).
///
/// - **No shader cache on disk**, said rather than left to fail at each
///   start: `ProtectHome` hides the home Mesa would keep it in. A cache
///   kept elsewhere gains nothing measurable -- on the test laptop's GPU a
///   warm one brought the first frame no sooner beyond chance -- and
///   `/var`, where it could be, is memory, empty at every boot. On the
///   desktop it would be a risk besides: the person's apps run as the
///   compositor's account, so a directory the compositor writes is one they
///   could write, and a shader binary planted there would be run by the
///   compositor's driver. (A kiosk's compositor has an account of its own,
///   so there the first two reasons alone stand.)
pub const MESA_ENVIRONMENT: [(&str, &str); 1] = [("MESA_SHADER_CACHE_DISABLE", "true")];

impl Session {
    /// The variables its unit takes out of its program's environment once
    /// PAM has set its own (`UnsetEnvironment=`): [`SESSION_UNSET`], and
    /// for a compositor [`COMPOSITOR_UNSET`] besides.
    #[must_use]
    pub fn unset(&self) -> Vec<&'static str> {
        let mut names = SESSION_UNSET.to_vec();
        match self.screen {
            Screen::NodesFromLogind => names.extend(COMPOSITOR_UNSET),
            Screen::Text => {}
        }
        names
    }

    /// Whether no dump of its program's memory is written when it crashes
    /// (`LimitCORE=0`), from its exec on: a compositor's
    /// ([`Screen::NodesFromLogind`]), whose memory holds every key typed
    /// into the protected dialog (decision 0297, point 2), as every service
    /// whose memory holds a secret runs (REQ-SEC-141). It makes itself
    /// undumpable as well, before it reads any input (decision 0365); a
    /// text session's program holds no such keys.
    #[must_use]
    pub const fn undumped(&self) -> bool {
        match self.screen {
            Screen::NodesFromLogind => true,
            Screen::Text => false,
        }
    }

    /// What its confinement holds of the machine, as its unit says it: its
    /// devices, and, for a compositor, how Mesa draws in it
    /// ([`MESA_ENVIRONMENT`]).
    pub(crate) fn confined(&self) -> Vec<String> {
        // A program that draws in text opens one device itself, its
        // console: the screen and the input are handed over by logind,
        // opened by logind, and need no grant. The policy is the unit's
        // cgroup's, which the session's processes leave for logind's scope
        // (Q-154).
        //
        // So what they may open is held where they cannot leave it, in their
        // mount namespace: a `/dev` of their own with nothing in it but the
        // pseudo devices and, for text, the console. A compositor reads each
        // device's numbers from `/sys` ([`Screen::NodesFromLogind`]): what it
        // holds of the seat is what logind hands over, and the GPUs' render
        // nodes, which it draws on and which set no mode -- not its console,
        // which its holder holds (decision 0293, rule 2). Not the machine's
        // disks, its memory or anything else plugged in (Q-154). How Mesa
        // draws in that confinement follows from it, and is said with it
        // ([`MESA_ENVIRONMENT`]).
        match self.screen {
            Screen::NodesFromLogind => {
                let nodes: Vec<String> = RENDER_NODES
                    .map(|number| format!("-/dev/dri/renderD{number}"))
                    .collect();
                let mut lines = vec![
                    "PrivateDevices=yes".to_owned(),
                    format!("BindPaths={}", nodes.join(" ")),
                ];
                lines.extend(
                    MESA_ENVIRONMENT
                        .iter()
                        .map(|(name, value)| format!("Environment={name}={value}")),
                );
                lines
            }
            Screen::Text => console_reached(self.console),
        }
    }
}

/// What the unit of a console's holder says of its console: its path, the
/// terminal reset, hung up and cleared at the start and the stop, and taken
/// as the controlling terminal of the holder's session or not started at
/// all; what it says goes to the journal, never onto the console.
#[must_use]
pub fn console_held(console: u8) -> Vec<String> {
    let mut lines = vec![format!("TTYPath=/dev/tty{console}")];
    lines.extend(
        ["TTYReset", "TTYVHangup", "TTYVTDisallocate"]
            .iter()
            .map(|directive| format!("{directive}=yes")),
    );
    lines.extend([
        "StandardInput=tty-fail".to_owned(),
        "StandardOutput=journal".to_owned(),
        "StandardError=journal".to_owned(),
    ]);
    lines
}

/// Why the console's holder is out of the out-of-memory killer's reach
/// (`OOMScoreAdjust=-1000`), as its unit says it.
pub const UNKILLED: &str = "Out of the out-of-memory killer's reach (decision 0293): the \
    holder's end leaves the console free for a moment before its session ends, which \
    root alone may then cause; it holds one descriptor and no data, so its end would free \
    nothing.";

/// What a unit that holds a console reaches of the machine's devices: its
/// console alone, in a `/dev` of its own.
#[must_use]
pub(crate) fn console_reached(console: u8) -> Vec<String> {
    vec![
        format!("DeviceAllow=/dev/tty{console} rw"),
        "PrivateDevices=yes".to_owned(),
        format!("BindPaths=/dev/tty{console}"),
    ]
}

impl PersonBus {
    /// The binding that shows the person's bus to a program, alone of their
    /// runtime directory, as its unit says it.
    pub(crate) fn binding(&self) -> String {
        format!("BindReadOnlyPaths=-/run/user/{}/bus:{}", self.uid, self.at)
    }
}

/// What of a person's own a program of the person's session -- one the
/// system's manager runs as the person, the shell's parts and the
/// compositor among them -- sees, where the baseline hides the person's
/// runtime directory and home from it (`ProtectHome=`): the runtime
/// directory, where it sees it ([`PersonsOwn::runtime`]), bound in below
/// the unit's own (`BindPaths=`), which holds the person's bus and the
/// settings' notification file; and the places of the home it reads or
/// writes ([`PersonsOwn::places`]), each bound in below the unit's own --
/// read-only where it only reads (`BindReadOnlyPaths=`) -- and made, the
/// person's, before the session starts (the storage module's rule from the
/// same list). Its processes are told each by the variables a program of a
/// session reads them by ([`PersonsOwn::environment`]), and nothing else of
/// the home is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonsOwn {
    /// The person's user id, whose runtime directory is
    /// `/run/user/<uid>`.
    pub uid: u32,
    /// The person's home.
    pub home: String,
    /// The places of the home it sees.
    pub places: &'static [HomePlace],
    /// Whether it sees the person's runtime directory: a shell's part,
    /// which finds the person's bus and the settings' notification file
    /// there; not the compositor, a session's program, which PAM tells the
    /// runtime directory and is shown the person's bus alone
    /// ([`ProgramManifest::person_bus`](crate::ProgramManifest::person_bus)).
    pub runtime: bool,
}

impl PersonsOwn {
    /// The variables a program of the session finds what it sees by, below
    /// `at`, the unit's own runtime directory: its runtime directory and its
    /// bus, where it sees them, and the base directory of each place's,
    /// once.
    #[must_use]
    pub fn environment(&self, at: &str) -> Vec<(String, String)> {
        let mut variables = Vec::new();
        if self.runtime {
            variables.extend([
                ("XDG_RUNTIME_DIR".to_owned(), format!("{at}/runtime")),
                (
                    "DBUS_SESSION_BUS_ADDRESS".to_owned(),
                    format!("unix:path={at}/runtime/bus"),
                ),
            ]);
        }
        for place in self.places {
            let variable = (
                place.base.variable().to_owned(),
                format!("{at}/{}", place.base.word()),
            );
            if !variables.contains(&variable) {
                variables.push(variable);
            }
        }
        variables
    }

    /// The binds, below `at`, the unit's own runtime directory, as its unit
    /// says them: each place left out where it is not there (systemd's
    /// `-`). systemd binds a place as root and follows a link of the
    /// person's on its path, so the program judges the object bound, not
    /// the path, before it reads it (`atomos_syscall::fs::handed`,
    /// docs/modules/desktop.md).
    #[must_use]
    pub fn binds(&self, at: &str) -> Vec<String> {
        self.runtime
            .then(|| format!("BindPaths=/run/user/{}:{at}/runtime", self.uid))
            .into_iter()
            .chain(self.places.iter().map(|place| {
                format!(
                    "{}=-{}:{}",
                    if place.writes {
                        "BindPaths"
                    } else {
                        "BindReadOnlyPaths"
                    },
                    place.path(&self.home),
                    place.seen_below(at)
                )
            }))
            .collect()
    }
}
