// SPDX-License-Identifier: Apache-2.0

//! A login session on one of the machine's consoles, as a program runs in
//! it (Q-109): what the session is, how its program meets the screen
//! ([`Screen`]), and what its confinement holds of the machine -- its
//! devices, in a mount namespace of its own (Q-154), and, for a
//! compositor, how Mesa draws in it ([`MESA_ENVIRONMENT`]); and the
//! person's sockets a program of the person's session is shown
//! ([`PersonSockets`]),
//! a session's or not, and what else of the person's own it sees
//! ([`PersonsOwn`]); and the mask every program of a person's starts
//! with ([`PERSON_UMASK`]).

use atomos_programs::HomePlace;
use atomos_unit_file::written::Line;

use crate::Variable;

/// The file mode creation mask every program of a person's starts with,
/// wherever it starts (attack-r60-2; the coordinator's decision of
/// 2027-01-01, requirement REQ-PERM-295): every permission bit of the group
/// and of others taken away, so that what a person saves is theirs alone by
/// its mode -- a file `0600`, a directory `0700` -- and the home's `0700`
/// is not the one wall between two persons. Sharing is done on purpose, by
/// a mode given by hand or a place made to be shared, never by the default.
///
/// Written as systemd's `UMask=` and `pam_umask(8)`'s `umask=` read it, and
/// said by this one constant wherever a person's program starts: the unit
/// of every program of a person's session or of the person's own
/// ([`crate::Walls::decided`]), the units of the person's own service
/// manager that set a mask of their own, and the PAM sessions that start
/// one -- an SSH login, the person's own service manager, root's `runuser
/// -l` -- after Debian's own `pam_umask`, which gives a person with a group
/// of their own the owner's bits for the group (`USERGROUPS_ENAB`).
pub const PERSON_UMASK: &str = "0077";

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

/// The person's sockets in a unit's confinement
/// ([`crate::ProgramManifest::person_sockets`]): the socket of the
/// person's bus, and where the program streams to it, of the person's
/// PipeWire, under `/run/user/<uid>` -- which `ProtectHome` hides with the
/// rest of the person's runtime directory, its other sockets among them --
/// each bound in read-only at a path of the unit's own, and nothing else
/// of that directory (`BindReadOnlyPaths=`). Each is left out where it is
/// not there as the session starts: the program then runs without it, and
/// says so. systemd binds them as root and follows a link of the
/// person's in their place, so the program judges a socket bound, not the
/// path, before it connects (`atomos_syscall::fs::handed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonSockets {
    /// The person's user id, whose runtime directory the sockets are in.
    pub uid: u32,
    /// Where the program finds the bus's.
    pub bus: String,
    /// Where it finds PipeWire's (`pipewire-0`), for a program that streams
    /// to it: the compositor's screen casts (roadmap M22.81).
    pub pipewire: Option<String>,
}

/// The variables PAM sets in a session that name what its confinement
/// hides -- the person's runtime directory under `/run/user`, and the bus's
/// socket in it -- which a session's unit takes out of its program's
/// environment once PAM has set them (`UnsetEnvironment=`). That takes a
/// value of the unit's own with it, so no session's service sets one.
pub const SESSION_UNSET: [Variable; 2] = [RUNTIME_DIRECTORY, SESSION_BUS];

/// Where a program finds its runtime directory: the person's under
/// `/run/user` as PAM sets it, or one a unit names of its own -- where a
/// client of a compositor finds its socket.
pub const RUNTIME_DIRECTORY: Variable = match Variable::new("XDG_RUNTIME_DIR") {
    Ok(variable) => variable,
    Err(_) => panic!("XDG_RUNTIME_DIR is a variable a unit sets"),
};

/// Where a program finds the person's session bus (`sd_bus_open_user(3)`).
pub const SESSION_BUS: Variable = match Variable::new("DBUS_SESSION_BUS_ADDRESS") {
    Ok(variable) => variable,
    Err(_) => panic!("DBUS_SESSION_BUS_ADDRESS is a variable a unit sets"),
};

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
/// class, type and desktop, which logind reads; where its own state is bound (`XDG_STATE_HOME`, below its runtime
/// directory: [`PersonsOwn`]); and how Mesa draws ([`MESA_ENVIRONMENT`],
/// [`SOFTWARE_RASTERISER`]), with GTK's renderer beside it in the drawing
/// unit's file. The unit's writer refuses any other (`sayable`).
pub const COMPOSITOR_OWN: [&str; 7] = [
    SESSION_CLASS.word(),
    SESSION_TYPE.word(),
    SESSION_DESKTOP.word(),
    "XDG_STATE_HOME",
    MESA_ENVIRONMENT[0].0.word(),
    SOFTWARE_RASTERISER.0.word(),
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
    /// it from logind by them: the one descriptor it holds of a card or a
    /// keyboard is the one logind hands over and takes back at a switch --
    /// never one it opened itself: the atomos Desktop's compositor (M12.1),
    /// a desktop's and a kiosk's, which draws and scans out on that card's
    /// descriptor. No input device and no console is in its `/dev`. Its
    /// `/dev` does hold the GPUs' nodes, each where it is
    /// (`drawing_nodes`): every card's primary node, which is root's and
    /// the video group's and no person's (decision 0293, rule 1) -- the
    /// compositor's account opens none of them, and Mesa finds by them the
    /// driver of the card logind handed over --; and every render node, the
    /// interface for drawing alone, which sets no mode.
    NodesFromLogind,
}

/// The primary nodes of the GPUs, by the numbers DRM gives them, `card0`
/// to `card63`, one per GPU in the order the kernel found them.
const CARD_NODES: std::ops::RangeInclusive<u16> = 0..=63;

/// The render nodes of the GPUs, by the numbers DRM gives them,
/// `renderD128` to `renderD191`, one per GPU in the same order.
const RENDER_NODES: std::ops::RangeInclusive<u16> = 128..=191;

/// What a compositor that takes its devices from logind
/// ([`Screen::NodesFromLogind`]) has of `/dev/dri`, each bound into its
/// `/dev` where it is: every card's primary node ([`CARD_NODES`]) and every
/// render node ([`RENDER_NODES`]), and nothing else -- the one place the
/// list is made. Mesa names a GPU's driver by the node of the descriptor it
/// draws on, which libdrm looks for in `/dev/dri`; with none there, it
/// falls back to a software rasteriser (measured on the test laptop, the
/// inputlag block's report). The primary nodes are root's and the video
/// group's, which no account of a session is in (decision 0293, rule 1):
/// the compositor finds them, and opens none.
fn drawing_nodes() -> impl Iterator<Item = String> {
    CARD_NODES
        .map(|number| format!("/dev/dri/card{number}"))
        .chain(RENDER_NODES.map(|number| format!("/dev/dri/renderD{number}")))
}

/// The class of the login session logind makes for a unit's session
/// (`pam_systemd(8)`): `user` for one that can hold the screen.
pub const SESSION_CLASS: Variable = match Variable::new("XDG_SESSION_CLASS") {
    Ok(variable) => variable,
    Err(_) => panic!("XDG_SESSION_CLASS is a variable a unit sets"),
};

/// The type of the login session logind makes for a unit's session
/// (`pam_systemd(8)`): `wayland` or `tty`.
pub const SESSION_TYPE: Variable = match Variable::new("XDG_SESSION_TYPE") {
    Ok(variable) => variable,
    Err(_) => panic!("XDG_SESSION_TYPE is a variable a unit sets"),
};

/// The desktop of the login session logind makes for a unit's session
/// (`pam_systemd(8)`): `atomos` for the desktop's and the greeter's.
pub const SESSION_DESKTOP: Variable = match Variable::new("XDG_SESSION_DESKTOP") {
    Ok(variable) => variable,
    Err(_) => panic!("XDG_SESSION_DESKTOP is a variable a unit sets"),
};

/// Where a program finds the compiled settings schemas
/// (`g_settings_schema_source_get_default`): the kit's beside Debian's.
pub const SCHEMA_DIRECTORY: Variable = match Variable::new("GSETTINGS_SCHEMA_DIR") {
    Ok(variable) => variable,
    Err(_) => panic!("GSETTINGS_SCHEMA_DIR is a variable a unit sets"),
};

/// GStreamer's ranks of its features by name (`GST_PLUGIN_FEATURE_RANK`,
/// gst-running(1)): `NONE` for each decoder no player may autoplug
/// (R22.18).
pub const DECODER_RANKS: Variable = match Variable::new("GST_PLUGIN_FEATURE_RANK") {
    Ok(variable) => variable,
    Err(_) => panic!("GST_PLUGIN_FEATURE_RANK is a variable a unit sets"),
};

/// The accessibility backend a GTK 4 program chooses (`GTK_A11Y`, GTK's
/// "Running and debugging GTK applications"): AT-SPI where nothing says
/// otherwise, `none` for none ([`NO_ACCESSIBILITY`]).
pub const TOOLKIT_ACCESSIBILITY: Variable = match Variable::new("GTK_A11Y") {
    Ok(variable) => variable,
    Err(_) => panic!("GTK_A11Y is a variable a unit sets"),
};

/// GTK 4 without its accessibility backend, as every GTK program of a
/// person's session and the login screen is started, for two reasons. The
/// session offers no accessibility: no accessibility bus and no AT-SPI
/// bridge (the owner, D-20261226-1638), and an element tree leaves an app
/// only to atomos-mcp (D-20261231-2118-11). And a GTK program with AT-SPI
/// asks whoever owns `org.a11y.Bus` on its session bus for the
/// accessibility bus's address, at each start, trusts the answer, and
/// hands its element tree and its actions to whatever it connects to
/// there; with nothing of the image owning that name, any program of the
/// person's may own it, read what she types into the shell's search and
/// act as the shell's panel (attack-r62-1, proven on the desktop image).
/// GTK's own switch, which leaves with the last GTK program (decision
/// 0393).
pub const NO_ACCESSIBILITY: (Variable, &str) = (TOOLKIT_ACCESSIBILITY, "none");

/// The variable Chromium's binary holds by the name
/// `ACCESSIBILITY_ENABLED`, which decides, as measured, whether it asks
/// whoever owns `org.a11y.Bus` if accessibility is on
/// ([`NO_PLATFORM_ACCESSIBILITY`]): measured on Chromium 156, not read in
/// its code.
pub const PLATFORM_ACCESSIBILITY: Variable = match Variable::new("ACCESSIBILITY_ENABLED") {
    Ok(variable) => variable,
    Err(_) => panic!("ACCESSIBILITY_ENABLED is a variable a unit sets"),
};

/// Chromium without its platform's accessibility, for the reasons
/// [`NO_ACCESSIBILITY`] gives. Measured on the desktop image (accessbusclosed's
/// census, with a program of the person's holding `org.a11y.Bus` and saying
/// accessibility is on): without it, Chromium asks that holder whether
/// accessibility is on (`org.a11y.Status`'s `IsEnabled`) and, told yes, for the
/// accessibility bus's address, where AT-SPI's bridge would hand it the
/// browser's element tree -- `NO_AT_BRIDGE=1` changes none of that; with it,
/// Chromium asks nothing. That `0` keeps it from asking is measured on Chromium
/// 156, not read in its code; the measurement is the switch's warrant (the
/// coordinator, 2027-01-01). A Chromium that reads it otherwise fails the
/// desktop session's QEMU claim (REQ-BUS-176), which holds the name and starts
/// Chromium with the list, on an image built from Debian's archive as it stands
/// at each run. It leaves with Chromium's own confinement of its bus
/// (06-browserconfine) or with the name kept from every connection
/// (06-buslauncher), whichever holds it first.
pub const NO_PLATFORM_ACCESSIBILITY: (Variable, &str) = (PLATFORM_ACCESSIBILITY, "0");

/// The compositor's socket a Wayland client connects to, by its name in
/// the runtime directory (`wl_display_connect(3)`).
pub const WAYLAND_DISPLAY: Variable = match Variable::new("WAYLAND_DISPLAY") {
    Ok(variable) => variable,
    Err(_) => panic!("WAYLAND_DISPLAY is a variable a unit sets"),
};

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
pub const SOFTWARE_RASTERISER: (Variable, &str) = (
    match Variable::new("GALLIUM_DRIVER") {
        Ok(variable) => variable,
        Err(_) => panic!("GALLIUM_DRIVER is a variable a unit sets"),
    },
    "softpipe",
);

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
pub const MESA_ENVIRONMENT: [(Variable, &str); 1] = [(
    match Variable::new("MESA_SHADER_CACHE_DISABLE") {
        Ok(variable) => variable,
        Err(_) => panic!("MESA_SHADER_CACHE_DISABLE is a variable a unit sets"),
    },
    "true",
)];

/// Where Mesa keeps the shaders a GPU's driver compiled for a program, to
/// take them from at its next start rather than compile them again
/// (`MESA_SHADER_CACHE_DIR`): said where the program's unit gives it a
/// place of its own for them that no other process of its account reaches
/// by a path -- the overview's (measurement 0588), whose start compiles
/// 1.47 times the processor time without them. Never a place of the home,
/// which every process of the person's may fill
/// ([`atomos_programs::SHELL_HOME_PLACES`]).
pub const SHADER_CACHE: Variable = match Variable::new("MESA_SHADER_CACHE_DIR") {
    Ok(variable) => variable,
    Err(_) => panic!("MESA_SHADER_CACHE_DIR is a variable a unit sets"),
};

/// The most Mesa keeps in a program's [`SHADER_CACHE`]
/// (`MESA_SHADER_CACHE_MAX_SIZE`), past which it takes away what was used
/// least lately: 16 MiB, twelve times what the overview's first start keeps
/// on the desktop's QEMU machine drawn with virgl (1,325,140 bytes,
/// measurement 0588) -- a GPU's own driver keeps its machine code beside
/// what virgl keeps -- and a bound on the memory it takes there, as `/run`
/// is memory, smaller than `/var`: a small share of what `/run` holds at
/// most, which the desktop's QEMU test says beside it.
pub const SHADER_CACHE_BOUND: (Variable, &str) = (
    match Variable::new("MESA_SHADER_CACHE_MAX_SIZE") {
        Ok(variable) => variable,
        Err(_) => panic!("MESA_SHADER_CACHE_MAX_SIZE is a variable a unit sets"),
    },
    "16M",
);

impl Session {
    /// The variables its unit takes out of its program's environment once
    /// PAM has set its own (`UnsetEnvironment=`): [`SESSION_UNSET`], and
    /// for a compositor [`COMPOSITOR_UNSET`] besides.
    #[must_use]
    pub fn unset(&self) -> Vec<&'static str> {
        let mut names = SESSION_UNSET.map(Variable::word).to_vec();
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
    pub(crate) fn confined(&self) -> Vec<Line> {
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
        // holds of the seat is what logind hands over; the GPUs' nodes are
        // there for Mesa to name their drivers by, the cards' refused to it
        // and the render nodes, which set no mode -- not its console, which
        // its holder holds (decision 0293, rule 2). Not the input, the
        // machine's disks, its memory or anything else plugged in (Q-154).
        // How Mesa draws in that confinement follows from it, and is said
        // with it ([`MESA_ENVIRONMENT`]).
        match self.screen {
            Screen::NodesFromLogind => {
                let nodes: Vec<String> = drawing_nodes().map(|node| format!("-{node}")).collect();
                let mut lines = vec![
                    Line::directive("PrivateDevices", "yes"),
                    Line::directive("BindPaths", nodes.join(" ")),
                ];
                lines.extend(MESA_ENVIRONMENT.iter().map(|(name, value)| {
                    Line::directive("Environment", format!("{name}={value}"))
                }));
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
pub fn console_held(console: u8) -> Vec<Line> {
    let mut lines = vec![Line::directive("TTYPath", format!("/dev/tty{console}"))];
    lines.extend(
        ["TTYReset", "TTYVHangup", "TTYVTDisallocate"]
            .into_iter()
            .map(|directive| Line::directive(directive, "yes")),
    );
    lines.extend([
        Line::directive("StandardInput", "tty-fail"),
        Line::directive("StandardOutput", "journal"),
        Line::directive("StandardError", "journal"),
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
pub(crate) fn console_reached(console: u8) -> Vec<Line> {
    vec![
        Line::directive("DeviceAllow", format!("/dev/tty{console} rw")),
        Line::directive("PrivateDevices", "yes"),
        Line::directive("BindPaths", format!("/dev/tty{console}")),
    ]
}

impl PersonSockets {
    /// The binding that shows the person's sockets to a program, alone of
    /// their runtime directory, as its unit says it: one line, each socket
    /// a path of it.
    pub(crate) fn binding(&self) -> Line {
        let runtime = format!("/run/user/{}", self.uid);
        let pipewire = self.pipewire.as_ref().map_or_else(String::new, |pipewire| {
            format!(" -{runtime}/pipewire-0:{pipewire}")
        });
        Line::directive(
            "BindReadOnlyPaths",
            format!("-{runtime}/bus:{}{pipewire}", self.bus),
        )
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
    /// ([`ProgramManifest::person_sockets`](crate::ProgramManifest::person_sockets)).
    pub runtime: bool,
}

impl PersonsOwn {
    /// The variables a program of the session finds what it sees by, below
    /// `at`, the unit's own runtime directory: its runtime directory and its
    /// bus, where it sees them, and the base directory of each place's,
    /// once. The bus's address holds `at` as it is, which the unit writer
    /// holds to the bytes a D-Bus address carries unescaped.
    #[must_use]
    pub fn environment(&self, at: &str) -> Vec<(String, String)> {
        let mut variables = Vec::new();
        if self.runtime {
            variables.extend([
                (RUNTIME_DIRECTORY.word().to_owned(), format!("{at}/runtime")),
                (
                    SESSION_BUS.word().to_owned(),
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
    pub fn binds(&self, at: &str) -> Vec<Line> {
        self.runtime
            .then(|| Line::directive("BindPaths", format!("/run/user/{}:{at}/runtime", self.uid)))
            .into_iter()
            .chain(self.places.iter().map(|place| {
                Line::directive(
                    if place.writes {
                        "BindPaths"
                    } else {
                        "BindReadOnlyPaths"
                    },
                    format!("-{}:{}", place.path(&self.home), place.seen_below(at)),
                )
            }))
            .collect()
    }
}

/// What every program of a person's graphical session is told of the
/// session by its environment (environ(7)): one typed list, rendered into
/// each unit that runs a program of the session -- a unit of the system's
/// manager in the person's session slice
/// ([`crate::ProgramManifest::environment`]) and, until the apps leave it,
/// a unit of the person's own manager; the compositor's unit, the session
/// itself, which makes the display, is told none of it -- so that the session
/// says each variable once and in one place; the one file the person's
/// manager alone reads (`environment.d(5)`), laid while a part of the
/// session still runs under that manager, is rendered from it too. Where the
/// program runs and what of the person's it sees is told by
/// [`PersonsOwn::environment`]; this is what the session is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEnvironment {
    /// The compositor's socket, by its path (`WAYLAND_DISPLAY`).
    pub display: String,
    /// Where the session's settings schemas are, the kit's beside
    /// Debian's (`GSETTINGS_SCHEMA_DIR`).
    pub schemas: String,
    /// GStreamer's ranks of the features no player may autoplug
    /// (`GST_PLUGIN_FEATURE_RANK`, R22.18).
    pub decoder_ranks: String,
}

impl SessionEnvironment {
    /// Each variable and its value, in a fixed order: the display, the
    /// session's type -- Wayland, the one atomos's sessions are --, the
    /// schemas, the ranks, and no accessibility in a GTK program
    /// ([`NO_ACCESSIBILITY`]) nor in Chromium
    /// ([`NO_PLATFORM_ACCESSIBILITY`]).
    #[must_use]
    pub fn variables(&self) -> Vec<(Variable, String)> {
        [
            (WAYLAND_DISPLAY, self.display.as_str()),
            (SESSION_TYPE, "wayland"),
            (SCHEMA_DIRECTORY, self.schemas.as_str()),
            (DECODER_RANKS, self.decoder_ranks.as_str()),
            NO_ACCESSIBILITY,
            NO_PLATFORM_ACCESSIBILITY,
        ]
        .into_iter()
        .map(|(variable, value)| (variable, value.to_owned()))
        .collect()
    }
}
