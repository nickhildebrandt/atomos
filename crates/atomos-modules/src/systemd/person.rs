// SPDX-License-Identifier: Apache-2.0

//! Units of a person's own service manager, `systemd --user`, which logind
//! starts beside every session of the person's (roadmap M12.1): what a
//! desktop session's apps run in.
//!
//! They are written where the image's units for every person's service
//! manager are, [`DIRECTORY`] under `/usr`, which only the image writes --
//! so that a service judging a caller by its unit may take the unit's file
//! for the image's (rulebook R22.35; decisions 0216 and 0239) -- and, like
//! every unit of atomos's, by this module alone (§5a). Each is the one
//! person's it is written for: every service manager reads that directory
//! -- root's at an SSH login, `nobody`'s for a probe -- and each unit holds
//! itself to its person with `ConditionUser=`, so that no other manager
//! starts the person's apps.
//!
//! The baseline of §12 is not theirs: a person's service manager runs as
//! the person, holds no right the person does not, and confines its units
//! only as far as an unprivileged manager can -- an app's own confinement
//! is the sandbox helper's (M22.3). What a unit lays on its program is
//! decided here and by what the program is, never by a caller's directive.
//! One directive of the baseline is left out, and only by what the program
//! is: `RestrictSUIDSGID=`, for a program that opens files beneath a
//! directory with `openat2(2)` (its row of the table of programs,
//! [`Program::opens_beneath`]), which is harmless in a unit of the
//! person's. What they are is a closed list of four, each said by what it
//! is for:
//!
//! - [`Unit::App`]: an app of the person's graphical session, a D-Bus
//!   service of its identifier, which the session bus starts for a
//!   launcher by D-Bus activation (decision 0239) and nothing starts at
//!   login, and which lays on itself all an unprivileged process may lay on
//!   itself -- written with the app's profile (Q-591), which the app's
//!   description carries and its unit's name and bus name are read from:
//!   one ID, said once;
//! - [`Unit::Infrastructure`]: a service of the session's infrastructure,
//!   a D-Bus service started by its name and, where its [`Starter`] says
//!   so, with the graphical session -- the Clocks' alarm service (decision
//!   0138) and the search service (decision 0205) with the session, the
//!   Secret Service (decision 0242) by its name alone -- which lays on
//!   itself all an unprivileged process may lay on itself, and, where it
//!   reaches no network, a filter that lets it open local sockets alone;
//! - [`Unit::HostSpawn`]: a service that starts the person's own programs
//!   outside an app's sandbox, for that app -- the Console's host-spawn
//!   service (DQ-23, roadmap M22.24) -- a D-Bus service started by its
//!   name alone, which lays on itself all an unprivileged process may and
//!   a system-call allow list besides ([`HOST_SPAWN_CONFINEMENT`]);
//! - [`Unit::Session`]: a desktop's session target and the graphical
//!   session bound to it, as `systemd.special(7)` has one, started by the
//!   session's display server once it serves (roadmap M0.203), never by a
//!   file watched for.
//!
//! What a session starts by itself is said by each unit's kind, and a
//! service of the session's infrastructure's [`Starter`], as [`written_by`]
//! writes its link: such a service whose starter is the graphical session,
//! with it; every other unit, an app and a host-spawn service among them,
//! by no target at all. The session's target names no unit it wants, so
//! that no list a builder fills can start an app at login: an app starts
//! when it is used -- by a launcher, a file opened in it, or another
//! program's activation -- and an app the person closed stays closed.

use atomos_app_profile::AppProfile;
use atomos_arguments::APP_SERVICE_NAME;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;
use atomos_program_manifest::{OPENS_BENEATH, PERSON_UMASK, SessionEnvironment, WRITE_XOR_EXECUTE};
use atomos_programs::Program;
use atomos_unit_file::written;

use crate::systemfile::SystemFile;

/// Where the image's units of every person's service manager are:
/// systemd's directory for a distribution's user units.
pub const DIRECTORY: &str = atomos_config::expectations::PERSON_UNITS;

/// The target every graphical session of the person's binds.
const GRAPHICAL: &str = "graphical-session.target";

/// The soft limit of open files an app starts with: systemd's own for every
/// service, and `select(2)`'s `FD_SETSIZE`, which a library that still
/// watches by it cannot pass. An app that needs more raises it itself, up
/// to [`APP_FILES`].
pub const APP_FILES_AT_START: u32 = 1024;

/// The most files an app may open, its hard limit (rulebook R22.64): what
/// Chromium, the app that asks most, raises its soft limit to (16,384 for
/// one of its processes, 8,192 for its browser; measurement 0497), so that
/// no app has less than it asks.
///
/// The bound is what an app can leave in flight, too. The kernel counts the
/// descriptors a user's processes have sent over Unix sockets and nobody
/// has received yet, one count for all of the user's processes and every
/// user namespace that maps them to the same ID, and refuses a sender
/// whose own soft limit that count has passed (`ETOOMANYREFS`, unix(7)).
/// An app runs as the person, as every program of the session does, so
/// one that sends descriptors into a socket nobody reads can stop each of
/// the person's programs whose soft limit lies below the count from
/// passing one: a window's buffers, a keymap, a file a portal hands. A
/// sender is let through while the count is at most its own soft limit,
/// so an app can bring it to [`APP_FILES`] and one message more,
/// [`APPS_IN_FLIGHT`], and no further; a second app adds nothing once the
/// first is there, as each is let through only below its own limit
/// (measured: one at 16,384 held 16,445, a second and a third none).
pub const APP_FILES: u32 = 16_384;

/// The most descriptors the apps can leave in flight together: their
/// limit and one message of the most descriptors a message carries
/// (`SCM_MAX_FD`), which the last send let through adds.
pub const APPS_IN_FLIGHT: u32 = APP_FILES + MESSAGE_DESCRIPTORS;

/// The most descriptors one message carries over a Unix socket, the
/// kernel's `SCM_MAX_FD` (unix(7)): written again here, as a module links
/// no system-call crate (§5), and held equal to the one system-call
/// crate's `MAX_DESCRIPTORS` by the tests.
pub const MESSAGE_DESCRIPTORS: u32 = 253;

/// The most descriptors a broker of the session -- the compositor, and the
/// bus -- leaves unread over all its connections together: written again
/// here, as a module links no system-call crate (§5), and held equal to the
/// one system-call crate's `IN_FLIGHT_BOUND` by the tests. What a broker
/// passes a connection that never reads stays on the broker's count, the
/// person's (measurement 0497, case G), so the session's limit stands above
/// the apps' hoard and two brokers' bound together. The compositor holds
/// it (`atomos_wayland::clients::passing`); the bus, on no image yet, holds
/// it once its one wait is epoll's, which alone tells a connection's
/// reading (roadmap M22.108, rulebook R22.64).
pub const BROKER_IN_FLIGHT: u32 = 16_384;

/// The soft and hard limit of open files of every program of the person's
/// session that must go on whatever the apps leave in flight (rulebook
/// R22.64): the shell's parts, the clipboard history, the session manager,
/// the session's infrastructure and the sound server's daemons, units of
/// the system's manager run as the person ([`crate::media::sound_units`])
/// -- every unit of the person's that is no app, but the compositor, whose
/// own is larger still, and the host-spawn service, whose shells are the
/// person's own programs and hold an app's. Above [`APPS_IN_FLIGHT`] and what the
/// compositor and the bus may carry for clients that never read,
/// [`BROKER_IN_FLIGHT`] each, so that each of them passes its descriptors
/// while the apps hold all they can; 65,536, the most the atomos bus takes
/// for itself (decision 0228). Not the session bus's today: that is
/// Debian's `dbus-daemon`, from `dbus-user-session` until the atomos bus
/// serves the session (row M22.39), whose unit no writer here lays, and
/// which raises its own soft limit to its hard one, 524,288 (measurement
/// 0497), but bounds nothing it passes a connection that never reads
/// (rulebook R22.64, what is left). Within the person's service manager's
/// own hard limit, `PERSON_MANAGER_FILES`.
pub const SESSION_FILES: u32 = {
    let files = 65_536;
    assert!(
        files > APPS_IN_FLIGHT + 2 * BROKER_IN_FLIGHT,
        "the session passes descriptors above the apps' hoard and what the brokers carry"
    );
    assert!(
        files <= PERSON_MANAGER_FILES,
        "within the person's service manager's hard limit"
    );
    files
};

/// The hard limit of open files of a person's service manager, and so the
/// most any unit of it may be given: systemd's for every service, 512 Ki
/// (`HIGH_RLIMIT_NOFILE`), which `user@.service` keeps. Where the apps and
/// the session's units move out of the person's manager to system units
/// with `User=` (decision D-20261223-0802, row M12.1), the bound they meet
/// is the system manager's `DefaultLimitNOFILE=`'s hard half, the same
/// 512 Ki by systemd's default, and this constant is to name that one then:
/// the order [`SESSION_FILES`] asserts holds against whichever manager
/// starts the units, and a hard limit lowered below it fails the build
/// here, not the session.
const PERSON_MANAGER_FILES: u32 = 512 << 10;

/// What an app and a service of the session's infrastructure lay on
/// themselves: all an unprivileged process may -- no new privileges, which
/// every filter after it needs, then no other personality, no realtime
/// scheduling, no set-user programs and the native system calls alone; and
/// the dynamic loader's variables unset, so that the manager's environment,
/// which any program of the person's sets (`systemctl --user
/// set-environment`), has the loader load no library into a unit a service
/// trusts by its name -- as the Console's host service trusts the Console's
/// (R22.35, M22.24). The module paths GLib, GTK, GStreamer and Mesa read
/// from the environment still reach it: M22.3's sandbox, which builds the
/// app's environment itself, ends those. The rest is the person's account:
/// what runs as the person reaches what the person may, until an app's own
/// confinement (M22.3).
const UNPRIVILEGED_BASELINE: &[(&str, &str)] = &[
    ("NoNewPrivileges", "yes"),
    ("LockPersonality", "yes"),
    ("RestrictRealtime", "yes"),
    // Left out for a program that opens beneath a directory alone
    // ([`baseline_of`]).
    ("RestrictSUIDSGID", "yes"),
    ("SystemCallArchitectures", "native"),
    ("UnsetEnvironment", "LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT"),
];

/// Why leaving `RestrictSUIDSGID=` out of a unit of the person's takes no
/// protection away: what it guards against, a set-user-ID or set-group-ID
/// file that grants its owner's user or group, is one any program of the
/// person's may make anyway, granting the person's own; and
/// `NoNewPrivileges=yes` keeps whatever the unit runs from gaining by one.
const HARMLESS_FOR_THE_PERSON: &str = "harmless for a unit of the person's, as a set-user-ID \
                                       or set-group-ID file it makes grants no more than the \
                                       person's own user and groups, which any program of \
                                       theirs may grant so anyway, and NoNewPrivileges=yes \
                                       keeps whatever it runs from gaining by one";

/// The unprivileged baseline as `program`'s unit says it, into `service`:
/// every directive of [`UNPRIVILEGED_BASELINE`], but `RestrictSUIDSGID=`
/// for a program that opens files beneath a directory with `openat2(2)`
/// ([`Program::opens_beneath`]), which systemd's rule for it answers
/// `ENOSYS` whole, said as left out and why.
fn baseline_of(service: &mut written::Part, program: &Program) {
    for (directive, value) in UNPRIVILEGED_BASELINE {
        if *directive == "RestrictSUIDSGID" && program.opens_beneath {
            service.comment(format!(
                "{directive}= left out: {OPENS_BENEATH}; {HARMLESS_FOR_THE_PERSON}."
            ));
        } else {
            service.directive(*directive, *value);
        }
    }
}

/// What a host-spawn service lays on itself beyond the baseline every unit
/// of a person's service manager has: what confines such a unit without a
/// namespace of its own -- seccomp's allow list of the calls a system
/// service makes and `memfd_secret(2)`, which systemd puts in no set and
/// every secret is kept in (the baseline's, decision 0156's amendment of
/// 2026-12-27), without the privileged ones and those that raise a
/// resource's limits, refused as `EPERM`, and the switches made of it --
/// the local sockets alone, no memory both written and run, no new
/// namespace, files the person's alone ([`PERSON_UMASK`]), and a kernel
/// keyring of its own, where a person's unit shares the manager's. No
/// namespace option: in a person's manager each puts the unit in a user
/// namespace of its own, where a process of root's reads as the overflow
/// user, and the Console's header would not say that a shell runs with
/// root's rights. `systemd-analyze security` scores the unit 5.7, which the
/// desktop module's oracle holds; 8.2 without the allow list and its
/// switches.
pub const HOST_SPAWN_CONFINEMENT: &[(&str, &str)] = &[
    ("RestrictAddressFamilies", "AF_UNIX"),
    ("MemoryDenyWriteExecute", "yes"),
    ("SystemCallFilter", "@system-service memfd_secret"),
    ("SystemCallFilter", "~@privileged @resources"),
    ("SystemCallErrorNumber", "EPERM"),
    ("RestrictNamespaces", "yes"),
    ("UMask", PERSON_UMASK),
    ("KeyringMode", "private"),
];

/// Why a host-spawn service's own places stay executable, said in its
/// unit beneath the calls that hold the rest: `NoExecPaths=` takes a mount
/// namespace, which in a person's service manager is a user namespace of
/// its own too, where root's processes read as the overflow user's
/// ([`HOST_SPAWN_CONFINEMENT`]). The way stays open for it: a file it
/// writes where it may, mapped executable, runs (archreview-r163 R163-3),
/// as a memory file's does in every unit
/// ([`atomos_program_manifest::WRITE_XOR_EXECUTE`]).
const PLACES_LEFT_EXECUTABLE: &[&str] = &[
    "NoExecPaths= is not said: it would put the unit in a user namespace of its own, where",
    "root's processes read as the overflow user's. Its /tmp, /var/tmp and /dev/shm are the",
    "login's, pam_namespace's, not executable; a file it writes in the person's home, mapped",
    "executable, runs, as a memory file's does in every unit, until SELinux refuses it --",
    "file execute on the spawn's writable types, 07-selinuxmanifest1 (archreview-r163 R163-3).",
];

/// Why an app's files are bounded: a comment line each, above its
/// `LimitNOFILE=`.
const APP_FILES_SAID: &[&str] = &[
    "What an app may open, and so what it can leave in flight over Unix",
    "sockets, which the kernel counts for all of the person's programs: below",
    "what the session's own programs may, so that they go on passing",
    "descriptors whatever an app holds (rulebook R22.64).",
];

/// Why a program of the session that must go on may open more: a comment
/// line each, above its `LimitNOFILE=`.
const SESSION_FILES_SAID: &[&str] = &[
    "Above what every app can leave in flight over Unix sockets, which the",
    "kernel counts for all of the person's programs: so that this one goes on",
    "passing descriptors whatever an app holds (rulebook R22.64).",
];

/// The limits of open files of an app, and of what else starts the
/// person's own programs as an app does, with their reason:
/// [`APP_FILES_AT_START`] and [`APP_FILES`].
fn app_files(service: &mut written::Part) {
    for line in APP_FILES_SAID {
        service.comment(*line);
    }
    service.directive("LimitNOFILE", format!("{APP_FILES_AT_START}:{APP_FILES}"));
}

/// The limits of open files of the host-spawn service: an app's, as the
/// shells it starts, which inherit them, are the person's own programs.
fn host_spawn_files(service: &mut written::Part) {
    service.comment("The shells it starts inherit these, as an app's own programs.");
    app_files(service);
}

/// The limit of open files of a program of the session that must go on,
/// with its reason: [`SESSION_FILES`].
fn session_files(service: &mut written::Part) {
    for line in SESSION_FILES_SAID {
        service.comment(*line);
    }
    service.directive("LimitNOFILE", SESSION_FILES.to_string());
}

/// Why an app unit is never started again once it ended: a comment line
/// each, above its `Restart=`.
const APP_ENDS: &[&str] = &[
    "Never started again once it ended: an app the person closed stays",
    "closed, and an end by a fault is said in the journal by its manager.",
];

/// What starts a service of the session's infrastructure
/// ([`Unit::Infrastructure`]): its name on the session bus, whose file the
/// service's module lays beside it, and, where the service must run
/// before anything calls it, the graphical session as well.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Starter {
    /// Its name on the session bus alone: nothing wants it, and a session
    /// that no program calls it in never starts it.
    BusName,
    /// Every graphical session of the person's as well, `because` it must
    /// run before it is asked (STD-PERF-13): a comment line each, above
    /// its slice, and the whole beside the target that starts it, as
    /// `X-AtomosStartedBecause=` ([`super::STARTED_BECAUSE`]). Never none
    /// ([`install`]).
    GraphicalSession {
        /// Why it runs before it is asked.
        because: Vec<String>,
    },
}

/// A unit of a person's service manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unit {
    /// An app of the person's graphical session, `app-<identifier>.service`
    /// in `app.slice`, named by systemd's convention for an app's unit
    /// through the one function every service that tells an app by its
    /// unit reads the name back with (`atomos_app_id::app_unit`): a D-Bus
    /// service that owns its identifier on the session bus (`Type=dbus`),
    /// which the bus starts by the unit for a launcher's call (decision
    /// 0239), and nothing else starts. Its program runs as a `GApplication`
    /// service (`--gapplication-service`, the switch every app's tree takes,
    /// `atomos_arguments::APP_SERVICE`; decision 0239's consequence once
    /// the session no longer starts every app): started by the bus, it
    /// shows the window its first call asks -- `Activate` its window,
    /// `Open` the file's -- and no other. Stopped with the graphical
    /// session, and never started again once it ended, however it ended:
    /// an app the person closed stays closed, and an end by a fault is the
    /// journal's to say, as its service manager says it (decision
    /// D-20261223-0423-2: detect and warn). What follows a crash is the one
    /// restart form of the session's, which the owner has not yet decided.
    /// Its profile is written beside it, read-only at its place
    /// (`atomos_app_profile`).
    App {
        /// The app's profile: its ID -- its unit's name's, and its name on
        /// the session bus -- and its rights, which the sandbox, the bus's
        /// launcher and the firewall read (Q-591).
        profile: AppProfile,
        /// What it is, for whoever lists the units.
        description: String,
        /// Its program, by its row of the table of programs: started by its
        /// path, with no arguments -- the unit runs it as a `GApplication`
        /// service -- and walled by what it is.
        program: &'static Program,
    },
    /// A service of the session's infrastructure, `<name>.service` in
    /// `session.slice`, where `systemd.special(7)` has the session's
    /// essential services: a D-Bus service that owns `bus_name` on the
    /// session bus, started as its [`Starter`] says, stopped with the
    /// graphical session, and started again where it failed.
    Infrastructure {
        /// Its name, without `.service`.
        name: String,
        /// What it is.
        description: String,
        /// The name it owns on the session bus (`Type=dbus`).
        bus_name: String,
        /// Its program, by its row of the table of programs: started by its
        /// path, and walled by what it is.
        program: &'static Program,
        /// The words it is started with after its program, each handed to
        /// it as it stands.
        arguments: Vec<String>,
        /// Whether it opens local sockets alone (`AF_UNIX`), the session
        /// bus's among them, and none of a network's: one that reaches no
        /// network.
        local_sockets_only: bool,
        /// Whether none of its memory leaves it, for a swap device, the
        /// kernel's compressed cache of one or a core dump -- a unit that
        /// holds the person's secrets: the one rule a system unit that
        /// holds a key follows too, by the same name
        /// ([`atomos_program_manifest::Limits::unswapped`]).
        unswapped: bool,
        /// What starts it.
        starter: Starter,
    },
    /// A service that starts the person's own programs outside an app's
    /// sandbox, for that app: `<name>.service`, in `app.slice` as a
    /// person's service is by default, a D-Bus service that owns
    /// `bus_name` (`Type=dbus`), started by its name alone -- nothing wants
    /// it -- and ending by itself once idle. It runs nothing itself: it
    /// asks the person's service manager to start each program as a unit
    /// of its own, so it is confined by the baseline every unit of a
    /// person's service manager has and [`HOST_SPAWN_CONFINEMENT`]
    /// besides. Not started again: the bus starts it on the next call.
    HostSpawn {
        /// Its name, without `.service`.
        name: String,
        /// What it is.
        description: String,
        /// The name it owns on the session bus (`Type=dbus`).
        bus_name: String,
        /// Its program, by its row of the table of programs: started by its
        /// path, with no arguments, and walled by what it is.
        program: &'static Program,
    },
    /// A desktop's session target, with the graphical session bound to it:
    /// started, it starts the graphical session, and with it each service
    /// of the session's infrastructure; it wants no unit of its own, so
    /// that no app is started with it.
    Session {
        /// Its name, without `.target`.
        name: String,
        /// What it is.
        description: String,
    },
}

impl Unit {
    /// Its file's name: its name and its kind.
    #[must_use]
    pub fn file(&self) -> String {
        match self {
            Self::App { profile, .. } => atomos_app_id::app_unit(profile.app.as_str()),
            Self::Infrastructure { name, .. } | Self::HostSpawn { name, .. } => {
                format!("{name}.service")
            }
            Self::Session { name, .. } => format!("{name}.target"),
        }
    }

    /// The target that starts it, where one does: a service of the
    /// session's infrastructure whose starter is the graphical session,
    /// with it. Every other unit is started by no target: an app and a
    /// service started by its bus name by their use alone, through the bus.
    fn started_with(&self) -> Option<&'static str> {
        match self {
            Self::Infrastructure {
                starter: Starter::GraphicalSession { .. },
                ..
            } => Some(GRAPHICAL),
            Self::Infrastructure {
                starter: Starter::BusName,
                ..
            }
            | Self::App { .. }
            | Self::HostSpawn { .. }
            | Self::Session { .. } => None,
        }
    }

    /// The unit file's text, of `person`'s service manager alone, a program
    /// of it told the session's `environment`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`], naming its file, for a name, a value or a
    /// comment the text of a unit cannot carry as it is.
    pub(crate) fn render(
        &self,
        person: &str,
        environment: &SessionEnvironment,
    ) -> Result<String, Error> {
        super::text_or_refusal(&self.written(person, environment), &self.file())
    }

    /// The unit file, of `person`'s service manager alone, a program of it
    /// told the session's `environment`: its typed form.
    fn written(&self, person: &str, environment: &SessionEnvironment) -> written::Unit {
        let mut about = described(self.description(), person);
        let mut service = written::Part::new("Service");
        match self {
            Self::App {
                profile, program, ..
            } => {
                about.directive("PartOf", GRAPHICAL);
                service
                    .directive("Type", "dbus")
                    .directive("BusName", profile.app.as_str());
                started(
                    &mut service,
                    &[program.path.to_owned(), format!("--{APP_SERVICE_NAME}")],
                    environment,
                );
                service.directive("Slice", "app.slice");
                for line in APP_ENDS {
                    service.comment(*line);
                }
                service.directive("Restart", "no");
                baseline_of(&mut service, program);
                app_files(&mut service);
            }
            Self::Infrastructure {
                bus_name,
                program,
                arguments,
                local_sockets_only,
                unswapped,
                starter,
                ..
            } => {
                about
                    .directive("PartOf", GRAPHICAL)
                    .directive("After", GRAPHICAL);
                let argv: Vec<String> = std::iter::once(program.path.to_owned())
                    .chain(arguments.iter().cloned())
                    .collect();
                service
                    .directive("Type", "dbus")
                    .directive("BusName", bus_name.as_str());
                started(&mut service, &argv, environment);
                if let Starter::GraphicalSession { because } = starter {
                    for line in because {
                        service.comment(line.as_str());
                    }
                }
                service
                    .directive("Slice", "session.slice")
                    .directive("Restart", "on-failure");
                baseline_of(&mut service, program);
                if *local_sockets_only {
                    // A filter of the system calls, as the baseline's are,
                    // which no new privileges lets an unprivileged manager
                    // lay: a socket of any other family refused.
                    service.directive("RestrictAddressFamilies", "AF_UNIX");
                }
                session_files(&mut service);
                if *unswapped {
                    // Limits an unprivileged manager sets as well: the
                    // memory controller is the person's manager's to use
                    // (`Delegate=` of `user@.service`), and a resource limit
                    // only falls.
                    for (directive, value) in super::UNSWAPPED {
                        service.directive(directive, value);
                    }
                }
            }
            Self::HostSpawn {
                bus_name, program, ..
            } => {
                service
                    .directive("Type", "dbus")
                    .directive("BusName", bus_name.as_str());
                started(&mut service, &[program.path.to_owned()], environment);
                baseline_of(&mut service, program);
                for (directive, value) in HOST_SPAWN_CONFINEMENT {
                    service.directive(*directive, *value);
                }
                // What holds its `MemoryDenyWriteExecute=yes` of what
                // every system unit holds it by (`WRITE_XOR_EXECUTE`): the
                // refused calls, after every call it is allowed.
                for (directive, value) in WRITE_XOR_EXECUTE {
                    if *directive == "SystemCallFilter" {
                        service.directive(*directive, *value);
                    }
                }
                for line in PLACES_LEFT_EXECUTABLE {
                    service.comment(*line);
                }
                host_spawn_files(&mut service);
            }
            Self::Session { .. } => {
                about.directive("BindsTo", GRAPHICAL);
            }
        }
        let mut unit = written::Unit::new();
        unit.push(about);
        if !matches!(self, Self::Session { .. }) {
            unit.push(service);
        }
        if let Some(installed) = self.installed() {
            unit.push(installed);
        }
        unit
    }

    /// What it is, for whoever lists the units.
    fn description(&self) -> &str {
        match self {
            Self::App { description, .. }
            | Self::Infrastructure { description, .. }
            | Self::HostSpawn { description, .. }
            | Self::Session { description, .. } => description,
        }
    }

    /// What starts it with the session, and why, as its `[Install]`
    /// section says them, where anything does.
    fn installed(&self) -> Option<written::Part> {
        let target = self.started_with()?;
        let mut part = written::Part::new("Install");
        part.directive("WantedBy", target);
        if let Some(because) = self.started_because() {
            part.directive(super::STARTED_BECAUSE, because);
        }
        Some(part)
    }

    /// Why it starts with the session, in one line, where it does and says
    /// why: an [`Unit::Infrastructure`]'s reason, its lines joined.
    fn started_because(&self) -> Option<String> {
        match self {
            Self::Infrastructure {
                starter: Starter::GraphicalSession { because },
                ..
            } if !because.is_empty() => Some(
                because
                    .iter()
                    .map(|line| line.trim())
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            Self::Infrastructure { .. }
            | Self::App { .. }
            | Self::Session { .. }
            | Self::HostSpawn { .. } => None,
        }
    }
}

/// What a unit started with the session cannot say of why, if anything
/// (STD-PERF-13): no reason at all, or one that is no line a unit says as
/// it stands.
fn unit_unstarted(unit: &Unit) -> Option<String> {
    let Unit::Infrastructure {
        starter: Starter::GraphicalSession { .. },
        ..
    } = unit
    else {
        return None;
    };
    let Some(because) = unit.started_because() else {
        return Some(
            "it starts with every graphical session of the person's and says no reason why: a \
             service of the session's infrastructure says why it is one (STD-PERF-13)"
                .to_owned(),
        );
    };
    (!super::is_reason(&because)).then(|| {
        format!(
            "it starts with every graphical session for {because:?}, which is no reason one \
                 line of a unit says as it stands (STD-PERF-13)"
        )
    })
}

/// The `[Unit]` section every unit of `person`'s opens with: its
/// `description`, a `%` in it written as systemd reads it, and the person
/// whose manager alone starts it.
fn described(description: &str, person: &str) -> written::Part {
    let mut part = written::Part::new("Unit");
    part.directive("Description", written::literal(description))
        .directive("ConditionUser", person);
    part
}

/// The program `argv` it starts (`ExecStart=`), told the session's
/// `environment`.
fn started(service: &mut written::Part, argv: &[String], environment: &SessionEnvironment) {
    service.directive("ExecStart", written::command_line(argv));
    told(service, environment);
}

/// The session's `environment`, a line of `Environment=` each, written
/// so that systemd hands each variable its value as it stands.
fn told(service: &mut written::Part, environment: &SessionEnvironment) {
    for (name, value) in environment.variables() {
        service.directive(
            "Environment",
            written::quoted(&format!("{name}={value}"), false),
        );
    }
}

/// Where the link is that starts `unit` with `target`.
fn link(target: &str, unit: &Unit) -> String {
    format!("{DIRECTORY}/{target}.wants/{}", unit.file())
}

/// What [`install`] writes for `unit`: its file, its link where a target
/// starts it, and an app's profile.
#[must_use]
pub fn written_by(unit: &Unit) -> Vec<Place> {
    std::iter::once(Place::path(format!("{DIRECTORY}/{}", unit.file())))
        .chain(
            unit.started_with()
                .map(|target| Place::path(link(target, unit))),
        )
        .chain(profile(unit).map(|(_, file)| Place::path(file.path)))
        .collect()
}

/// The profile of `unit` and its file, where it is an app's: written at
/// the profile's place as it is, with no header of a configuration file's,
/// as its first line names its format alone (Q-535).
fn profile(unit: &Unit) -> Option<(&AppProfile, SystemFile)> {
    match unit {
        Unit::App { profile, .. } => Some((
            profile,
            SystemFile {
                path: profile.place(),
                contents: profile.text(),
                because: format!("the app profile of {} (Q-591)", profile.app),
            },
        )),
        Unit::Infrastructure { .. } | Unit::HostSpawn { .. } | Unit::Session { .. } => None,
    }
}

/// Writes `unit` for `person`'s service manager, a program of it told the
/// session's `environment`, and links it where a target starts it --
/// relatively, as systemctl links a unit beside its target's directory.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit started with the session that says no
/// reason a unit says, a program not named by its path, or what else the
/// text of a unit cannot carry as it is; where the file or the link cannot
/// be written in the image.
pub fn install(
    rootfs: &mut Rootfs,
    person: &str,
    unit: &Unit,
    environment: &SessionEnvironment,
) -> Result<(), Error> {
    let file = unit.file();
    if let Some(problem) = unit_unstarted(unit) {
        return Err(Error::Unsupported {
            module: super::ID,
            problem: format!("{file}: {problem}"),
        });
    }
    if let Unit::App { program, .. }
    | Unit::Infrastructure { program, .. }
    | Unit::HostSpawn { program, .. } = unit
    {
        // Named by its path, and written escaped as a service's command is
        // ([`written::command_line`]): one word, whatever it holds.
        if let Some(problem) = super::sayable::not_by_its_path(&[program.path]) {
            return Err(Error::Unsupported {
                module: super::ID,
                problem: format!("{file}: {problem}"),
            });
        }
    }
    let contents = unit.render(person, environment)?;
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{file}"),
            contents,
            because: format!("{file}, a unit of {person}'s service manager"),
        },
    )?;
    if let Some(target) = unit.started_with() {
        super::link_unit(rootfs, &link(target, unit), &format!("../{file}")).map_err(|source| {
            Error::tree(super::ID, format!("starting {file} with {target}"), source)
        })?;
    }
    if let Some((laid, file)) = profile(unit) {
        lay(rootfs, laid, &file)?;
    }
    Ok(())
}

/// Lays `file`, the profile `laid`'s, once the one reader the machine reads
/// it by (Q-591) reads it back as that app's -- so that no image holds a
/// profile its readers refuse.
///
/// # Errors
///
/// Where the reader refuses it, which is the build's error, not the
/// configuration's; and where it cannot be written in the image.
fn lay(rootfs: &mut Rootfs, laid: &AppProfile, file: &SystemFile) -> Result<(), Error> {
    atomos_app_profile::read(&file.contents, &laid.app).map_err(unread(&laid.app))?;
    crate::systemfile::install_value(rootfs, file)
}

/// The build's refusal of the profile of `app` its own writer wrote and its
/// reader refuses: made before the reading, as the one place the refusal
/// is said.
fn unread(app: &atomos_app_id::AppId) -> impl FnOnce(atomos_app_profile::Error) -> Error {
    let problem = format!("the build wrote the app profile of {app}, which its one reader refuses");
    move |why| Error::Unsupported {
        module: super::ID,
        problem: format!("{problem}: {why}"),
    }
}

#[cfg(test)]
mod tests {
    //! Each kind of a person's unit, as written; what an image holds of them
    //! is the desktop module's tests'.

    use atomos_app_profile::AppProfile;
    use atomos_modulekit::effects::Place;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_program_manifest::SessionEnvironment;
    use atomos_programs::Program;

    use super::{Starter, Unit, install, written_by};

    /// A session's environment of the tests' own: a display whose path
    /// holds a space and a percent sign, which systemd reads quoted and
    /// doubled.
    fn told() -> SessionEnvironment {
        SessionEnvironment {
            display: "/run/the desk/wayland-1".to_owned(),
            schemas: "/usr/share/100%".to_owned(),
            decoder_ranks: "vp8dec:NONE".to_owned(),
        }
    }

    /// What [`told`] renders into every program's unit.
    const TOLD: &str = "Environment=\"WAYLAND_DISPLAY=/run/the desk/wayland-1\"\n\
                        Environment=XDG_SESSION_TYPE=wayland\n\
                        Environment=GSETTINGS_SCHEMA_DIR=/usr/share/100%%\n\
                        Environment=GST_PLUGIN_FEATURE_RANK=vp8dec:NONE\n\
                        Environment=GTK_A11Y=none\n\
                        Environment=ACCESSIBILITY_ENABLED=0\n";

    /// The unprivileged baseline's lines as a unit of a program that opens
    /// nothing beneath a directory says them.
    const WHOLE: &str = "NoNewPrivileges=yes\nLockPersonality=yes\nRestrictRealtime=yes\n\
                         RestrictSUIDSGID=yes\nSystemCallArchitectures=native\n\
                         UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT\n";

    /// Requirement: each unit of a person's says what it is for and nothing
    /// else (decisions 0138, 0205, 0239; rulebook R22.46, R22.63).
    /// Technique: one case per kind, a service of the session's
    /// infrastructure with no words after its program (one with words is
    /// the next test's). Oracle: systemd.unit(5)'s `%%` for a percent sign,
    /// systemd.service(5), and systemd.special(7)'s `session.slice` and
    /// `graphical-session.target`.
    #[test]
    fn each_unit_of_a_person_s_is_written_as_what_it_is_for() {
        // An app: a service of the bus, run as a GApplication service, in
        // no target's wants, and never started again once it ended.
        let app = Unit::App {
            profile: AppProfile::new("de.ts13.atomos.Clocks".parse().expect("an app's ID")),
            description: "Clocks, 100%".to_owned(),
            program: &atomos_programs::CLOCKS,
        };
        assert_eq!(app.file(), "app-de.ts13.atomos.Clocks.service");
        assert_eq!(
            app.render("ada", &told()).expect("it says itself"),
            format!(
                "[Unit]\nDescription=Clocks, 100%%\nConditionUser=ada\n\
                 PartOf=graphical-session.target\n\n\
                 [Service]\nType=dbus\nBusName=de.ts13.atomos.Clocks\n\
                 ExecStart=/usr/bin/atomos-clocks --gapplication-service\n{TOLD}\
                 Slice=app.slice\n\
                 # Never started again once it ended: an app the person closed stays\n\
                 # closed, and an end by a fault is said in the journal by its manager.\n\
                 Restart=no\n{WHOLE}\
                 # What an app may open, and so what it can leave in flight over Unix\n\
                 # sockets, which the kernel counts for all of the person's programs: below\n\
                 # what the session's own programs may, so that they go on passing\n\
                 # descriptors whatever an app holds (rulebook R22.64).\n\
                 LimitNOFILE=1024:16384\n"
            )
        );
        assert_eq!(app.started_with(), None);
        assert_eq!(
            written_by(&app),
            [
                Place::path("/usr/lib/systemd/user/app-de.ts13.atomos.Clocks.service"),
                Place::path("/usr/share/atomos/app-profiles/de.ts13.atomos.Clocks.yaml"),
            ]
        );
        let infrastructure = Unit::Infrastructure {
            name: "alarms".to_owned(),
            description: "Alarms, 100%".to_owned(),
            bus_name: "de.ts13.Alarms".to_owned(),
            program: &atomos_programs::CLOCKS_ALARMS,
            arguments: Vec::new(),
            local_sockets_only: false,
            unswapped: false,
            starter: Starter::GraphicalSession {
                because: vec!["Where the broker looks.".to_owned()],
            },
        };
        assert_eq!(infrastructure.file(), "alarms.service");
        assert_eq!(
            infrastructure
                .render("ada", &told())
                .expect("it says itself"),
            format!(
                "[Unit]\nDescription=Alarms, 100%%\nConditionUser=ada\n\
                 PartOf=graphical-session.target\nAfter=graphical-session.target\n\n\
                 [Service]\nType=dbus\nBusName=de.ts13.Alarms\n\
                 ExecStart=/usr/lib/atomos/atomos-clocks-alarms\n{TOLD}\
                 # Where the broker looks.\nSlice=session.slice\nRestart=on-failure\n\
                 {WHOLE}\
                 # Above what every app can leave in flight over Unix sockets, which the\n\
                 # kernel counts for all of the person's programs: so that this one goes on\n\
                 # passing descriptors whatever an app holds (rulebook R22.64).\n\
                 LimitNOFILE=65536\n\n\
                 [Install]\nWantedBy=graphical-session.target\n\
                 X-AtomosStartedBecause=Where the broker looks.\n"
            )
        );
        assert_eq!(
            infrastructure.started_with(),
            Some("graphical-session.target")
        );
        assert_eq!(
            written_by(&infrastructure),
            [
                Place::path("/usr/lib/systemd/user/alarms.service"),
                Place::path("/usr/lib/systemd/user/graphical-session.target.wants/alarms.service"),
            ]
        );
    }

    /// A service of the session's infrastructure whose one starter is its
    /// bus name (the Secret Service's, decision 0242 as amended
    /// 2027-01-01): written as its service alone, and laid as its file
    /// alone. Technique: partition (the other starter of
    /// [`each_unit_of_a_person_s_is_written_as_what_it_is_for`]). Oracle:
    /// systemd.unit(5) -- a unit no `[Install]` section and no link names
    /// is started by what asks for it, here its bus file.
    #[test]
    fn a_service_started_by_its_bus_name_alone_is_wanted_by_no_target() {
        let called = Unit::Infrastructure {
            name: "secrets".to_owned(),
            description: "Secrets".to_owned(),
            bus_name: "org.freedesktop.secrets".to_owned(),
            program: &atomos_programs::SECRET_SERVICE,
            arguments: Vec::new(),
            local_sockets_only: false,
            unswapped: false,
            starter: Starter::BusName,
        };
        assert_eq!(
            called.render("ada", &told()).expect("it says itself"),
            format!(
                "[Unit]\nDescription=Secrets\nConditionUser=ada\n\
                 PartOf=graphical-session.target\nAfter=graphical-session.target\n\n\
                 [Service]\nType=dbus\nBusName=org.freedesktop.secrets\n\
                 ExecStart=/usr/lib/atomos/atomos-secret-service\n{TOLD}\
                 Slice=session.slice\nRestart=on-failure\n\
                 {WHOLE}\
                 # Above what every app can leave in flight over Unix sockets, which the\n\
                 # kernel counts for all of the person's programs: so that this one goes on\n\
                 # passing descriptors whatever an app holds (rulebook R22.64).\n\
                 LimitNOFILE=65536\n"
            )
        );
        assert_eq!(called.started_with(), None);
        assert_eq!(
            written_by(&called),
            [Place::path("/usr/lib/systemd/user/secrets.service")]
        );
        // Laid with no reason, as no session starts it: its file alone.
        let mut rootfs = Rootfs::new();
        install(&mut rootfs, "ada", &called, &told()).expect("laid");
        assert_eq!(
            rootfs
                .placed_units()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["usr/lib/systemd/user/secrets.service"]
        );
    }

    /// Verifies: REQ-BOOT-231, R22.64. Technique: partition. Oracle:
    /// systemd.service(5) and systemd.exec(5).
    ///
    /// A host-spawn service says what it is for, lays the confinement of a
    /// unit without a namespace of its own (DQ-23, roadmap M22.24), and
    /// holds the shells it starts to an app's limits of open files, as
    /// they are the person's own programs. One unit, read back whole.
    #[test]
    fn a_host_spawn_service_is_written_as_what_it_is_for() {
        // The figures written again here are the one system-call crate's.
        assert_eq!(
            usize::try_from(super::MESSAGE_DESCRIPTORS).expect("a usize"),
            atomos_syscall::net::MAX_DESCRIPTORS
        );
        assert_eq!(
            usize::try_from(super::BROKER_IN_FLIGHT).expect("a usize"),
            atomos_syscall::net::IN_FLIGHT_BOUND
        );
        let spawn = Unit::HostSpawn {
            name: "spawn".to_owned(),
            description: "Shells, 100%".to_owned(),
            bus_name: "de.ts13.Spawn".to_owned(),
            program: &atomos_programs::CONSOLE_HOST,
        };
        assert_eq!(spawn.file(), "spawn.service");
        assert_eq!(
            spawn.render("ada", &told()).expect("it says itself"),
            spawn_written()
        );
        // Started by its name alone: nothing links it to a target.
        assert_eq!(
            written_by(&spawn),
            [Place::path("/usr/lib/systemd/user/spawn.service")]
        );
    }

    /// Verifies: M4.346 -- the programs a person's host spawn starts, where
    /// a person may run Node.js, are refused the memory protection key only
    /// where nothing is compiled: the confinement keeps
    /// `MemoryDenyWriteExecute`, and its filters grant no call of `@pkey`.
    /// Technique: one case, the confinement read whole. Oracle: systemd
    /// 263's `@system-service`, which holds no call of `@pkey`, and Node.js
    /// 20.19.2 under the directive on Debian 13, which compiles nothing.
    /// Escape: ESC-77.
    #[test]
    fn a_host_spawn_refuses_the_key_only_where_nothing_is_compiled() {
        assert!(super::HOST_SPAWN_CONFINEMENT.contains(&("MemoryDenyWriteExecute", "yes")));
        let filters: Vec<&str> = super::HOST_SPAWN_CONFINEMENT
            .iter()
            .filter(|(directive, _)| *directive == "SystemCallFilter")
            .map(|(_, value)| *value)
            .collect();
        assert_eq!(
            filters,
            ["@system-service memfd_secret", "~@privileged @resources"]
        );
    }

    /// Requirement: the session's target binds the graphical session and
    /// wants no unit of its own (decisions 0138, 0239). Technique: one
    /// case. Oracle: systemd.special(7)'s `graphical-session.target`.
    #[test]
    fn the_session_s_target_binds_the_graphical_session_and_wants_nothing() {
        let session = Unit::Session {
            name: "desk".to_owned(),
            description: "a desk".to_owned(),
        };
        assert_eq!(
            session.render("ada", &told()).expect("it says itself"),
            "[Unit]\nDescription=a desk\nConditionUser=ada\nBindsTo=graphical-session.target\n"
        );
        assert_eq!(session.file(), "desk.target");
        assert_eq!(session.started_with(), None);
        assert_eq!(
            written_by(&session),
            [Place::path("/usr/lib/systemd/user/desk.target")]
        );
    }

    /// Verifies: REQ-SEC-37. Technique: example. Oracle: the unit written
    /// ([`spawn_written`]) -- the walls `hardening:write_xor_execute/spawn` asks
    /// its ways under (`atomos_config::expectations::A_PERSON_S_HOST_SPAWN`)
    /// are the host spawn's, each a line of its unit.
    #[test]
    fn the_claim_s_walls_of_the_host_spawn_are_its_unit_s() {
        let spawn = spawn_written();
        for line in atomos_config::expectations::A_PERSON_S_HOST_SPAWN {
            assert!(spawn.lines().any(|written| written == *line), "{line}");
        }
    }

    /// The host spawn's unit, as [`each_unit_of_a_person_s_is_written_as_what_it_is_for`]
    /// asks it written.
    fn spawn_written() -> String {
        format!(
            "[Unit]\nDescription=Shells, 100%%\nConditionUser=ada\n\n\
             [Service]\nType=dbus\nBusName=de.ts13.Spawn\n\
             ExecStart=/usr/lib/atomos/atomos-console-host\n\
             {TOLD}NoNewPrivileges=yes\nLockPersonality=yes\nRestrictRealtime=yes\n\
             RestrictSUIDSGID=yes\nSystemCallArchitectures=native\n\
             UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT\n\
             RestrictAddressFamilies=AF_UNIX\nMemoryDenyWriteExecute=yes\n\
             SystemCallFilter=@system-service memfd_secret\nSystemCallFilter=~@privileged @resources\n\
             SystemCallErrorNumber=EPERM\nRestrictNamespaces=yes\nUMask=0077\n\
             KeyringMode=private\nSystemCallFilter=~shmat shmget\n\
             # NoExecPaths= is not said: it would put the unit in a user namespace of its \
             own, where\n\
             # root's processes read as the overflow user's. Its /tmp, /var/tmp and /dev/shm \
             are the\n\
             # login's, pam_namespace's, not executable; a file it writes in the person's \
             home, mapped\n\
             # executable, runs, as a memory file's does in every unit, until SELinux refuses \
             it --\n\
             # file execute on the spawn's writable types, 07-selinuxmanifest1 \
             (archreview-r163 R163-3).\n\
             # The shells it starts inherit these, as an app's own programs.\n\
             # What an app may open, and so what it can leave in flight over Unix\n\
             # sockets, which the kernel counts for all of the person's programs: below\n\
             # what the session's own programs may, so that they go on passing\n\
             # descriptors whatever an app holds (rulebook R22.64).\n\
             LimitNOFILE=1024:16384\n"
        )
    }

    /// The line a unit of a program that opens beneath a directory says in
    /// place of `RestrictSUIDSGID=yes`, as the builder is to say it.
    fn left_out() -> String {
        format!(
            "# RestrictSUIDSGID= left out: {}; harmless for a unit of the person's, as a \
             set-user-ID or set-group-ID file it makes grants no more than the person's own \
             user and groups, which any program of theirs may grant so anyway, and \
             NoNewPrivileges=yes keeps whatever it runs from gaining by one.\n",
            atomos_program_manifest::OPENS_BENEATH
        )
    }

    /// Verifies: REQ-PERM-280. Technique: decision table over the property
    /// of the program's row (opens beneath, or not) and the two kinds of a
    /// person's unit that run a program -- an app, a service of the
    /// session's infrastructure started with words that need escaping and
    /// opening local sockets alone. Oracle: systemd.exec(5):
    /// `RestrictSUIDSGID=`'s filter answers `openat2(2)` `ENOSYS` whole; and
    /// systemd.service(5)'s quoted words, `$$` for a dollar, and
    /// systemd.unit(5)'s `%%`. And one that holds secrets gives none of its
    /// memory to a swap device, the compressed cache or a core dump (the
    /// secretmemory block): systemd.resource-control(5)'s `MemorySwapMax=`
    /// and `MemoryZSwapMax=`, and systemd.exec(5)'s `LimitCORE=`.
    #[test]
    fn a_program_that_opens_beneath_has_restrict_suid_sgid_left_out_of_its_unit_and_says_why() {
        const { assert!(atomos_programs::ARCHIVE_MANAGER.opens_beneath) };
        let archives = Unit::App {
            profile: AppProfile::new(
                "de.ts13.atomos.ArchiveManager"
                    .parse()
                    .expect("an app's ID"),
            ),
            description: "Archives".to_owned(),
            program: &atomos_programs::ARCHIVE_MANAGER,
        };
        assert_eq!(
            archives.render("ada", &told()).expect("it says itself"),
            format!(
                "[Unit]\nDescription=Archives\nConditionUser=ada\n\
                 PartOf=graphical-session.target\n\n\
                 [Service]\nType=dbus\nBusName=de.ts13.atomos.ArchiveManager\n\
                 ExecStart=/usr/bin/atomos-archive-manager --gapplication-service\n{TOLD}\
                 Slice=app.slice\n\
                 # Never started again once it ended: an app the person closed stays\n\
                 # closed, and an end by a fault is said in the journal by its manager.\n\
                 Restart=no\nNoNewPrivileges=yes\nLockPersonality=yes\nRestrictRealtime=yes\n{}\
                 SystemCallArchitectures=native\n\
                 UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT\n\
                 # What an app may open, and so what it can leave in flight over Unix\n\
                 # sockets, which the kernel counts for all of the person's programs: below\n\
                 # what the session's own programs may, so that they go on passing\n\
                 # descriptors whatever an app holds (rulebook R22.64).\n\
                 LimitNOFILE=1024:16384\n",
                left_out()
            )
        );
        // One started with words after its program, each as systemd hands
        // it back -- a space quoted, a percent sign and a dollar doubled --
        // that opens local sockets alone, its row saying it opens beneath a
        // directory (as the search's did until its walk opened name by name).
        let opening: &'static Program = Box::leak(Box::new(Program {
            opens_beneath: true,
            ..atomos_programs::SEARCH
        }));
        let search = Unit::Infrastructure {
            name: "search".to_owned(),
            description: "Search".to_owned(),
            bus_name: "de.ts13.Search".to_owned(),
            program: opening,
            arguments: vec!["serve".to_owned(), "a b".to_owned(), "100%$".to_owned()],
            local_sockets_only: true,
            unswapped: true,
            starter: Starter::GraphicalSession {
                because: vec![
                    "The person's index of names,".to_owned(),
                    "  kept up.".to_owned(),
                ],
            },
        };
        assert_eq!(
            search.render("ada", &told()).expect("it says itself"),
            format!(
                "[Unit]\nDescription=Search\nConditionUser=ada\n\
                 PartOf=graphical-session.target\nAfter=graphical-session.target\n\n\
                 [Service]\nType=dbus\nBusName=de.ts13.Search\n\
                 ExecStart=/usr/lib/atomos/atomos-search serve \"a b\" 100%%$$\n{TOLD}\
                 # The person's index of names,\n#   kept up.\n\
                 Slice=session.slice\nRestart=on-failure\n\
                 NoNewPrivileges=yes\nLockPersonality=yes\nRestrictRealtime=yes\n{}\
                 SystemCallArchitectures=native\n\
                 UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT\n\
                 RestrictAddressFamilies=AF_UNIX\n\
                 # Above what every app can leave in flight over Unix sockets, which the\n\
                 # kernel counts for all of the person's programs: so that this one goes on\n\
                 # passing descriptors whatever an app holds (rulebook R22.64).\n\
                 LimitNOFILE=65536\n\
                 MemorySwapMax=0\nMemoryZSwapMax=0\nLimitCORE=0\n\n\
                 [Install]\nWantedBy=graphical-session.target\n\
                 X-AtomosStartedBecause=The person's index of names, kept up.\n",
                left_out()
            )
        );
    }

    /// Verifies: REQ-PERM-280. Technique: the decision table's other half --
    /// the infrastructure's program whose row says it opens nothing
    /// beneath. Oracle: systemd.exec(5), as
    /// `a_program_that_opens_beneath_has_restrict_suid_sgid_left_out_of_its_unit_and_says_why`:
    /// the whole baseline, `RestrictSUIDSGID=` with it.
    #[test]
    fn a_program_that_opens_nothing_beneath_keeps_restrict_suid_sgid() {
        // The same program, its row saying it opens nothing beneath -- the
        // search's own row now -- keeps the whole baseline: the row decides,
        // nothing else.
        let unopened: &'static Program = Box::leak(Box::new(Program {
            opens_beneath: false,
            ..atomos_programs::SEARCH
        }));
        let kept = Unit::Infrastructure {
            name: "search".to_owned(),
            description: "Search".to_owned(),
            bus_name: "de.ts13.Search".to_owned(),
            program: unopened,
            arguments: Vec::new(),
            local_sockets_only: true,
            unswapped: false,
            starter: Starter::GraphicalSession {
                because: Vec::new(),
            },
        };
        assert_eq!(
            kept.render("ada", &told()).expect("it says itself"),
            format!(
                "[Unit]\nDescription=Search\nConditionUser=ada\n\
             PartOf=graphical-session.target\nAfter=graphical-session.target\n\n\
             [Service]\nType=dbus\nBusName=de.ts13.Search\n\
             ExecStart=/usr/lib/atomos/atomos-search\n{TOLD}\
             Slice=session.slice\nRestart=on-failure\n\
             NoNewPrivileges=yes\nLockPersonality=yes\nRestrictRealtime=yes\n\
             RestrictSUIDSGID=yes\nSystemCallArchitectures=native\n\
             UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT\n\
             RestrictAddressFamilies=AF_UNIX\n\
             # Above what every app can leave in flight over Unix sockets, which the\n\
             # kernel counts for all of the person's programs: so that this one goes on\n\
             # passing descriptors whatever an app holds (rulebook R22.64).\n\
             LimitNOFILE=65536\n\n\
             [Install]\nWantedBy=graphical-session.target\n"
            )
        );
    }

    /// Requirement: STD-PERF-13 -- a service started with every graphical
    /// session says why, and one that says no reason, or none a unit says
    /// as it stands, is never written. Technique: equivalence partitioning
    /// -- no lines, lines of blanks alone, a control character, a `%` and a
    /// backslash in a line, an empty line before one -- and an app,
    /// started by its name alone, which says none. Oracle: the definition
    /// of [`Unit::Infrastructure`]'s reason.
    #[test]
    fn a_service_started_with_the_session_without_a_reason_is_never_written() {
        let unit = |because: &[&str]| Unit::Infrastructure {
            name: "alarms".to_owned(),
            description: "Alarms".to_owned(),
            bus_name: "de.ts13.Alarms".to_owned(),
            program: &atomos_programs::CLOCKS_ALARMS,
            arguments: Vec::new(),
            local_sockets_only: false,
            unswapped: false,
            starter: Starter::GraphicalSession {
                because: because.iter().map(|line| (*line).to_owned()).collect(),
            },
        };
        for (because, said) in [
            (&[][..], "says no reason why"),
            (&["  ", " "][..], "which is no reason one line"),
            (&["a\tb"][..], "which is no reason one line"),
            (&["100%"][..], "which is no reason one line"),
            (&["a\\"][..], "which is no reason one line"),
            (&["", "x"][..], "which is no reason one line"),
        ] {
            let mut rootfs = Rootfs::new();
            let why = atomos_error::said(
                &install(&mut rootfs, "ada", &unit(because), &told()).expect_err("refused"),
            );
            assert!(why.contains(said), "{because:?}: {why}");
            assert!(
                rootfs
                    .read("/usr/lib/systemd/user/alarms.service")
                    .is_none()
            );
        }
        let mut rootfs = Rootfs::new();
        install(
            &mut rootfs,
            "ada",
            &unit(&["The broker's", "place."]),
            &told(),
        )
        .expect("written");
        let app = Unit::App {
            profile: AppProfile::new("de.ts13.atomos.Clocks".parse().expect("an app's ID")),
            description: "Clocks".to_owned(),
            program: &atomos_programs::CLOCKS,
        };
        assert_eq!(app.started_because(), None);
        install(&mut rootfs, "ada", &app, &told()).expect("written");
    }

    /// Technique: equivalence partitioning of the program's word: a name
    /// searched for, a prefix, an empty word, and a path -- plain, with a
    /// specifier's `%`, a variable's `$`, a space and a control character.
    /// Oracle: systemd.service(5), "Command lines" and "Specifiers": a first
    /// word that is no path is read for its prefixes or looked up, and a path
    /// is written so that systemd hands the program exactly that word.
    #[test]
    fn a_person_s_unit_starts_a_program_by_its_path_written_as_one_word() {
        use atomos_modulekit::rootfs::Rootfs;

        use super::install;
        let app = |path: &str| Unit::App {
            profile: AppProfile::new("de.ts13.atomos.Test".parse().expect("an app's ID")),
            description: "A test".to_owned(),
            program: Box::leak(Box::new(Program {
                path: path.to_owned().leak(),
                ..atomos_programs::CLOCKS
            })),
        };
        for program in ["atomos-clocks", "+/usr/bin/atomos-clocks", ""] {
            let mut rootfs = Rootfs::new();
            let refused = install(&mut rootfs, "ada", &app(program), &told()).expect_err(program);
            let refused = atomos_error::said(&refused);
            assert!(
                refused.contains("does not name its program by its path")
                    && refused.contains("app-de.ts13.atomos.Test.service"),
                "{refused}"
            );
            assert!(rootfs.entries().is_empty(), "{refused}");
        }
        for (program, line) in [
            (
                "/usr/bin/atomos-clocks",
                "ExecStart=/usr/bin/atomos-clocks --gapplication-service",
            ),
            (
                "/usr/lib/atomos/100%clocks",
                "ExecStart=/usr/lib/atomos/100%%clocks --gapplication-service",
            ),
            (
                "/usr/lib/atomos/$clocks",
                "ExecStart=/usr/lib/atomos/$$clocks --gapplication-service",
            ),
            (
                "/usr/lib/atomos/the clocks",
                "ExecStart=\"/usr/lib/atomos/the clocks\" --gapplication-service",
            ),
            (
                "/usr/lib/atomos/clocks\n",
                "ExecStart=/usr/lib/atomos/clocks\\x0a --gapplication-service",
            ),
        ] {
            let mut rootfs = Rootfs::new();
            install(&mut rootfs, "ada", &app(program), &told()).expect(program);
            let written = rootfs
                .read(&format!(
                    "{}/app-de.ts13.atomos.Test.service",
                    super::DIRECTORY
                ))
                .map(String::from_utf8_lossy)
                .expect("the unit is written");
            assert!(
                written.lines().any(|said| said == line),
                "{program:?}: {written}"
            );
        }
    }

    /// Verifies: REQ-PERM-273. Technique: partition. Oracle: specification.
    ///
    /// A profile is laid only where the one reader reads it back as its
    /// app's: the one the build writes is laid at its place; another app's
    /// is refused, naming the app and the reader's refusal, and nothing is
    /// laid.
    #[test]
    fn a_profile_is_laid_only_where_its_reader_reads_it_back_as_its_app_s() {
        use atomos_modulekit::rootfs::Rootfs;

        use crate::systemfile::SystemFile;

        let clocks = AppProfile::new("de.ts13.atomos.Clocks".parse().expect("an app's ID"));
        let place = clocks.place();
        let file = |contents: String| SystemFile {
            path: place.clone(),
            contents,
            because: "the Clocks' profile".to_owned(),
        };
        let mut image = Rootfs::new();
        super::lay(&mut image, &clocks, &file(clocks.text())).expect("laid");
        assert!(image.entries().contains_key(&place[1..]), "{place}");
        let calculator = AppProfile::new("de.ts13.atomos.Calculator".parse().expect("an app's ID"));
        let mut untouched = Rootfs::new();
        let refusal =
            super::lay(&mut untouched, &clocks, &file(calculator.text())).expect_err("refused");
        assert_eq!(
            refusal.to_string(),
            format!(
                "systemd-unit: the build wrote the app profile of de.ts13.atomos.Clocks, which \
                 its one reader refuses: {place}: line 2, column 6: the profile is of the app \
                 de.ts13.atomos.Calculator, and was read for the app de.ts13.atomos.Clocks: a \
                 profile is its own app's alone, the app its desktop entry, its name on the bus \
                 and its unit name"
            )
        );
        assert!(!untouched.entries().contains_key(&place[1..]), "{place}");
    }
}
