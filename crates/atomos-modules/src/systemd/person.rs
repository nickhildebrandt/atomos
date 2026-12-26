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
//! is the sandbox helper's (M22.3). What they are is a closed list of
//! three, each said by what it is for, never by directive:
//!
//! - [`Unit::App`]: an app of the person's graphical session, a D-Bus
//!   service of its identifier, which the session bus starts for a
//!   launcher by D-Bus activation (decision 0239) and nothing starts at
//!   login, and which lays on itself all an unprivileged process may lay on
//!   itself;
//! - [`Unit::Infrastructure`]: a service of the session's infrastructure,
//!   a D-Bus service started with the graphical session and by its name --
//!   the Clocks' alarm service (decision 0138) -- which lays on itself all
//!   an unprivileged process may lay on itself;
//! - [`Unit::Session`]: a desktop's session target and the graphical
//!   session bound to it, as `systemd.special(7)` has one, started by the
//!   session's display server once it serves (roadmap M0.203), never by a
//!   file watched for.
//!
//! What a session starts by itself is said by each unit's kind alone, as
//! [`written_by`] writes its link: a service of the session's infrastructure,
//! with the graphical session; an app, by no target at all. The session's
//! target names no unit it wants, so that no list a builder fills can start
//! an app at login: an app starts when it is used -- by a launcher, a file
//! opened in it, or another program's activation -- and an app the person
//! closed stays closed.

use std::fmt::Write as _;

use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;
use atomos_peer::unit::APP_SERVICE_OPTION;

use crate::systemfile::SystemFile;

/// Where the image's units of every person's service manager are:
/// systemd's directory for a distribution's user units.
pub const DIRECTORY: &str = atomos_config::expectations::PERSON_UNITS;

/// The target every graphical session of the person's binds.
const GRAPHICAL: &str = "graphical-session.target";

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
    ("RestrictSUIDSGID", "yes"),
    ("SystemCallArchitectures", "native"),
    ("UnsetEnvironment", "LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT"),
];

/// Why an app unit is never started again once it ended: a comment line
/// each, above its `Restart=`.
const APP_ENDS: &[&str] = &[
    "Never started again once it ended: an app the person closed stays",
    "closed, and an end by a fault is said in the journal by its manager.",
];

/// A unit of a person's service manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unit {
    /// An app of the person's graphical session, `app-<identifier>.service`
    /// in `app.slice`, named by systemd's convention for an app's unit
    /// through the one function every service that tells an app by its
    /// unit reads the name back with (`atomos_peer::unit::app_unit`): a D-Bus
    /// service that owns its identifier on the session bus (`Type=dbus`),
    /// which the bus starts by the unit for a launcher's call (decision
    /// 0239), and nothing else starts. Its program runs as a `GApplication`
    /// service (`--gapplication-service`, decision 0239's consequence once
    /// the session no longer starts every app): started by the bus, it
    /// shows the window its first call asks -- `Activate` its window,
    /// `Open` the file's -- and no other. Stopped with the graphical
    /// session, and never started again once it ended, however it ended:
    /// an app the person closed stays closed, and an end by a fault is the
    /// journal's to say, as its service manager says it (decision
    /// D-20261223-0423-2: detect and warn). What follows a crash is the one
    /// restart form of the session's, which the owner has not yet decided.
    App {
        /// The app's identifier: its unit's name's, and its name on the
        /// session bus.
        identifier: String,
        /// What it is, for whoever lists the units.
        description: String,
        /// Its program, by its absolute path, with no arguments: the unit
        /// runs it as a `GApplication` service.
        program: String,
    },
    /// A service of the session's infrastructure, `<name>.service` in
    /// `session.slice`, where `systemd.special(7)` has the session's
    /// essential services: a D-Bus service that owns `bus_name` on the
    /// session bus, started with the graphical session and by its name,
    /// stopped with the graphical session, and started again where it
    /// failed.
    Infrastructure {
        /// Its name, without `.service`.
        name: String,
        /// What it is.
        description: String,
        /// The name it owns on the session bus (`Type=dbus`).
        bus_name: String,
        /// Its program, by its absolute path, with no arguments.
        program: String,
        /// Why it is part of the session's infrastructure: a comment line
        /// each, above its slice.
        because: Vec<String>,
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
            Self::App { identifier, .. } => atomos_peer::unit::app_unit(identifier),
            Self::Infrastructure { name, .. } => format!("{name}.service"),
            Self::Session { name, .. } => format!("{name}.target"),
        }
    }

    /// The target that starts it, where one does: a service of the
    /// session's infrastructure, with the graphical session. An app is
    /// started by no target: by its use alone, through the bus.
    fn started_with(&self) -> Option<&'static str> {
        match self {
            Self::Infrastructure { .. } => Some(GRAPHICAL),
            Self::App { .. } | Self::Session { .. } => None,
        }
    }

    /// The unit file, of `person`'s service manager alone.
    fn render(&self, person: &str) -> String {
        let mut out = String::from("[Unit]\n");
        match self {
            Self::App {
                identifier,
                description,
                program,
            } => {
                let _ = writeln!(out, "Description={}", description.replace('%', "%%"));
                let _ = writeln!(out, "ConditionUser={person}");
                let _ = writeln!(out, "PartOf={GRAPHICAL}");
                let _ = writeln!(out, "\n[Service]");
                let _ = writeln!(out, "Type=dbus");
                let _ = writeln!(out, "BusName={identifier}");
                let _ = writeln!(out, "ExecStart={program} {APP_SERVICE_OPTION}");
                let _ = writeln!(out, "Slice=app.slice");
                for line in APP_ENDS {
                    let _ = writeln!(out, "# {line}");
                }
                let _ = writeln!(out, "Restart=no");
                for (directive, value) in UNPRIVILEGED_BASELINE {
                    let _ = writeln!(out, "{directive}={value}");
                }
            }
            Self::Infrastructure {
                description,
                bus_name,
                program,
                because,
                ..
            } => {
                let _ = writeln!(out, "Description={}", description.replace('%', "%%"));
                let _ = writeln!(out, "ConditionUser={person}");
                let _ = writeln!(out, "PartOf={GRAPHICAL}");
                let _ = writeln!(out, "After={GRAPHICAL}");
                let _ = writeln!(out, "\n[Service]");
                let _ = writeln!(out, "Type=dbus");
                let _ = writeln!(out, "BusName={bus_name}");
                let _ = writeln!(out, "ExecStart={program}");
                for line in because {
                    let _ = writeln!(out, "# {line}");
                }
                let _ = writeln!(out, "Slice=session.slice");
                let _ = writeln!(out, "Restart=on-failure");
                for (directive, value) in UNPRIVILEGED_BASELINE {
                    let _ = writeln!(out, "{directive}={value}");
                }
            }
            Self::Session { description, .. } => {
                let _ = writeln!(out, "Description={}", description.replace('%', "%%"));
                let _ = writeln!(out, "ConditionUser={person}");
                let _ = writeln!(out, "BindsTo={GRAPHICAL}");
            }
        }
        if let Some(target) = self.started_with() {
            let _ = writeln!(out, "\n[Install]\nWantedBy={target}");
        }
        out
    }
}

/// Where the link is that starts `unit` with `target`.
fn link(target: &str, unit: &Unit) -> String {
    format!("{DIRECTORY}/{target}.wants/{}", unit.file())
}

/// What [`install`] writes for `unit`: its file, and its link where a
/// target starts it.
#[must_use]
pub fn written_by(unit: &Unit) -> Vec<Place> {
    std::iter::once(Place::path(format!("{DIRECTORY}/{}", unit.file())))
        .chain(
            unit.started_with()
                .map(|target| Place::path(link(target, unit))),
        )
        .collect()
}

/// Writes `unit` for `person`'s service manager, and links it where a
/// target starts it -- relatively, as systemctl links a unit beside its
/// target's directory.
///
/// # Errors
///
/// Where the file or the link cannot be written in the image.
pub fn install(rootfs: &mut Rootfs, person: &str, unit: &Unit) -> Result<(), Error> {
    let file = unit.file();
    if let Unit::App { program, .. } | Unit::Infrastructure { program, .. } = unit {
        let name = program.rsplit('/').next().unwrap_or(program);
        // Written as it is: one word, a path, and no interpreter -- no
        // member of the closed list of makeshifts is a person's unit.
        if !program.starts_with('/')
            || program.chars().any(|c| c.is_whitespace() || c.is_control())
            || atomos_config::makeshift::an_interpreter(name)
        {
            return Err(Error::Unsupported {
                module: super::ID,
                problem: format!(
                    "{file} would start {program:?}, which is no program by its path alone, or \
                     an interpreter: a person's unit starts the program itself, and a makeshift \
                     is never landed (the owner, 2026-12-23)"
                ),
            });
        }
    }
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{file}"),
            contents: unit.render(person),
            because: format!("{file}, a unit of {person}'s service manager"),
        },
    )?;
    if let Some(target) = unit.started_with() {
        super::link_unit(rootfs, &link(target, unit), &format!("../{file}")).map_err(|source| {
            Error::tree(super::ID, format!("starting {file} with {target}"), source)
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Each kind of a person's unit, as written; what an image holds of them
    //! is the desktop module's tests'.

    use atomos_modulekit::effects::Place;

    use super::{Unit, written_by};

    /// Verifies: R22.63, R22.46. Technique: partition, one unit of each
    /// kind. Oracle: specification -- systemd.unit(5) and
    /// systemd.service(5).
    #[test]
    fn each_unit_of_a_person_s_is_written_as_what_it_is_for() {
        // An app: a service of the bus, run as a GApplication service, in
        // no target's wants, and never started again once it ended.
        let app = Unit::App {
            identifier: "de.ts13.atomos.Clocks".to_owned(),
            description: "Clocks, 100%".to_owned(),
            program: "/usr/bin/atomos-clocks".to_owned(),
        };
        assert_eq!(app.file(), "app-de.ts13.atomos.Clocks.service");
        assert_eq!(
            app.render("ada"),
            "[Unit]\nDescription=Clocks, 100%%\nConditionUser=ada\nPartOf=graphical-session.target\n\n\
             [Service]\nType=dbus\nBusName=de.ts13.atomos.Clocks\n\
             ExecStart=/usr/bin/atomos-clocks --gapplication-service\nSlice=app.slice\n\
             # Never started again once it ended: an app the person closed stays\n\
             # closed, and an end by a fault is said in the journal by its manager.\n\
             Restart=no\n\
             NoNewPrivileges=yes\nLockPersonality=yes\nRestrictRealtime=yes\n\
             RestrictSUIDSGID=yes\nSystemCallArchitectures=native\n\
             UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT\n"
        );
        assert_eq!(app.started_with(), None);
        assert_eq!(
            written_by(&app),
            [Place::path(
                "/usr/lib/systemd/user/app-de.ts13.atomos.Clocks.service"
            )]
        );
        let infrastructure = Unit::Infrastructure {
            name: "alarms".to_owned(),
            description: "Alarms, 100%".to_owned(),
            bus_name: "de.ts13.Alarms".to_owned(),
            program: "/usr/lib/atomos/alarms".to_owned(),
            because: vec!["Where the broker looks.".to_owned()],
        };
        assert_eq!(infrastructure.file(), "alarms.service");
        assert_eq!(
            infrastructure.render("ada"),
            "[Unit]\nDescription=Alarms, 100%%\nConditionUser=ada\n\
             PartOf=graphical-session.target\nAfter=graphical-session.target\n\n\
             [Service]\nType=dbus\nBusName=de.ts13.Alarms\nExecStart=/usr/lib/atomos/alarms\n\
             # Where the broker looks.\nSlice=session.slice\nRestart=on-failure\n\
             NoNewPrivileges=yes\nLockPersonality=yes\nRestrictRealtime=yes\n\
             RestrictSUIDSGID=yes\nSystemCallArchitectures=native\n\
             UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT\n\n\
             [Install]\nWantedBy=graphical-session.target\n"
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
        // The session's target: the graphical session bound, and no unit
        // of its own wanted.
        let session = Unit::Session {
            name: "desk".to_owned(),
            description: "a desk".to_owned(),
        };
        assert_eq!(
            session.render("ada"),
            "[Unit]\nDescription=a desk\nConditionUser=ada\nBindsTo=graphical-session.target\n"
        );
        assert_eq!(session.file(), "desk.target");
        assert_eq!(session.started_with(), None);
        assert_eq!(
            written_by(&session),
            [Place::path("/usr/lib/systemd/user/desk.target")]
        );
    }
}
