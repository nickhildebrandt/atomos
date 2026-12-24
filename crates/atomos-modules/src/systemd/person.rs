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
//! four, each said by what it is for, never by directive:
//!
//! - [`Unit::App`]: an app of the person's graphical session, a D-Bus
//!   service of its identifier, which the session bus starts for a
//!   launcher by D-Bus activation (decision 0239), and which lays on itself
//!   all an unprivileged process may lay on itself;
//! - [`Unit::Infrastructure`]: a service of the session's infrastructure,
//!   a D-Bus service started with the graphical session and by its name --
//!   the Clocks' alarm service (decision 0138) -- which lays on itself all
//!   an unprivileged process may lay on itself;
//! - [`Unit::Session`]: a desktop's session target, the apps it starts and
//!   the graphical session bound to it, as `systemd.special(7)` has one;
//! - [`Unit::Watch`]: a path unit that starts a unit once a path exists,
//!   with the person's service manager.

use std::fmt::Write as _;

use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;

use crate::systemfile::SystemFile;

/// Where the image's units of every person's service manager are:
/// systemd's directory for a distribution's user units.
pub const DIRECTORY: &str = atomos_config::expectations::PERSON_UNITS;

/// The target a person's service manager starts with.
const DEFAULT: &str = "default.target";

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

/// A unit of a person's service manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unit {
    /// An app of the person's graphical session, `app-<identifier>.service`
    /// in `app.slice`, as the freedesktop naming has an app's unit: a D-Bus
    /// service that owns its identifier on the session bus (`Type=dbus`),
    /// which the bus starts by the unit for a launcher's call (decision
    /// 0239); stopped with the graphical session, and started again
    /// `restarted_after` once it ended, however it ended.
    App {
        /// The app's identifier: its unit's name's, and its name on the
        /// session bus.
        identifier: String,
        /// What it is, for whoever lists the units.
        description: String,
        /// Its program, by its absolute path.
        program: String,
        /// How long after it ended it is started again, as systemd writes
        /// a time span: `2s`.
        restarted_after: String,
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
    /// A desktop's session target: `wants`, and the graphical session bound
    /// to it. No order to the graphical session: a target is ordered after
    /// what it wants, and an app is part of the graphical session, so an
    /// order on either side makes a cycle, which systemd breaks by dropping
    /// the apps.
    Session {
        /// Its name, without `.target`.
        name: String,
        /// What it is.
        description: String,
        /// The units it starts.
        wants: Vec<String>,
    },
    /// A path unit, started with the person's service manager, that starts
    /// `unit` once `exists` is there.
    Watch {
        /// Its name, without `.path`.
        name: String,
        /// What it is.
        description: String,
        /// The path watched for.
        exists: String,
        /// The unit it starts.
        unit: String,
    },
}

impl Unit {
    /// Its file's name: its name and its kind.
    #[must_use]
    pub fn file(&self) -> String {
        match self {
            Self::App { identifier, .. } => format!("app-{identifier}.service"),
            Self::Infrastructure { name, .. } => format!("{name}.service"),
            Self::Session { name, .. } => format!("{name}.target"),
            Self::Watch { name, .. } => format!("{name}.path"),
        }
    }

    /// The target that starts it, where one does: a service of the
    /// session's infrastructure, with the graphical session; a watch, with
    /// the person's service manager.
    fn started_with(&self) -> Option<&'static str> {
        match self {
            Self::Infrastructure { .. } => Some(GRAPHICAL),
            Self::Watch { .. } => Some(DEFAULT),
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
                restarted_after,
            } => {
                let _ = writeln!(out, "Description={}", description.replace('%', "%%"));
                let _ = writeln!(out, "ConditionUser={person}");
                let _ = writeln!(out, "PartOf={GRAPHICAL}");
                let _ = writeln!(out, "\n[Service]");
                let _ = writeln!(out, "Type=dbus");
                let _ = writeln!(out, "BusName={identifier}");
                let _ = writeln!(
                    out,
                    "ExecStart={}",
                    super::escaping::command_line(std::slice::from_ref(program))
                );
                let _ = writeln!(out, "Slice=app.slice");
                let _ = writeln!(out, "Restart=always");
                let _ = writeln!(out, "RestartSec={restarted_after}");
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
                let _ = writeln!(
                    out,
                    "ExecStart={}",
                    super::escaping::command_line(std::slice::from_ref(program))
                );
                for line in because {
                    let _ = writeln!(out, "# {line}");
                }
                let _ = writeln!(out, "Slice=session.slice");
                let _ = writeln!(out, "Restart=on-failure");
                for (directive, value) in UNPRIVILEGED_BASELINE {
                    let _ = writeln!(out, "{directive}={value}");
                }
            }
            Self::Session {
                description, wants, ..
            } => {
                let _ = writeln!(out, "Description={}", description.replace('%', "%%"));
                let _ = writeln!(out, "ConditionUser={person}");
                let _ = writeln!(out, "BindsTo={GRAPHICAL}");
                let _ = writeln!(out, "Wants={}", wants.join(" "));
            }
            Self::Watch {
                description,
                exists,
                unit,
                ..
            } => {
                let _ = writeln!(out, "Description={}", description.replace('%', "%%"));
                let _ = writeln!(out, "ConditionUser={person}");
                let _ = writeln!(out, "\n[Path]");
                let _ = writeln!(out, "PathExists={exists}");
                let _ = writeln!(out, "Unit={unit}");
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
        // Named by its path, and written escaped as a service's command is
        // ([`super::escaping::command_line`]): one word, whatever it holds.
        if let Some(problem) = super::sayable::not_by_its_path(std::slice::from_ref(program)) {
            return Err(Error::Unsupported {
                module: super::ID,
                problem: format!("{file}: {problem}"),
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

    #[test]
    fn each_unit_of_a_person_s_is_written_as_what_it_is_for() {
        let app = Unit::App {
            identifier: "de.ts13.atomos.Clocks".to_owned(),
            description: "Clocks, 100%".to_owned(),
            program: "/usr/bin/atomos-clocks".to_owned(),
            restarted_after: "2s".to_owned(),
        };
        assert_eq!(app.file(), "app-de.ts13.atomos.Clocks.service");
        assert_eq!(
            app.render("ada"),
            "[Unit]\nDescription=Clocks, 100%%\nConditionUser=ada\nPartOf=graphical-session.target\n\n\
             [Service]\nType=dbus\nBusName=de.ts13.atomos.Clocks\n\
             ExecStart=/usr/bin/atomos-clocks\nSlice=app.slice\nRestart=always\nRestartSec=2s\n\
             NoNewPrivileges=yes\nLockPersonality=yes\nRestrictRealtime=yes\n\
             RestrictSUIDSGID=yes\nSystemCallArchitectures=native\n\
             UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT\n"
        );
        assert_eq!(written_by(&app).len(), 1);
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
            written_by(&infrastructure),
            [
                Place::path("/usr/lib/systemd/user/alarms.service"),
                Place::path("/usr/lib/systemd/user/graphical-session.target.wants/alarms.service"),
            ]
        );
        let session = Unit::Session {
            name: "desk".to_owned(),
            description: "a desk".to_owned(),
            wants: vec!["a.service".to_owned(), "b.service".to_owned()],
        };
        assert_eq!(
            session.render("ada"),
            "[Unit]\nDescription=a desk\nConditionUser=ada\nBindsTo=graphical-session.target\n\
             Wants=a.service b.service\n"
        );
        let watch = Unit::Watch {
            name: "desk".to_owned(),
            description: "a socket".to_owned(),
            exists: "/run/desk/socket".to_owned(),
            unit: "desk.target".to_owned(),
        };
        assert_eq!(watch.file(), "desk.path");
        assert_eq!(
            watch.render("ada"),
            "[Unit]\nDescription=a socket\nConditionUser=ada\n\n[Path]\nPathExists=/run/desk/socket\n\
             Unit=desk.target\n\n[Install]\nWantedBy=default.target\n"
        );
        assert_eq!(
            written_by(&watch)
                .iter()
                .map(|place| format!("{place:?}"))
                .filter(|place| place.contains("default.target.wants/desk.path"))
                .count(),
            1
        );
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
        let app = |program: &str| Unit::App {
            identifier: "de.ts13.atomos.Test".to_owned(),
            description: "A test".to_owned(),
            program: program.to_owned(),
            restarted_after: "2s".to_owned(),
        };
        for program in ["atomos-clocks", "+/usr/bin/atomos-clocks", ""] {
            let mut rootfs = Rootfs::new();
            let refused = install(&mut rootfs, "ada", &app(program)).expect_err(program);
            let refused = atomos_error::said(&refused);
            assert!(
                refused.contains("does not name its program by its path")
                    && refused.contains("app-de.ts13.atomos.Test.service"),
                "{refused}"
            );
            assert!(rootfs.entries().is_empty(), "{refused}");
        }
        for (program, line) in [
            ("/usr/bin/atomos-clocks", "ExecStart=/usr/bin/atomos-clocks"),
            (
                "/usr/lib/atomos/100%clocks",
                "ExecStart=/usr/lib/atomos/100%%clocks",
            ),
            (
                "/usr/lib/atomos/$clocks",
                "ExecStart=/usr/lib/atomos/$$clocks",
            ),
            (
                "/usr/lib/atomos/the clocks",
                "ExecStart=\"/usr/lib/atomos/the clocks\"",
            ),
            (
                "/usr/lib/atomos/clocks\n",
                "ExecStart=/usr/lib/atomos/clocks\\x0a",
            ),
        ] {
            let mut rootfs = Rootfs::new();
            install(&mut rootfs, "ada", &app(program)).expect(program);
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
}
