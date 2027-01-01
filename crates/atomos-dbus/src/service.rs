// SPDX-License-Identifier: Apache-2.0

//! A bus's service file: what makes a well-known name activatable ("Message
//! Bus Starting Services (Activation)" of the D-Bus Specification 0.43), as
//! `/usr/share/dbus-1/services` holds a person's bus's and
//! `/usr/share/dbus-1/system-services` the system bus's -- read once here,
//! for the bus that activates by it and for the image's check that refuses
//! a file the bus could not start (decision 0325; decision 0228, amended
//! 2026-12-26).
//!
//! **The format.** The Desktop Entry Specification's key files, as
//! `dbus-daemon` 1.16 reads them (`bus/desktop-file.c`): lines apart by a
//! newline, a blank one or one beginning with `#` a comment, a group
//! `[<name>]`, and `<key>=<value>` within a group, the blanks around the
//! `=` passed over. The group [`GROUP`] alone is read: its `Name`, the
//! well-known name the service owns, and its `SystemdService`, the unit
//! that runs it; its `Exec` and `User`, and every key D-Bus does not name,
//! are passed over -- the bus forks nothing (research `dbus-broker.md`
//! §4.5). A key given twice in the group is refused, as the Desktop Entry
//! Specification forbids it, rather than read as one of the two.
//!
//! **What starts it** ([`Activation`]): the unit its file names, or --
//! systemd's own name alone ([`SYSTEMD`]) -- nothing: the bus waits for
//! systemd to connect. A file that names no unit is refused: no image
//! carries the set-user-ID helper that would start it otherwise
//! (decision 0325), and the bus starts no program itself.
//!
//! **Named for its name.** A file is `<Name>.service`, as `dbus-daemon`
//! holds a system service's file to its name, so that one directory holds
//! one file for a name, and no name is two files' to start.

/// The group of a service file D-Bus reads.
pub const GROUP: &str = "D-BUS Service";

/// systemd's own name on a bus, which no bus starts: systemd connects by
/// itself, and the bus waits for it (its file names `Exec=/bin/false`).
pub const SYSTEMD: &str = "org.freedesktop.systemd1";

/// What a service file's name ends with.
pub const SUFFIX: &str = ".service";

/// The longest service file, in bytes: 64 KiB, two hundred times the
/// longest an image has (systemd's own, of 342 bytes with its licence's
/// comment); a longer one is no service file.
pub const LONGEST: usize = 64 * 1024;

/// The most names a person's bus may start, and so the most service files
/// its directory may hold: 32, twice the sixteen a desktop image's has
/// (its apps, the alarm and search services, dconf, glib's proxy resolver
/// and systemd's own), and few enough that a start of every one in flight
/// at once, asked and answered, stays well within a socket's buffer
/// between the bus's two processes beside what else they say
/// (`atomos_bus::controller`).
pub const MOST: usize = 32;

atomos_error::error! {
    /// Why a service file names no service a bus can start.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Longer than [`LONGEST`].
        #[error("it is longer than {LONGEST} bytes")]
        Long,
        /// A line that is no comment, no group and no `key=value`, or a key
        /// outside any group.
        #[error("its line {line} is no comment, no group and no key's value within a group")]
        Line {
            /// The line's number, from one.
            line: usize,
        },
        /// A key of the service's group given twice.
        #[error("its group [{GROUP}] gives {key} twice")]
        Twice {
            /// The key.
            key: String,
        },
        /// No `Name` in the service's group, or no such group.
        #[error("it names no service: no Name= in a group [{GROUP}]")]
        Unnamed,
        /// A `Name` that is no well-known bus name.
        #[error("its Name= {0:?} is no well-known bus name")]
        Name(String),
        /// A file not named for the name it gives.
        #[error("it gives the name {name}, and is not named {name}{SUFFIX}")]
        Misnamed {
            /// The name the file gives.
            name: String,
        },
        /// A file that names no unit to start the service by.
        #[error(
            "it names no unit (SystemdService=), so {name} could be started only by D-Bus's \
             set-user-ID activation helper, which no image carries (decision 0325)"
        )]
        NoUnit {
            /// The name it gives.
            name: String,
        },
    }
}

/// What starts a service the bus is asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Activation {
    /// The unit its file names (`SystemdService=`), as written.
    Unit(String),
    /// Nothing: systemd connects by itself ([`SYSTEMD`]).
    Awaited,
}

/// A service file read: the well-known name it makes activatable, and
/// what starts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// The well-known name.
    pub name: String,
    /// What starts it.
    pub activation: Activation,
}

/// The service the file `file_name` -- its name, without its directory --
/// says by `text`.
///
/// # Errors
///
/// [`Error`] for a text that is no service file -- longer than
/// [`LONGEST`] among them --, a file not named for its name, and one that
/// names no unit to start it by.
pub fn read(file_name: &str, text: &str) -> Result<Service, Error> {
    if text.len() > LONGEST {
        return Err(Error::Long);
    }
    let mut in_service = None;
    let mut name = None;
    let mut unit = None;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(group) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            in_service = Some(group == GROUP);
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .filter(|(key, _)| !key.trim().is_empty() && in_service.is_some())
            .ok_or(Error::Line { line: index + 1 })?;
        let slot = match (in_service, key.trim()) {
            (Some(true), "Name") => &mut name,
            (Some(true), "SystemdService") => &mut unit,
            _ => continue,
        };
        if slot.replace(value.trim()).is_some() {
            return Err(Error::Twice {
                key: key.trim().to_owned(),
            });
        }
    }
    let name = name.ok_or(Error::Unnamed)?;
    let well_known = crate::names::BusName::read(name)
        .ok()
        .filter(|read| !read.is_unique());
    if well_known.is_none() {
        return Err(Error::Name(name.to_owned()));
    }
    if file_name.strip_suffix(SUFFIX) != Some(name) {
        return Err(Error::Misnamed {
            name: name.to_owned(),
        });
    }
    let activation = match unit.filter(|unit| !unit.is_empty()) {
        Some(unit) => Activation::Unit(unit.to_owned()),
        None if name == SYSTEMD => Activation::Awaited,
        None => {
            return Err(Error::NoUnit {
                name: name.to_owned(),
            });
        }
    };
    Ok(Service {
        name: name.to_owned(),
        activation,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Activation, Error, Service, read};

    /// The service `name` started by `unit`.
    fn service(name: &str, unit: &str) -> Service {
        Service {
            name: name.to_owned(),
            activation: Activation::Unit(unit.to_owned()),
        }
    }

    /// Requirement: a bus's service file is read as the D-Bus Specification
    /// and the Desktop Entry Specification write it, Debian's own files
    /// among them (decision 0228, amended 2026-12-26). Technique:
    /// equivalence partitioning, each valid form. Oracle: the files as
    /// dconf-service 0.40 and systemd 257 ship them, and the specifications.
    #[test]
    fn a_service_file_names_its_service_and_the_unit_that_starts_it() {
        assert_eq!(
            read(
                "ca.desrt.dconf.service",
                "[D-BUS Service]\nName=ca.desrt.dconf\nExec=/usr/libexec/dconf-service\n\
                 SystemdService=dconf.service\n"
            ),
            Ok(service("ca.desrt.dconf", "dconf.service"))
        );
        // Comments, blanks around `=`, another group's keys, and a key
        // D-Bus does not name, passed over.
        assert_eq!(
            read(
                "org.example.Spaced.service",
                "# SPDX-License-Identifier: LGPL-2.1-or-later\n\n[Desktop Entry]\n\
                 Name=Elsewhere\n[D-BUS Service]\r\n  Name = org.example.Spaced  \n\
                 AssumedAppArmorLabel=unconfined\nSystemdService= spaced.service\n"
            ),
            Ok(service("org.example.Spaced", "spaced.service"))
        );
        // systemd's own, which the bus waits for.
        assert_eq!(
            read(
                "org.freedesktop.systemd1.service",
                "[D-BUS Service]\nName=org.freedesktop.systemd1\nExec=/bin/false\nUser=root\n"
            ),
            Ok(Service {
                name: "org.freedesktop.systemd1".to_owned(),
                activation: Activation::Awaited,
            })
        );
    }

    /// Requirement: a file no bus can start a service by is refused, and
    /// says why (decision 0325; §5d rule 22). Technique: equivalence
    /// partitioning, one file of each refused class; boundary value
    /// analysis on the length. Oracle: the specifications, decision 0325,
    /// and [`super::LONGEST`].
    #[test]
    fn a_file_no_bus_can_start_a_service_by_is_refused_saying_why() {
        let named = "org.example.A.service";
        for (file, text, refusal) in [
            (named, "Name=org.example.A\n", Error::Line { line: 1 }),
            (
                named,
                "[D-BUS Service]\nName org.example.A\n",
                Error::Line { line: 2 },
            ),
            (named, "[D-BUS Service]\n=x\n", Error::Line { line: 2 }),
            (
                named,
                "[D-BUS Service]\nName=org.example.A\nName=org.example.B\n",
                Error::Twice {
                    key: "Name".to_owned(),
                },
            ),
            (named, "[D-BUS Service]\nExec=/bin/a\n", Error::Unnamed),
            (named, "[Other]\nName=org.example.A\n", Error::Unnamed),
            (
                ":1.2.service",
                "[D-BUS Service]\nName=:1.2\n",
                Error::Name(":1.2".to_owned()),
            ),
            (
                "a.service",
                "[D-BUS Service]\nName=a\n",
                Error::Name("a".to_owned()),
            ),
            (
                "org.example.B.service",
                "[D-BUS Service]\nName=org.example.A\nSystemdService=a.service\n",
                Error::Misnamed {
                    name: "org.example.A".to_owned(),
                },
            ),
            (
                named,
                "[D-BUS Service]\nName=org.example.A\nExec=/usr/libexec/a\n",
                Error::NoUnit {
                    name: "org.example.A".to_owned(),
                },
            ),
            (
                named,
                "[D-BUS Service]\nName=org.example.A\nSystemdService=\n",
                Error::NoUnit {
                    name: "org.example.A".to_owned(),
                },
            ),
        ] {
            assert_eq!(read(file, text), Err(refusal), "{text:?}");
        }
        // The length's boundary: the longest file read, one byte more not.
        let file = "[D-BUS Service]\nName=org.example.A\nSystemdService=a.service\n";
        let longest = format!("{file}{}", "#".repeat(super::LONGEST - file.len()));
        assert_eq!(longest.len(), super::LONGEST);
        assert!(read(named, &longest).is_ok());
        assert_eq!(read(named, &format!("{longest}#")), Err(Error::Long));
        for (error, said) in [
            (Error::Long, "it is longer than 65536 bytes"),
            (
                Error::Line { line: 3 },
                "its line 3 is no comment, no group and no key's value within a group",
            ),
            (
                Error::Twice {
                    key: "Name".to_owned(),
                },
                "its group [D-BUS Service] gives Name twice",
            ),
            (
                Error::Unnamed,
                "it names no service: no Name= in a group [D-BUS Service]",
            ),
            (
                Error::Name("a".to_owned()),
                "its Name= \"a\" is no well-known bus name",
            ),
            (
                Error::Misnamed {
                    name: "o.A".to_owned(),
                },
                "it gives the name o.A, and is not named o.A.service",
            ),
            (
                Error::NoUnit {
                    name: "o.A".to_owned(),
                },
                "it names no unit (SystemdService=), so o.A could be started only by D-Bus's \
                 set-user-ID activation helper, which no image carries (decision 0325)",
            ),
        ] {
            assert_eq!(error.to_string(), said);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: whatever a file holds is read as a service or
        /// refused, never a panic, and a service read is named for its
        /// file and started by a unit or awaited. Technique: property over
        /// arbitrary text. Oracle: the module's rules.
        #[test]
        fn any_text_is_a_service_named_for_its_file_or_refused(
            text in "(\\[D-BUS Service\\]\n)?((Name|SystemdService|Exec|#)=?[a-z.]{0,12}\n){0,4}\\PC{0,40}",
        ) {
            if let Ok(read) = read("org.example.A.service", &text) {
                prop_assert_eq!(read.name.as_str(), "org.example.A");
                prop_assert!(matches!(read.activation, Activation::Unit(ref unit) if !unit.is_empty()));
            }
        }
    }
}
