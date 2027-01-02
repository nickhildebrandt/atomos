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
//! `dbus-daemon` 1.16 reads them: read by the one reader of the format,
//! `atomos-desktop-entry`'s key file, in the daemon's dialect
//! ([`keyfile::read_service`]), which reads a file to the lines GLib reads,
//! hands out each value with its escapes taken out, and refuses at its
//! line every text the daemon refuses or reads otherwise --
//! a blank before a line, a blank but a space beside a key's `=`, a key of
//! other than letters, digits and `-`, a value that does not unescape, a
//! group named or a key given twice (decision 0342, amended 2026-12-27). The
//! group [`GROUP`] alone is read: its `Name`, the well-known name the
//! service owns; its `SystemdService`, the unit that runs it; and its
//! `Exec` and `User`, kept as the file says them for the image's checks --
//! the bus forks nothing and runs no service as a user of its own (research
//! `dbus-broker.md` §4.5). Each is a string, its escapes taken out by the
//! dialect as the daemon takes them out (`bus_desktop_file_get_string`),
//! which refuses a file with a value that does not unescape; every key D-Bus
//! does not name is passed over.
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

use atomos_desktop_entry::keyfile;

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
        /// A text `dbus-daemon` does not read as GLib does, or GLib refuses,
        /// at its line.
        #[error("it does not read as a key file in dbus-daemon's dialect")]
        KeyFile(#[from] keyfile::Error),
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

/// A service file read: the well-known name it makes activatable, what
/// starts it, and the program and the user its file names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// The well-known name.
    pub name: String,
    /// What starts it.
    pub activation: Activation,
    /// The program its file names (`Exec=`), as it says it: what
    /// `dbus-daemon` would run, and no bus of atomos's runs.
    pub exec: Option<String>,
    /// The user its file names (`User=`): whom `dbus-daemon`'s helper
    /// would run it as, which no image carries.
    pub user: Option<String>,
}

/// The service the file `file_name` -- its name, without its directory --
/// says by `text`, read in `dbus-daemon`'s dialect of the key file.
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
    let file = keyfile::read_service(text)?;
    let string = |key: &str| file.string(GROUP, key).map(str::to_owned);
    let name = string("Name").ok_or(Error::Unnamed)?;
    let well_known = crate::names::BusName::read(&name)
        .ok()
        .filter(|read| !read.is_unique());
    if well_known.is_none() {
        return Err(Error::Name(name));
    }
    if file_name.strip_suffix(SUFFIX) != Some(name.as_str()) {
        return Err(Error::Misnamed { name });
    }
    let activation = match string("SystemdService").filter(|unit| !unit.is_empty()) {
        Some(unit) => Activation::Unit(unit),
        None if name == SYSTEMD => Activation::Awaited,
        None => return Err(Error::NoUnit { name }),
    };
    Ok(Service {
        activation,
        exec: string("Exec"),
        user: string("User"),
        name,
    })
}

#[cfg(test)]
mod tests {
    use atomos_desktop_entry::keyfile::{self, Departure, Malformed};
    use proptest::prelude::*;

    use super::{Activation, Error, Service, read};

    /// The service `name` started by `unit`, its file naming `exec` as its
    /// program and no user.
    fn service(name: &str, unit: &str, exec: Option<&str>) -> Service {
        Service {
            name: name.to_owned(),
            activation: Activation::Unit(unit.to_owned()),
            exec: exec.map(str::to_owned),
            user: None,
        }
    }

    /// The daemon's dialect's refusal of a file, at `line`.
    fn departs(line: usize, departure: Departure) -> Error {
        Error::KeyFile(keyfile::Error::DBus { line, departure })
    }

    /// Verifies: REQ-SEC-249. Technique: partition. Oracle: specification.
    /// A bus's service file is read as the D-Bus Specification and the
    /// Desktop Entry Specification write it, Debian's own files among them,
    /// and as dbus-daemon 1.16 reads it (decision 0228, amended 2026-12-26;
    /// decision 0342, amended 2026-12-27): each valid form, its expected
    /// service from the files dconf-service 0.40 and systemd 257 ship.
    #[test]
    fn a_service_file_names_its_service_and_the_unit_that_starts_it() {
        assert_eq!(
            read(
                "ca.desrt.dconf.service",
                "[D-BUS Service]\nName=ca.desrt.dconf\nExec=/usr/libexec/dconf-service\n\
                 SystemdService=dconf.service\n"
            ),
            Ok(service(
                "ca.desrt.dconf",
                "dconf.service",
                Some("/usr/libexec/dconf-service")
            ))
        );
        // Comments, spaces around `=`, lines ended by a carriage return and
        // a line feed, another group's keys, a key D-Bus does not name, and
        // a value's escapes taken out.
        assert_eq!(
            read(
                "org.example.Spaced.service",
                "# SPDX-License-Identifier: LGPL-2.1-or-later\n\n[Desktop Entry]\n\
                 Name=Elsewhere\n[D-BUS Service]\r\nName = org.example.Spaced\r\n\
                 AssumedAppArmorLabel=unconfined\nSystemdService= spaced.service\n\
                 Exec=/usr/libexec/spaced\\s--quiet\n"
            ),
            Ok(service(
                "org.example.Spaced",
                "spaced.service",
                Some("/usr/libexec/spaced --quiet")
            ))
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
                exec: Some("/bin/false".to_owned()),
                user: Some("root".to_owned()),
            })
        );
    }

    /// Verifies: REQ-SEC-249, REQ-SEC-3. Technique: partition, boundary. Oracle: specification.
    /// A file no bus can start a service by, and one dbus-daemon and GLib do
    /// not read alike, is refused (decision 0325): one file of each refused
    /// class, its refusal from the specifications, decision 0325,
    /// dbus-daemon's `bus/desktop-file.c` and [`super::LONGEST`].
    #[test]
    fn a_file_no_bus_can_start_a_service_by_is_refused_saying_why() {
        let named = "org.example.A.service";
        for (file, text, refusal) in [
            (
                named,
                "Name=org.example.A\n",
                Error::KeyFile(keyfile::Error::Ungrouped { line: 1 }),
            ),
            (
                named,
                "[D-BUS Service]\nName org.example.A\n",
                Error::KeyFile(keyfile::Error::Unreadable { line: 2 }),
            ),
            (
                named,
                "[D-BUS Service]\n=x\n",
                Error::KeyFile(keyfile::Error::Unreadable { line: 2 }),
            ),
            (
                named,
                "[D-BUS Service]\nName=org.example.A\nName=org.example.B\n",
                departs(
                    3,
                    Departure::KeyTwice {
                        group: super::GROUP.to_owned(),
                        key: "Name".to_owned(),
                    },
                ),
            ),
            // The daemon reads a key without a name (bus/desktop-file.c
            // :489-499), and refuses the file.
            (
                named,
                "[D-BUS Service]\n  Name=org.example.A\nSystemdService=a.service\n",
                departs(2, Departure::Indented),
            ),
            // It reads the first group of a name, GLib both.
            (
                named,
                "[D-BUS Service]\nName=org.example.A\n[D-BUS Service]\nSystemdService=a.service\n",
                departs(3, Departure::GroupTwice(super::GROUP.to_owned())),
            ),
            // A value's blanks at its end are the value's, to the daemon and
            // to GLib.
            (
                named,
                "[D-BUS Service]\nName=org.example.A \nSystemdService=a.service\n",
                Error::Name("org.example.A ".to_owned()),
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
    }

    /// Verifies: REQ-SEC-249. Technique: partition. Oracle: specification.
    /// Every refusal says why, with every cause under it (§5d rules 22 and
    /// 39): one refusal of each kind, in the module's words.
    #[test]
    fn each_refusal_says_why_with_its_cause() {
        for (error, said) in [
            (Error::Long, "it is longer than 65536 bytes"),
            (
                departs(
                    3,
                    Departure::KeyTwice {
                        group: super::GROUP.to_owned(),
                        key: "Name".to_owned(),
                    },
                ),
                "it does not read as a key file in dbus-daemon's dialect: line 3: dbus-daemon 1.16 \
                 does not read it as GLib does: [D-BUS Service] gives Name twice: dbus-daemon \
                 reads the first, GLib the last",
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
            assert_eq!(atomos_error::said(&error), said);
        }
    }

    /// Verifies: REQ-SEC-249. Technique: partition. Oracle: specification.
    /// Each key the reader reads is given with its escapes taken out, and a
    /// file with one that does not unescape is refused at its line, as
    /// dbus-daemon refuses it (`bus/desktop-file.c`:539-543): the expected
    /// strings from the escapes of :188-272.
    #[test]
    fn each_key_read_is_unescaped_and_one_that_does_not_unescape_refuses_the_file() {
        assert_eq!(
            read(
                "org.example.A.service",
                "[D-BUS Service]\nName=org.example.A\nSystemdService=a\\x2dsvc.service\\s\n\
                 Exec=/a\\tb\nUser=a\\\\b\n"
            ),
            Err(departs(3, Departure::Escape(Malformed::Escape('x'))))
        );
        assert_eq!(
            read(
                "org.example.A.service",
                "[D-BUS Service]\nName=org.example.A\nSystemdService=a.service\\s\nExec=/a\\tb\n\
                 User=a\\\\b\n"
            ),
            Ok(Service {
                name: "org.example.A".to_owned(),
                activation: Activation::Unit("a.service ".to_owned()),
                exec: Some("/a\tb".to_owned()),
                user: Some("a\\b".to_owned()),
            })
        );
        for key in ["Name", "SystemdService", "Exec", "User"] {
            let text = format!("[D-BUS Service]\n{key}=\\q\n");
            assert_eq!(
                read("org.example.A.service", &text),
                Err(departs(2, Departure::Escape(Malformed::Escape('q')))),
                "{key}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SEC-249. Technique: property. Oracle: invariant.
        /// Whatever a file holds is read as a service or refused, never a
        /// panic, and a service read is named for its file and started by
        /// a unit or awaited.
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
