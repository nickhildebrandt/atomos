// SPDX-License-Identifier: Apache-2.0

//! The reader of a tree's units: which files are units that start
//! commands, which unit each is of, and the commands of each line that
//! starts them, read by the one reader of systemd's unit syntax
//! (`atomos-unit-syntax`, systemd.service(5), systemd.syntax(7),
//! systemd.unit(5)). The edges a unit draws are the programs it reads
//! ([`crate::edges`], REQ-IMAGE-7).

use atomos_unit_syntax::{Error, Unit, UnitCommand, unit_commands, unit_lines};

use super::STARTS;

/// The file name of `path`: what is after its last `/`.
pub(crate) fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The kinds of unit that start commands: a service, and a socket before
/// and after it listens.
pub(crate) const COMMANDING: &[&str] = &[".service", ".socket"];

/// Whether `path` is a unit that starts commands, or a drop-in over one,
/// in a directory systemd reads units from.
pub(crate) fn a_unit(path: &str) -> bool {
    let commanding = |name: &str| COMMANDING.iter().any(|kind| name.ends_with(kind));
    atomos_config::schema::UNIT_DIRECTORIES
        .iter()
        .any(|directory| {
            path.strip_prefix(directory.trim_start_matches('/'))
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|rest| match rest.split_once('/') {
                    None => commanding(rest),
                    Some((unit, file)) => unit.strip_suffix(".d").is_some_and(|unit| {
                        // `service.d` lays a drop-in over every service.
                        (commanding(unit) || COMMANDING.contains(&format!(".{unit}").as_str()))
                            && !file.contains('/')
                            && file.strip_suffix(".conf").is_some()
                    }),
                })
        })
}

/// Each line of a unit's `text` that starts commands ([`STARTS`]), its
/// continuations joined, with its commands as systemd reads them, or why
/// systemd does not read them as written.
pub(crate) fn unit_starts(
    text: &str,
    unit: &Unit,
) -> Vec<(String, Result<Vec<UnitCommand>, Error>)> {
    let mut out = Vec::new();
    for line in unit_lines(text) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if STARTS.contains(&key.trim()) {
            let commands = unit_commands(value.trim(), unit);
            out.push((line, commands));
        }
    }
    out
}

/// The unit of the file at `path`, which is the file at `at` once its
/// links are followed: a drop-in's by the directory it is in, a unit's by
/// the file systemd loads it from -- an alias's, its target's, whose name
/// systemd gives the unit -- and a linked unit's, a link to a file outside
/// the unit directories, by the link; the system's unless it is in a
/// directory of a person's units.
pub(crate) fn unit_of(path: &str, at: &str) -> Unit {
    let system = !path.contains("systemd/user");
    let name = match path
        .rsplit('/')
        .nth(1)
        .and_then(|parent| parent.strip_suffix(".d"))
    {
        Some(unit) if unit.contains('.') => Some(unit.to_owned()),
        Some(_) => None,
        // A link to a file outside the unit directories names a linked
        // unit, which is named as the link.
        None if a_unit(at) => Some(file_name(at).to_owned()),
        None => Some(file_name(path).to_owned()),
    };
    Unit { name, system }
}

#[cfg(test)]
mod tests {
    use atomos_unit_syntax::Unit;

    use super::{a_unit, unit_of, unit_starts};

    /// The unit named `name`, the system's or a person's.
    fn named(name: Option<&str>, system: bool) -> Unit {
        Unit {
            name: name.map(str::to_owned),
            system,
        }
    }

    /// Verifies: REQ-IMAGE-7. Technique: partition -- a template, an
    /// instance's drop-in, a drop-in over every service, a person's unit,
    /// an alias and a linked unit. Oracle: specification (systemd.unit(5):
    /// a drop-in is of the unit its directory names, an alias is loaded
    /// under its target's name, a linked unit under the link's).
    #[test]
    fn a_unit_file_is_of_the_unit_systemd_loads_it_as() {
        for (path, at, unit) in [
            (
                "etc/systemd/system/a-b@.service",
                "etc/systemd/system/a-b@.service",
                named(Some("a-b@.service"), true),
            ),
            (
                "usr/lib/systemd/system/a-b@c.service.d/x.conf",
                "usr/lib/systemd/system/a-b@c.service.d/x.conf",
                named(Some("a-b@c.service"), true),
            ),
            (
                "etc/systemd/system/service.d/x.conf",
                "etc/systemd/system/service.d/x.conf",
                named(None, true),
            ),
            (
                "usr/lib/systemd/user/a.service",
                "usr/lib/systemd/user/a.service",
                named(Some("a.service"), false),
            ),
            (
                "etc/systemd/system/b.service",
                "usr/lib/systemd/system/a.service",
                named(Some("a.service"), true),
            ),
            (
                "etc/systemd/system/o.service",
                "opt/o/real",
                named(Some("o.service"), true),
            ),
        ] {
            assert_eq!(unit_of(path, at), unit, "{path} at {at}");
        }
    }

    /// Verifies: REQ-IMAGE-7. Technique: partition -- a service, a socket,
    /// drop-ins over one and over every service, and files that are none.
    /// Oracle: specification (systemd.unit(5) "Unit File Load Path").
    #[test]
    fn a_unit_is_a_service_or_a_socket_or_a_drop_in_over_one() {
        for path in [
            "usr/lib/systemd/system/a.service",
            "etc/systemd/system/a.socket",
            "etc/systemd/system/a.service.d/x.conf",
            "etc/systemd/system/service.d/x.conf",
        ] {
            assert!(a_unit(path), "{path}");
        }
        for path in [
            "usr/lib/systemd/system/a.timer",
            "etc/systemd/system/a.service.d/x.txt",
            "etc/systemd/system/a.service.d/y/x.conf",
            "usr/share/dbus-1/services/a.service",
        ] {
            assert!(!a_unit(path), "{path}");
        }
    }

    /// Verifies: REQ-IMAGE-7. Technique: partition -- a line that starts
    /// commands, continued, one systemd does not read as written, and a
    /// line of another key. Oracle: specification (systemd.service(5)
    /// "Command lines").
    #[test]
    fn each_line_that_starts_commands_is_read_whole() {
        let unit = unit_of(
            "usr/lib/systemd/system/a.service",
            "usr/lib/systemd/system/a.service",
        );
        let read = unit_starts(
            "[Service]\nExecStart=/x %n \\\n  b\nExecStop=/y \\q\nUser=a\n",
            &unit,
        );
        let lines: Vec<&str> = read.iter().map(|(line, _)| line.as_str()).collect();
        assert_eq!(lines, ["ExecStart=/x %n    b", "ExecStop=/y \\q"]);
        let started: Vec<Vec<String>> = read[0]
            .1
            .iter()
            .flatten()
            .map(|command| command.words.clone())
            .collect();
        assert_eq!(started, [["/x", "a.service", "b"]]);
        assert!(read[1].1.is_err());
    }
}
