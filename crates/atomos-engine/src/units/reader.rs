// SPDX-License-Identifier: Apache-2.0

//! The reader of a tree's units: which files are units that start
//! commands, which unit each is of, and the commands of each line that
//! starts them -- their lines, words, prefixes and specifiers read by the
//! one reader of unit files, `atomos-unit-file` (systemd.service(5),
//! systemd.syntax(7), systemd.unit(5)), which the tests' harness reads a
//! unit's start lines by as well. The edges a unit draws are the programs
//! it reads ([`crate::edges`], REQ-IMAGE-7).

use atomos_unit_file::Statement;
pub(crate) use atomos_unit_file::command::{
    Error, UNKNOWN, Unit, UnitCommand, specified, unit_commands,
};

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

/// An assignment that starts commands, said `Key=value`, and its commands
/// as systemd reads them or why it does not read them as written.
pub(crate) type Starting = (String, Result<Vec<UnitCommand>, Error>);

/// Each assignment of a unit's `text` that starts commands ([`STARTS`]),
/// said `Key=value`, its continuations joined, with its commands as
/// systemd reads them, or why systemd does not read them as written; and
/// the line systemd refuses, where the text holds one. Of a drop-in
/// (`drop_in`) systemd reads the assignments before that line; of a unit's
/// own file, none, as it loads nothing of it.
pub(crate) fn unit_starts(
    text: &str,
    unit: &Unit,
    drop_in: bool,
) -> (Vec<Starting>, Option<atomos_unit_file::Refused>) {
    let statements = atomos_unit_file::statements(text);
    let refused = statements.iter().find_map(|statement| match statement {
        Statement::Refused(refused) => Some(refused.clone()),
        _ => None,
    });
    if refused.is_some() && !drop_in {
        return (Vec::new(), refused);
    }
    let starts = statements
        .into_iter()
        .filter_map(|statement| match statement {
            Statement::Assigned(assignment) if STARTS.contains(&assignment.key.as_str()) => Some((
                format!("{}={}", assignment.key, assignment.value),
                unit_commands(&assignment.value, unit),
            )),
            _ => None,
        })
        .collect();
    (starts, refused)
}

/// Whether the file at `path` is a drop-in: a file of a directory whose
/// name ends in `.d`, as systemd reads one over a unit.
pub(crate) fn a_drop_in(path: &str) -> bool {
    path.rsplit_once('/').is_some_and(|(directory, _)| {
        std::path::Path::new(directory)
            .extension()
            .is_some_and(|extension| extension == "d")
    })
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
    use super::{Unit, a_unit, unit_of, unit_starts};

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

    #[test]
    fn a_unit_s_starting_lines_are_its_assignments_as_systemd_reads_them() {
        let unit = unit_of(
            "etc/systemd/system/a.service",
            "etc/systemd/system/a.service",
        );
        // A comment inside the continued line is no part of it; a word
        // systemd reads otherwise is said so.
        let (starts, refused) = unit_starts(
            "[Service]\nExecStart = /bin/a \\\n# dropped\n  b\nExecStop='/bin/c\nUser=x\n",
            &unit,
            false,
        );
        assert_eq!(refused, None);
        assert_eq!(
            starts
                .iter()
                .map(|(line, commands)| (
                    line.as_str(),
                    commands
                        .as_ref()
                        .map(|commands| commands
                            .iter()
                            .map(|command| command.words.clone())
                            .collect::<Vec<_>>())
                        .map_err(|error| atomos_error::said(&error))
                ))
                .collect::<Vec<_>>(),
            [
                (
                    "ExecStart=/bin/a    b",
                    Ok(vec![vec!["/bin/a".to_owned(), "b".to_owned()]])
                ),
                (
                    "ExecStop='/bin/c",
                    Err("a ' it opens is never closed".to_owned())
                ),
            ]
        );
        // systemd loads nothing of a unit's own file whose header is
        // broken: it starts nothing, and the refusal is said. Of a drop-in
        // it reads the lines before the refusal (measured, systemd 257).
        let broken = "[Service]\nExecStartPre=/bin/p\n[Broken\nExecStart=/bin/a\n";
        let (own, refused) = unit_starts(broken, &unit, false);
        assert_eq!(own, []);
        assert_eq!(
            refused.map(|refused| refused.to_string()).as_deref(),
            Some("3:1: the section header \"[Broken\" does not end in `]`")
        );
        let (dropped, refused) = unit_starts(broken, &unit, true);
        assert_eq!(
            dropped
                .iter()
                .map(|(line, _)| line.as_str())
                .collect::<Vec<_>>(),
            ["ExecStartPre=/bin/p"]
        );
        assert!(refused.is_some());
    }

    #[test]
    fn a_drop_in_is_a_file_of_a_directory_ending_in_dot_d() {
        assert!(super::a_drop_in(
            "usr/lib/systemd/system/a.service.d/b.conf"
        ));
        assert!(!super::a_drop_in("usr/lib/systemd/system/a.service"));
        assert!(!super::a_drop_in("a.service"));
    }
}
