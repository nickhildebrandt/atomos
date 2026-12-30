// SPDX-License-Identifier: Apache-2.0

//! The reader of systemd's units: which files are units, and their command
//! lines specified as systemd reads them (systemd.service(5),
//! systemd.unit(5)) -- their lines, words and prefixes read by the one
//! reader of unit files, `atomos-unit-file`. The edges a unit draws are the
//! programs it reads ([`crate::edges`], REQ-IMAGE-7).

use atomos_unit_file::command::{self, word};
use atomos_unit_file::{BLANKS, Statement};

use super::STARTS;

/// Why the reader does not take a line of a unit as systemd reads it: what
/// systemd refuses, warns of, or reads otherwise than written.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Error {
    /// A program only the machine determines.
    #[error("only the machine determines the program {word:?}")]
    FilledIn {
        /// The word, as the line writes it.
        word: String,
    },
    /// A word systemd reads otherwise than written: a quote not closed, an
    /// escape it does not decode.
    #[error(transparent)]
    Word(#[from] atomos_unit_file::command::Unread),
    /// A specifier systemd does not know.
    #[error("{word:?} holds a specifier systemd does not know")]
    Specifier {
        /// The word.
        word: String,
    },
}

/// What a word holds where only the machine fills it in: a variable, a
/// specifier the image does not determine. systemd refuses a NUL byte in a
/// word, so it stands for nothing a file says.
pub(crate) const UNKNOWN: char = '\0';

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

/// The unit a unit file or a drop-in is of, as its specifiers need it.
pub(crate) struct Unit {
    /// Its name, `name.service` or `name@instance.service`: none for a
    /// drop-in over every unit of a type (`service.d`).
    pub(crate) name: Option<String>,
    /// Whether the system's service manager runs it, or a person's.
    pub(crate) system: bool,
}

impl Unit {
    /// The unit of the file at `path`, which is the file at `at` once its
    /// links are followed: a drop-in's by the directory it is in, a unit's
    /// by the file systemd loads it from -- an alias's, its target's, whose
    /// name systemd gives the unit -- and a linked unit's, a link to a file
    /// outside the unit directories, by the link.
    pub(crate) fn of(path: &str, at: &str) -> Self {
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
        Self { name, system }
    }
}

/// One command of a unit's line: its prefixes and its words, its program
/// first.
pub(crate) struct UnitCommand {
    pub(crate) prefixes: String,
    pub(crate) words: Vec<String>,
}

/// The commands of a unit's `Exec*=` value `value`, as systemd reads them
/// (`config_parse_exec`, systemd.service(5) "Command lines"): words split
/// and decoded ([`word`]), a lone `;` between two commands, `\;` a word
/// `;`; each command's prefixes taken off its first word, each once,
/// as systemd takes them; specifiers resolved ([`specified`]), and a word
/// a variable fills in known for one only the machine fills in.
///
/// # Errors
///
/// Why systemd does not read it as written: an escape it does not decode,
/// a quote not closed, a specifier it does not know, a program only the
/// machine determines.
pub(crate) fn unit_commands(value: &str, unit: &Unit) -> Result<Vec<UnitCommand>, Error> {
    let mut commands = Vec::new();
    let mut rest = value;
    while let Some(first) = word(&mut rest)? {
        if first == ";" {
            continue;
        }
        let prefixes = command::prefixes(&first).to_owned();
        let program = specified(&first[prefixes.len()..], unit)?;
        if program.contains(UNKNOWN) {
            return Err(Error::FilledIn { word: first });
        }
        let mut words = vec![program];
        loop {
            let left = rest.trim_start_matches(BLANKS);
            if let Some(after) = left.strip_prefix(';')
                && (after.is_empty() || after.starts_with(BLANKS))
            {
                rest = after;
                break;
            }
            if let Some(after) = left.strip_prefix("\\;")
                && (after.is_empty() || after.starts_with(BLANKS))
            {
                words.push(";".to_owned());
                rest = after;
                continue;
            }
            let Some(next) = word(&mut rest)? else {
                break;
            };
            let next = specified(&next, unit)?;
            words.push(if prefixes.contains(':') {
                next
            } else {
                substituted(&next)
            });
        }
        // `@` hands the process a name of its own, the second word, which
        // is no argument -- but for one a variable fills in, which may be
        // several words, the rest of them arguments: kept, for whatever it
        // may hand a wrapper.
        if prefixes.contains('@') && words.get(1).is_some_and(|name| !name.contains(UNKNOWN)) {
            words.remove(1);
        }
        commands.push(UnitCommand { prefixes, words });
    }
    Ok(commands)
}

/// The specifiers systemd knows (systemd.unit(5) "Specifiers").
pub(crate) const SPECIFIERS: &str = "aAbBCdDEfgGhHiIjJlLmMnNopPqsStTuUvVwWyY%";

/// `word` with its specifiers resolved as systemd resolves them in a
/// system unit (`unit_full_printf`): those the unit's name and the system's
/// directories determine, and each other, which only the machine resolves,
/// standing for a word it fills in ([`UNKNOWN`]).
///
/// # Errors
///
/// A specifier systemd does not know.
pub(crate) fn specified(word: &str, unit: &Unit) -> Result<String, Error> {
    walked(word, SPECIFIERS, |specifier| {
        specifier_value(specifier, unit)
    })
    .map_err(|_| Error::Specifier {
        word: word.to_owned(),
    })
}

/// `word` with its specifiers resolved as systemd's one walk of them,
/// `specifier_printf` (src/shared/specifier.c), resolves them against a
/// table: each letter of `table` by `value` -- what the image determines,
/// or none, which only the machine knows ([`UNKNOWN`]); `%%` a `%`; a `%`
/// before a character that is neither a letter nor a digit kept with it;
/// and a `%` that ends the word kept as it is. A unit's table and a
/// `tmpfiles.d` line's are their callers', the walk is this one.
///
/// # Errors
///
/// The letter or digit after a `%` that `table` does not hold.
pub(crate) fn walked(
    word: &str,
    table: &str,
    value: impl Fn(char) -> Option<String>,
) -> Result<String, char> {
    let mut resolved = String::new();
    let mut characters = word.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            resolved.push(character);
            continue;
        }
        match characters.next() {
            // `%%` is a `%`, and a stray `%` at the end stays one ("If
            // string ended with a stray %, also end with %").
            None | Some('%') => resolved.push('%'),
            Some(specifier) if table.contains(specifier) => match value(specifier) {
                Some(value) => resolved.push_str(&value),
                None => resolved.push(UNKNOWN),
            },
            // A letter or a digit no table holds is refused (`EBADSLT`);
            // anything else is no specifier, kept with its `%`.
            Some(specifier) if specifier.is_ascii_alphanumeric() => return Err(specifier),
            Some(other) => {
                resolved.push('%');
                resolved.push(other);
            }
        }
    }
    Ok(resolved)
}

/// What the specifier `%specifier` of `unit` stands for, where the image
/// determines it.
pub(crate) fn specifier_value(specifier: char, unit: &Unit) -> Option<String> {
    let name = unit.name.as_deref();
    let stem = name.map(|name| name.rsplit_once('.').map_or(name, |(stem, _)| stem));
    let prefix = stem.map(|stem| stem.split_once('@').map_or(stem, |(prefix, _)| prefix));
    let directory = |path: &str| unit.system.then(|| path.to_owned());
    match specifier {
        'n' => name.map(str::to_owned),
        'N' => stem.map(str::to_owned),
        'p' => prefix.map(str::to_owned),
        'j' => prefix.map(|prefix| prefix.rsplit('-').next().unwrap_or(prefix).to_owned()),
        'i' => stem
            .and_then(|stem| stem.split_once('@'))
            .map(|(_, instance)| instance.to_owned())
            .filter(|instance| !instance.is_empty()),
        't' => directory("/run"),
        'S' => directory("/var/lib"),
        'C' => directory("/var/cache"),
        'L' => directory("/var/log"),
        'E' => directory("/etc"),
        'h' => directory("/root"),
        'T' => Some("/tmp".to_owned()),
        'V' => Some("/var/tmp".to_owned()),
        _ => None,
    }
}

/// `word` as the service manager hands it to the program, its variables
/// expanded (`replace_env_argv`): a word that is a variable whole (`$NAME`)
/// or holds one (`${NAME}`) only the machine fills in ([`UNKNOWN`]); `$$`
/// a `$`.
pub(crate) fn substituted(word: &str) -> String {
    let a_name = |name: &str| {
        !name.is_empty()
            && name
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
    };
    if word.strip_prefix('$').is_some_and(a_name) {
        return UNKNOWN.to_string();
    }
    let mut expanded = String::new();
    let mut characters = word.chars();
    while let Some(character) = characters.next() {
        if character != '$' {
            expanded.push(character);
            continue;
        }
        match characters.next() {
            Some('{') => return UNKNOWN.to_string(),
            Some(other) if other != '$' => {
                expanded.push('$');
                expanded.push(other);
            }
            // `$$` is a `$`, and so is one that ends the word.
            _ => expanded.push('$'),
        }
    }
    expanded
}

#[cfg(test)]
mod tests {
    use super::{Error, UNKNOWN, Unit, unit_commands, unit_starts, walked};

    /// Verifies: systemd's one walk of specifiers (`specifier_printf`,
    /// src/shared/specifier.c), which a unit's words and a `tmpfiles.d`
    /// line's path each call with their own table. Technique: known answers
    /// of that walk: `%%` a `%`, a stray `%` at the end kept, a letter of
    /// the table resolved or left to the machine, a letter or digit outside
    /// it refused, any other character kept with its `%`.
    /// Oracle: specifier.c's `specifier_printf`.
    #[test]
    fn the_walk_of_specifiers_is_systemd_s_with_the_caller_s_table() {
        let value = |letter: char| (letter == 'a').then(|| "A".to_owned());
        assert_eq!(walked("x%a%%y%", "ab", value), Ok("xA%y%".to_owned()));
        assert_eq!(walked("%b", "ab", value), Ok(UNKNOWN.to_string()));
        assert_eq!(walked("/%c/", "ab", value), Err('c'));
        assert_eq!(walked("/%1", "ab", value), Err('1'));
        assert_eq!(walked("/%-/%.", "ab", value), Ok("/%-/%.".to_owned()));
        assert_eq!(walked("%", "", value), Ok("%".to_owned()));
        assert_eq!(walked("", "ab", value), Ok(String::new()));
    }

    /// The commands systemd reads of the value `value` of `unit`'s, each
    /// its prefixes and its words.
    fn read(value: &str, unit: &Unit) -> Result<Vec<(String, Vec<String>)>, Error> {
        unit_commands(value, unit).map(|commands| {
            commands
                .into_iter()
                .map(|command| (command.prefixes, command.words))
                .collect()
        })
    }

    fn owned(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn a_unit_s_commands_are_parted_and_prefixed_as_systemd_reads_them() {
        let template = Unit::of(
            "etc/systemd/system/a-b@.service",
            "etc/systemd/system/a-b@.service",
        );
        assert_eq!(
            read("-+/x a ; @/y name b ; ; /z \\; c", &template),
            Ok(vec![
                ("-+".to_owned(), owned(&["/x", "a"])),
                ("@".to_owned(), owned(&["/y", "b"])),
                (String::new(), owned(&["/z", ";", "c"])),
            ])
        );
        // Each prefix once, `+` never after `!`, `!` twice at most.
        for (value, prefixes, program) in [
            ("--/x", "-", "-/x"),
            ("!+/x", "!", "+/x"),
            ("!!!/x", "!!", "!/x"),
            ("+!/x", "+", "!/x"),
            ("@-:|/x", "@-:|", "/x"),
        ] {
            assert_eq!(
                read(value, &template),
                Ok(vec![(prefixes.to_owned(), owned(&[program]))]),
                "{value}"
            );
        }
    }

    #[test]
    fn a_unit_s_specifiers_and_variables_are_the_unit_s_or_the_machine_s() {
        let template = Unit::of(
            "etc/systemd/system/a-b@.service",
            "etc/systemd/system/a-b@.service",
        );
        let instance = Unit::of(
            "usr/lib/systemd/system/a-b@c.service.d/x.conf",
            "usr/lib/systemd/system/a-b@c.service.d/x.conf",
        );
        let every = Unit::of(
            "etc/systemd/system/service.d/x.conf",
            "etc/systemd/system/service.d/x.conf",
        );
        let person = Unit::of(
            "usr/lib/systemd/user/a.service",
            "usr/lib/systemd/user/a.service",
        );
        // A unit whose file is outside the unit directories is named as the
        // path it is read at.
        let outside = Unit::of("etc/systemd/system/o.service", "opt/o/real");
        assert_eq!(outside.name.as_deref(), Some("o.service"));
        assert!(outside.system);
        assert_eq!(
            read("/x %n %N %p %j %t %S %C %L %E %h %T %V %%", &instance),
            Ok(vec![(
                String::new(),
                owned(&[
                    "/x",
                    "a-b@c.service",
                    "a-b@c",
                    "a-b",
                    "b",
                    "/run",
                    "/var/lib",
                    "/var/cache",
                    "/var/log",
                    "/etc",
                    "/root",
                    "/tmp",
                    "/var/tmp",
                    "%",
                ])
            )])
        );
        let unknown = UNKNOWN.to_string();
        let plain = |words: Vec<String>| Ok(vec![(String::new(), words)]);
        assert_eq!(
            read("/x %i %H", &template),
            plain(vec!["/x".to_owned(), unknown.clone(), unknown.clone()])
        );
        assert_eq!(read("/x %i", &instance), plain(owned(&["/x", "c"])));
        // An alias's unit is named as its target, as systemd names it.
        let alias = Unit::of(
            "etc/systemd/system/b.service",
            "usr/lib/systemd/system/a.service",
        );
        assert_eq!(read("/x %n", &alias), plain(owned(&["/x", "a.service"])));
        assert_eq!(
            read("/x %n", &every),
            plain(vec!["/x".to_owned(), unknown.clone()])
        );
        assert_eq!(
            read("/x %h %t", &person),
            plain(vec!["/x".to_owned(), unknown.clone(), unknown.clone()])
        );
        assert_eq!(
            read("/x $A ${B} a$C $$D", &template),
            plain(vec![
                "/x".to_owned(),
                unknown.clone(),
                unknown,
                "a$C".to_owned(),
                "$D".to_owned()
            ])
        );
        assert_eq!(
            read(":/x $A", &template),
            Ok(vec![(":".to_owned(), owned(&["/x", "$A"]))])
        );
        for value in ["%i/x", "/x %z", "%H"] {
            assert!(read(value, &template).is_err(), "{value}");
        }
        // A `%` that ends a word stays one, as `specifier_printf` keeps it.
        assert_eq!(
            read("/x %", &template),
            plain(vec!["/x".to_owned(), "%".to_owned()])
        );
    }

    #[test]
    fn a_unit_s_starting_lines_are_its_assignments_as_systemd_reads_them() {
        let unit = Unit::of(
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
        assert!(own.is_empty());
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
