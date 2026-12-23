// SPDX-License-Identifier: Apache-2.0

//! Every makeshift a finished tree holds ([`atomos_config::makeshift`]),
//! whoever wrote the file: each kind of file read by a reader of its own --
//! units and their drop-ins, udev's rules, PAM's stacks, sshd's
//! configuration and the keys it is given, D-Bus's activation files and the
//! desktop's entries, the accounts' login shells -- and every executable
//! read for an interpreter line.
//!
//! What a line starts is followed as the kernel finds it, through every
//! link in the tree: a link named `sh` to `dash`, `env` handing its words to
//! a shell, a program that is itself a script. A word only the machine
//! resolves -- a specifier, a variable -- names no program here, and is
//! passed by.

use std::collections::BTreeMap;

use atomos_config::makeshift::{Finding, Kind, Makeshift, an_interpreter, runs_an_interpreter};
use atomos_config::state::OPERATOR_SERVICE;
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

/// The directories of the commands a person types: a script there is a
/// command of a person's, and a makeshift only where a program of the
/// system starts it.
const COMMANDS: &[&str] = &[
    "usr/bin",
    "usr/sbin",
    "bin",
    "sbin",
    "usr/local/bin",
    "usr/local/sbin",
    "usr/games",
];

/// Where systemd looks for a program a unit names without a path.
const SEARCHED: &[&str] = &[
    "usr/local/sbin",
    "usr/local/bin",
    "usr/sbin",
    "usr/bin",
    "sbin",
    "bin",
];

/// Where udev looks for a program a rule names without a path.
const UDEV_SEARCHED: &[&str] = &["usr/lib/udev", "lib/udev"];

/// The keys of a unit that start a program.
const STARTS: &[&str] = &[
    "ExecCondition",
    "ExecStartPre",
    "ExecStart",
    "ExecStartPost",
    "ExecReload",
    "ExecStop",
    "ExecStopPre",
    "ExecStopPost",
];

/// The keys of a udev rule that start a program.
const UDEV_STARTS: &[&str] = &["RUN", "PROGRAM", "IMPORT{program}", "RUN{program}"];

/// A finding of the tree's, and whether only a service the project declares
/// (`services:`) reaches it: the person's own, said and not refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The finding.
    pub finding: Finding,
    /// Whether only the units of services the project declares hold it,
    /// or start it.
    pub declared: bool,
}

/// What the image holds, judged against the list.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Audited {
    /// Each finding a member covers, with the member: what is left to
    /// remove.
    pub listed: Vec<(Makeshift, Finding)>,
    /// Each finding no member covers of a service the project declares:
    /// the person's own, said as a warning.
    pub declared: Vec<Finding>,
    /// Each finding no member covers of atomos's or of a package's: what
    /// the image is refused for.
    pub unlisted: Vec<Finding>,
}

impl Audited {
    /// The members the image holds, each once, in the list's order.
    #[must_use]
    pub fn members(&self) -> Vec<Makeshift> {
        Makeshift::ALL
            .iter()
            .copied()
            .filter(|member| self.listed.iter().any(|(held, _)| held == member))
            .collect()
    }
}

/// Every makeshift `image` holds, judged against the closed list.
#[must_use]
pub fn audited(image: &Rootfs) -> Audited {
    let mut audited = Audited::default();
    for Found { finding, declared } in found(image) {
        match Makeshift::covering(&finding) {
            Some(member) => audited.listed.push((member, finding)),
            None if declared => audited.declared.push(finding),
            None => audited.unlisted.push(finding),
        }
    }
    audited
}

/// Every makeshift `image` holds, in the order of the files that carry
/// them, one finding a file and a kind.
#[must_use]
pub fn found(image: &Rootfs) -> Vec<Found> {
    let entries = image.entries();
    let mut found = Findings::default();
    for (path, entry) in entries {
        let Content::File(contents) = &entry.content else {
            continue;
        };
        found.declaring = false;
        if let Some(line) = interpreter_line(entry, contents)
            && !in_a_command_directory(path)
        {
            found.add(path, Kind::Script, line);
        }
        let text = String::from_utf8_lossy(contents);
        if a_unit(path) {
            found.declaring = declared_by_the_project(&text);
            for line in unit_lines(&text) {
                found.unit_line(entries, path, &line);
            }
        } else if a_udev_rule(path) {
            for (line, program) in udev_programs(&text) {
                found.started(entries, path, &line, &program, UDEV_SEARCHED);
            }
        } else if a_pam_stack(path) {
            for (line, program) in pam_programs(&text) {
                found.started(entries, path, &line, &program, SEARCHED);
            }
        } else if an_sshd_configuration(path) {
            for line in forced_commands(&text) {
                found.add(path, Kind::Interpreted, line);
            }
        } else if a_file_of_keys(path) {
            for line in keyed_commands(&text) {
                found.add(path, Kind::Interpreted, line);
            }
        } else if a_bus_or_desktop_file(path) {
            for (line, program) in exec_lines(&text) {
                found.started(entries, path, &line, &program, SEARCHED);
            }
        } else if a_modprobe_file(path) {
            for line in modprobe_commands(&text) {
                found.add(path, Kind::Interpreted, line);
            }
        } else if path == "etc/passwd" {
            // A login shell is a shell: a person's, or the rescue's. Only
            // a script there is a makeshift.
            for shell in login_shells(&text) {
                found.script(entries, &shell, SEARCHED);
            }
        }
    }
    found.all.into_values().collect()
}

/// Whether a unit's text marks it as a service the project declares.
fn declared_by_the_project(text: &str) -> bool {
    text.lines().any(|line| {
        line.trim()
            .strip_prefix(OPERATOR_SERVICE)
            .is_some_and(|rest| rest.trim_start().starts_with('='))
    })
}

/// The findings, by their file and kind, each with its lines once.
#[derive(Default)]
struct Findings {
    all: BTreeMap<(String, Kind), Found>,
    /// Whether the file read now is a unit of a service the project
    /// declares.
    declaring: bool,
}

impl Findings {
    fn add(&mut self, path: &str, kind: Kind, line: String) {
        let declaring = self.declaring;
        let found = self
            .all
            .entry((path.to_owned(), kind))
            .or_insert_with(|| Found {
                finding: Finding {
                    path: path.to_owned(),
                    kind,
                    lines: Vec::new(),
                },
                declared: declaring,
            });
        // Reached once from anything else, it is no person's own.
        found.declared &= declaring;
        if !found.finding.lines.contains(&line) {
            found.finding.lines.push(line);
        }
    }

    /// A unit's line: its prefixes, and what its program is.
    fn unit_line(&mut self, entries: &BTreeMap<String, Entry>, path: &str, line: &str) {
        let Some((key, value)) = line.split_once('=') else {
            return;
        };
        if !STARTS.contains(&key.trim()) {
            return;
        }
        // A lone `;` parts the commands of one line, each with prefixes of
        // its own.
        for command in words(value).split(|word| word == ";") {
            let Some((first, rest)) = command.split_first() else {
                continue;
            };
            let program = first.trim_start_matches(['-', '@', '+', '!', ':', '|']);
            let prefixes = &first[..first.len() - program.len()];
            if prefixes.contains(['+', '!']) {
                self.add(path, Kind::Privileged, line.to_owned());
            }
            if prefixes.contains('|') {
                self.add(path, Kind::Interpreted, line.to_owned());
                continue;
            }
            // `@` hands the process a name of its own, the second word,
            // which is no argument.
            let arguments = if prefixes.contains('@') {
                rest.get(1..).unwrap_or_default()
            } else {
                rest
            };
            self.program(entries, path, line, program, arguments, SEARCHED);
        }
    }

    /// A line of a file that starts `program`, which is looked for in
    /// `searched` where it has no path.
    fn started(
        &mut self,
        entries: &BTreeMap<String, Entry>,
        path: &str,
        line: &str,
        command: &str,
        searched: &[&str],
    ) {
        let words = words(command);
        if let Some(program) = words.first() {
            self.program(entries, path, line, program, &words[1..], searched);
        }
    }

    /// What `program` is: an interpreter, `env` handing its words on, or a
    /// script; nothing where it names no file of the tree.
    fn program(
        &mut self,
        entries: &BTreeMap<String, Entry>,
        path: &str,
        line: &str,
        program: &str,
        arguments: &[String],
        searched: &[&str],
    ) {
        if program.contains(['%', '$']) {
            return;
        }
        let named = program.rsplit('/').next().unwrap_or(program);
        let found = located(entries, program, searched);
        let resolved = found
            .as_ref()
            .map(|(at, _)| at.rsplit('/').next().unwrap_or(at).to_owned());
        let by_its_words: Vec<String> = std::iter::once(named.to_owned())
            .chain(arguments.iter().cloned())
            .collect();
        if resolved.as_deref().is_some_and(an_interpreter) || runs_an_interpreter(&by_its_words) {
            self.add(path, Kind::Interpreted, line.to_owned());
            return;
        }
        if named == "env" || resolved.as_deref() == Some("env") {
            if let Some((next, after)) = run_by_env(arguments).split_first() {
                self.program(entries, path, line, next, after, searched);
            }
            return;
        }
        if let Some((at, bytes)) = found {
            self.script_at(&at, bytes);
        }
    }

    /// `program`, where it is a script.
    fn script(&mut self, entries: &BTreeMap<String, Entry>, program: &str, searched: &[&str]) {
        if let Some((at, bytes)) = located(entries, program, searched) {
            self.script_at(&at, bytes);
        }
    }

    /// The file at `at`, of `bytes`, where it is a script.
    fn script_at(&mut self, at: &str, bytes: &[u8]) {
        if let Some(interpreter) = first_line(bytes).filter(|first| first.starts_with("#!")) {
            self.add(at, Kind::Script, interpreter);
        }
    }
}

/// The command `env` runs, given `arguments`: past its options -- those
/// that take a word of their own (`-u`, `-C`) with it, and `-S`'s string
/// split into words -- and the variables it sets.
fn run_by_env(arguments: &[String]) -> Vec<String> {
    let mut rest = arguments.iter();
    while let Some(word) = rest.next() {
        match word.as_str() {
            "-u" | "--unset" | "-C" | "--chdir" => {
                rest.next();
            }
            "-S" | "--split-string" => {
                let split = rest.next().map_or_else(Vec::new, |string| words(string));
                return split.into_iter().chain(rest.cloned()).collect();
            }
            _ if word.starts_with("-S") || word.starts_with("--split-string=") => {
                let string = word
                    .strip_prefix("--split-string=")
                    .or_else(|| word.strip_prefix("-S"))
                    .unwrap_or_default();
                return words(string).into_iter().chain(rest.cloned()).collect();
            }
            _ if word.starts_with('-') || word.contains('=') => {}
            _ => return std::iter::once(word.clone()).chain(rest.cloned()).collect(),
        }
    }
    Vec::new()
}

/// The file `program` names, followed through every link, with its bytes:
/// by its path, or looked for in `searched`.
fn located<'a>(
    entries: &'a BTreeMap<String, Entry>,
    program: &str,
    searched: &[&str],
) -> Option<(String, &'a [u8])> {
    let found = if program.starts_with('/') {
        crate::deliver::followed(entries, program)
    } else if program.contains('/') {
        None
    } else {
        searched.iter().find_map(|directory| {
            crate::deliver::followed(entries, &format!("{directory}/{program}"))
        })
    };
    found.map(|(at, bytes, _)| (at, bytes))
}

/// The interpreter line of an executable file: none for a file no one may
/// run or that does not begin with one.
fn interpreter_line(entry: &Entry, contents: &[u8]) -> Option<String> {
    if entry.mode & 0o111 == 0 {
        return None;
    }
    first_line(contents).filter(|line| line.starts_with("#!"))
}

/// The first line of `bytes`, as text.
fn first_line(bytes: &[u8]) -> Option<String> {
    let end = bytes
        .iter()
        .position(|byte| *byte == b'\n')
        .unwrap_or(bytes.len());
    let line = String::from_utf8_lossy(&bytes[..end]).trim_end().to_owned();
    (!line.is_empty()).then_some(line)
}

/// Whether `path` is in one of the directories of the commands a person
/// types, directly.
fn in_a_command_directory(path: &str) -> bool {
    path.rsplit_once('/')
        .is_some_and(|(directory, _)| COMMANDS.contains(&directory))
}

/// The words of a command as systemd and udev split it: at blanks, a
/// quoted word whole, a backslash keeping the character after it.
fn words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut characters = command.chars();
    while let Some(character) = characters.next() {
        match (quote, character) {
            (_, '\\') => {
                if let Some(next) = characters.next() {
                    word.push(next);
                }
                started = true;
            }
            (Some(open), _) if character == open => quote = None,
            (Some(_), _) => word.push(character),
            (None, '"' | '\'') => {
                quote = Some(character);
                started = true;
            }
            (None, _) if character.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (None, _) => {
                word.push(character);
                started = true;
            }
        }
    }
    if started {
        words.push(word);
    }
    words
}

/// The kinds of unit that start commands: a service, and a socket before
/// and after it listens.
const COMMANDING: &[&str] = &[".service", ".socket"];

/// Whether `path` is a unit that starts commands, or a drop-in over one,
/// in a directory systemd reads units from.
fn a_unit(path: &str) -> bool {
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

/// The lines of a unit file, each whole: a line that ends in a backslash
/// goes on in the next, and comments are no lines.
fn unit_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut joined = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if joined.is_empty() && (trimmed.starts_with('#') || trimmed.starts_with(';')) {
            continue;
        }
        if let Some(continued) = trimmed.strip_suffix('\\') {
            joined.push_str(continued);
            joined.push(' ');
            continue;
        }
        joined.push_str(trimmed);
        lines.push(std::mem::take(&mut joined));
    }
    if !joined.is_empty() {
        lines.push(joined);
    }
    lines
}

/// Whether `path` is a rule file of udev's.
fn a_udev_rule(path: &str) -> bool {
    [
        "etc/udev/rules.d/",
        "usr/local/lib/udev/rules.d/",
        "usr/lib/udev/rules.d/",
        "lib/udev/rules.d/",
        "run/udev/rules.d/",
    ]
    .iter()
    .any(|directory| {
        path.strip_prefix(directory)
            .is_some_and(|name| !name.contains('/') && name.strip_suffix(".rules").is_some())
    })
}

/// Each line of a udev rule file that starts a program, with the program's
/// command: a line ending in a backslash goes on in the next, and its keys
/// are `KEY{attribute}op"value"`, a comma between two.
fn udev_programs(text: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for line in unit_lines(text) {
        let mut rest = line.as_str();
        while let Some(quote) = rest.find('"') {
            let (head, after) = rest.split_at(quote);
            let Some(end) = closing(&after[1..]) else {
                break;
            };
            let value = &after[1..=end];
            let key = head
                .trim_start_matches([',', ' ', '\t'])
                .trim_end_matches(['=', '+', '-', ':', '!', ' ', '\t'])
                .trim();
            if UDEV_STARTS.contains(&key) {
                found.push((line.clone(), value.replace("\\\"", "\"")));
            }
            rest = &after[end + 2..];
        }
    }
    found
}

/// Where the quoted value that `text` begins inside of ends: the index of
/// its closing quote, a backslash keeping the quote after it.
fn closing(text: &str) -> Option<usize> {
    let mut escaped = false;
    for (at, character) in text.char_indices() {
        match character {
            '\\' if !escaped => escaped = true,
            '"' if !escaped => return Some(at),
            _ => escaped = false,
        }
    }
    None
}

/// Whether `path` is a PAM stack.
fn a_pam_stack(path: &str) -> bool {
    ["etc/pam.d/", "usr/lib/pam.d/"].iter().any(|directory| {
        path.strip_prefix(directory)
            .is_some_and(|name| !name.contains('/'))
    })
}

/// Each line of a PAM stack that hands a program to `pam_exec`, with the
/// program's command: the module's arguments after its options.
fn pam_programs(text: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let words = words(trimmed);
        let Some(module) = words
            .iter()
            .position(|word| word.rsplit('/').next() == Some("pam_exec.so"))
        else {
            continue;
        };
        // pam_exec's options are words of their own before the program:
        // `debug`, `quiet`, `log=...`, `type=...` and the like.
        let command: Vec<&str> = words[module + 1..]
            .iter()
            .skip_while(|word| !word.starts_with('/'))
            .map(String::as_str)
            .collect();
        if !command.is_empty() {
            found.push((trimmed.to_owned(), command.join(" ")));
        }
    }
    found
}

/// Whether `path` is sshd's configuration, or a part of it.
fn an_sshd_configuration(path: &str) -> bool {
    path == "etc/ssh/sshd_config"
        || path
            .strip_prefix("etc/ssh/sshd_config.d/")
            .is_some_and(|name| !name.contains('/') && name.strip_suffix(".conf").is_some())
}

/// Each line of sshd's configuration that forces a command, which sshd
/// hands to the account's shell to run.
fn forced_commands(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| {
            let mut words = line.splitn(2, [' ', '\t', '=']);
            words
                .next()
                .is_some_and(|keyword| keyword.eq_ignore_ascii_case("ForceCommand"))
                && words
                    .next()
                    .is_some_and(|command| !command.trim().eq_ignore_ascii_case("none"))
        })
        .map(str::to_owned)
        .collect()
}

/// Whether `path` is a file of keys sshd takes a login by.
fn a_file_of_keys(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.starts_with("authorized_keys") || path.starts_with("etc/ssh/authorized_keys/")
}

/// Each key of a file of keys that forces a command (`command="..."`),
/// which sshd hands to the account's shell to run.
fn keyed_commands(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .filter(|line| {
            key_options(line).iter().any(|option| {
                option
                    .get(.."command=".len())
                    .is_some_and(|name| name.eq_ignore_ascii_case("command="))
            })
        })
        .map(str::to_owned)
        .collect()
}

/// The options a line of a file of keys begins with, as sshd reads them:
/// up to the first blank outside a quoted value, a comma between two.
fn key_options(line: &str) -> Vec<String> {
    let mut options = vec![String::new()];
    let mut quoted = false;
    let mut escaped = false;
    for character in line.chars() {
        if !quoted && matches!(character, ' ' | '\t') {
            break;
        }
        if !quoted && character == ',' {
            options.push(String::new());
            continue;
        }
        if character == '"' && !escaped {
            quoted = !quoted;
        }
        escaped = character == '\\' && !escaped;
        if let Some(option) = options.last_mut() {
            option.push(character);
        }
    }
    options
}

/// Whether `path` is a D-Bus activation file or a desktop entry.
fn a_bus_or_desktop_file(path: &str) -> bool {
    let in_one_of = |directories: &[&str], extension: &str| {
        directories.iter().any(|directory| {
            path.strip_prefix(directory)
                .is_some_and(|name| !name.contains('/') && name.ends_with(extension))
        })
    };
    in_one_of(
        &[
            "usr/share/dbus-1/services/",
            "usr/share/dbus-1/system-services/",
            "usr/lib/dbus-1/services/",
            "usr/lib/dbus-1/system-services/",
        ],
        ".service",
    ) || in_one_of(
        &[
            "usr/share/applications/",
            "etc/xdg/autostart/",
            "usr/share/xdg/autostart/",
        ],
        ".desktop",
    )
}

/// Each `Exec=` line of a bus file or a desktop entry, with its command.
fn exec_lines(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "Exec").then(|| (line.to_owned(), value.trim().to_owned()))
        })
        .collect()
}

/// Whether `path` is a file of kmod's configuration.
fn a_modprobe_file(path: &str) -> bool {
    [
        "etc/modprobe.d/",
        "run/modprobe.d/",
        "usr/local/lib/modprobe.d/",
        "usr/lib/modprobe.d/",
        "lib/modprobe.d/",
    ]
    .iter()
    .any(|directory| {
        path.strip_prefix(directory)
            .is_some_and(|name| !name.contains('/') && name.strip_suffix(".conf").is_some())
    })
}

/// Each `install` and `remove` line of kmod's configuration, whose command
/// kmod hands to a shell (modprobe.d(5)), however short.
fn modprobe_commands(text: &str) -> Vec<String> {
    unit_lines(text)
        .into_iter()
        .filter(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|keyword| keyword == "install" || keyword == "remove")
        })
        .collect()
}

/// Each account's login shell in `/etc/passwd`.
fn login_shells(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let shell = line.split(':').nth(6)?.trim();
            (!shell.is_empty()).then(|| shell.to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    //! Every way a makeshift comes into a tree, each found where it is
    //! (technique: equivalence partitioning over the kinds of file and the
    //! ways a line names its program -- a shell by its name, by a link, by
    //! `env`, by `busybox`, a script by its first line, each prefix; a
    //! property over the unit reader; oracle: systemd.service(5)'s prefixes
    //! and command lines, udev(7)'s keys, `pam_exec(8)`, `sshd_config(5)`).

    use std::collections::BTreeMap;

    use atomos_config::makeshift::{Finding, Kind, Makeshift};
    use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
    use proptest::prelude::*;

    use super::{Found, audited, found, words};

    /// A program of the tree's that is no script.
    const BINARY: &[u8] = b"\x7fELF\x02\x01\x01\x00";

    /// A tree of the programs every test's lines name -- a shell, `env`,
    /// `busybox`, a binary -- and `files`, each a path, its mode and its
    /// text.
    fn tree(files: &[(&str, u32, &str)]) -> Rootfs {
        let mut entries = BTreeMap::new();
        for program in [
            "usr/bin/dash",
            "usr/bin/env",
            "usr/bin/busybox",
            "usr/bin/true",
        ] {
            entries.insert(program.to_owned(), Entry::file(BINARY, 0o755));
        }
        let link = |target: &str| {
            let mut entry = Entry::file(Vec::new(), 0o777);
            entry.content = Content::Symlink(target.to_owned());
            entry
        };
        entries.insert("bin".to_owned(), link("usr/bin"));
        entries.insert("usr/bin/sh".to_owned(), link("dash"));
        entries.insert("usr/lib/atomos/helper".to_owned(), link("/usr/bin/dash"));
        for (path, mode, text) in files {
            entries.insert((*path).to_owned(), Entry::file(*text, *mode));
        }
        // Every directory above a file, as a real tree has it.
        let directories: Vec<String> = entries
            .keys()
            .flat_map(|path| {
                path.match_indices('/')
                    .map(|(at, _)| path[..at].to_owned())
                    .collect::<Vec<_>>()
            })
            .collect();
        for directory in directories {
            entries
                .entry(directory)
                .or_insert_with(|| Entry::directory(0o755));
        }
        Rootfs::seeded(entries).expect("a tree the image can hold")
    }

    /// What `files` hold: each finding's file and kind.
    fn kinds(files: &[(&str, u32, &str)]) -> Vec<(String, Kind)> {
        found(&tree(files))
            .into_iter()
            .map(|Found { finding, .. }| (finding.path, finding.kind))
            .collect()
    }

    fn one(path: &str, kind: Kind) -> Vec<(String, Kind)> {
        vec![(path.to_owned(), kind)]
    }

    const UNIT: &str = "etc/systemd/system/a.service";

    fn unit(line: &str) -> String {
        format!("[Service]\n{line}\n")
    }

    #[test]
    fn a_unit_s_command_a_shell_runs_is_found_however_the_shell_is_named() {
        for line in [
            "ExecStart=/bin/sh -c \"echo $$x\"",
            "ExecStartPre=-/usr/bin/dash -c true",
            "ExecCondition=@/bin/sh name -c true",
            "ExecReload=/usr/lib/atomos/helper -c true",
            "ExecStopPost=/usr/bin/env FOO=1 -i sh -c true",
            "ExecStop=/usr/bin/busybox ls",
            "ExecStart=sh -c true",
            "ExecStart=|echo a shell line",
            "ExecStartPost=/usr/bin/python3.13 -c 'print(1)'",
            "ExecStart=/bin/sh -c '\\\n  true'",
            "ExecStart=/usr/bin/true ; /bin/sh -c x",
            "ExecStart=/usr/bin/env -S \"sh -c x\"",
            "ExecStart=/usr/bin/env -Ssh",
            "ExecStart=/usr/bin/env --split-string=sh",
            "ExecStart=/usr/bin/env -u HOME sh",
            "ExecStart=/usr/bin/env -C /srv /usr/lib/atomos/helper",
            "ExecStart=/usr/bin/timeout 5 /bin/sh -c x",
        ] {
            let text = unit(line);
            assert_eq!(
                kinds(&[(UNIT, 0o644, &text)]),
                one(UNIT, Kind::Interpreted),
                "{line}"
            );
        }
    }

    #[test]
    fn each_prefix_that_lifts_the_unit_s_confinement_is_found() {
        for line in [
            "ExecStart=+/usr/bin/true",
            "ExecStart=!/usr/bin/true",
            "ExecStart=!!/usr/bin/true",
            "ExecCondition=-+/usr/bin/true",
            "ExecStart=:!/usr/bin/true",
            "ExecStart=/usr/bin/true ; +/usr/bin/true",
        ] {
            let text = unit(line);
            assert_eq!(
                kinds(&[(UNIT, 0o644, &text)]),
                one(UNIT, Kind::Privileged),
                "{line}"
            );
        }
    }

    #[test]
    fn a_program_and_a_line_only_the_machine_resolves_are_no_finding() {
        for line in [
            "ExecStart=/usr/bin/true --flag",
            "ExecStart=-@/usr/bin/true name",
            "ExecStart=/usr/bin/env FOO=1 /usr/bin/true",
            "ExecStart=/usr/bin/env",
            "ExecStart=",
            "ExecStart=$PROGRAM",
            "ExecStart=%h/program",
            "# ExecStart=/bin/sh -c true",
            "Description=/bin/sh -c true",
            "ExecStart=/usr/local/bin/absent",
        ] {
            let text = unit(line);
            assert!(kinds(&[(UNIT, 0o644, &text)]).is_empty(), "{line}");
        }
    }

    #[test]
    fn only_a_service_a_socket_and_their_drop_ins_start_commands() {
        let line = "[Service]\nExecStart=/bin/sh -c true\n";
        for path in [
            "etc/systemd/system/a.socket",
            "usr/lib/systemd/user/a.service",
            "etc/systemd/system/a.service.d/10-x.conf",
            "etc/systemd/system/service.d/10-x.conf",
        ] {
            assert_eq!(
                kinds(&[(path, 0o644, line)]),
                one(path, Kind::Interpreted),
                "{path}"
            );
        }
        for path in [
            "etc/systemd/system/a.timer",
            "etc/systemd/system/a.service.d/notes.txt",
            "etc/systemd/system/a.timer.d/10-x.conf",
            "etc/default/a.service",
        ] {
            assert!(kinds(&[(path, 0o644, line)]).is_empty(), "{path}");
        }
    }

    #[test]
    fn a_script_is_found_by_its_first_line_where_the_system_runs_it() {
        let script = "#!/bin/sh\ntrue\n";
        // Anywhere outside the commands a person types: found as it is.
        assert_eq!(
            kinds(&[("usr/lib/x/hook", 0o755, script)]),
            one("usr/lib/x/hook", Kind::Script)
        );
        // A command a person types, which nothing starts, is theirs; one a
        // unit starts is found.
        assert_eq!(kinds(&[("usr/bin/tool", 0o755, script)]), []);
        let text = unit("ExecStart=tool --now");
        assert_eq!(
            kinds(&[("usr/bin/tool", 0o755, script), (UNIT, 0o644, &text)]),
            one("usr/bin/tool", Kind::Script)
        );
        // No one may run it, or it begins with no interpreter line: none.
        assert_eq!(kinds(&[("usr/lib/x/hook", 0o644, script)]), []);
        assert_eq!(kinds(&[("usr/lib/x/hook", 0o755, "# !/bin/sh\n")]), []);
    }

    #[test]
    fn a_udev_rule_s_program_a_shell_runs_is_found_and_a_builtin_is_not() {
        let rules = "etc/udev/rules.d/90-a.rules";
        for rule in [
            "ACTION==\"add\", RUN+=\"/bin/sh -c 'echo x'\"",
            "PROGRAM=\"/bin/sh -ec \\\"true\\\"\", NAME=\"x\"",
            "IMPORT{program}=\"sh -c true\"",
            "SUBSYSTEM==\"net\", \\\n  RUN{program}+=\"/bin/sh -c true\"",
        ] {
            assert_eq!(
                kinds(&[(rules, 0o644, rule)]),
                one(rules, Kind::Interpreted),
                "{rule}"
            );
        }
        let local = "usr/local/lib/udev/rules.d/90-a.rules";
        assert_eq!(
            kinds(&[(local, 0o644, "RUN+=\"/bin/sh -c true\"")]),
            one(local, Kind::Interpreted)
        );
        for rule in [
            "IMPORT{builtin}=\"path_id\"",
            "RUN{builtin}+=\"kmod load x\"",
            "RUN+=\"/usr/bin/true\"",
            "# RUN+=\"/bin/sh -c true\"",
            "ENV{X}=\"/bin/sh\"",
        ] {
            assert!(kinds(&[(rules, 0o644, rule)]).is_empty(), "{rule}");
        }
        // A helper udev finds in its own directory, which is a script.
        let helper = "#!/bin/sh\necho ID=1\n";
        assert_eq!(
            kinds(&[
                ("usr/lib/udev/helper_id", 0o755, helper),
                (rules, 0o644, "IMPORT{program}=\"helper_id %k\""),
            ]),
            one("usr/lib/udev/helper_id", Kind::Script)
        );
    }

    #[test]
    fn pam_sshd_bus_files_desktop_entries_and_login_shells_are_read_by_their_own_readers() {
        let pam = "etc/pam.d/login";
        assert_eq!(
            kinds(&[(
                pam,
                0o644,
                "session optional pam_exec.so quiet log=/x /bin/sh -c true"
            )]),
            one(pam, Kind::Interpreted)
        );
        assert_eq!(
            kinds(&[(pam, 0o644, "# session optional pam_exec.so /bin/sh -c x")]),
            []
        );
        assert_eq!(kinds(&[(pam, 0o644, "auth required pam_unix.so")]), []);

        let sshd = "etc/ssh/sshd_config.d/a.conf";
        assert_eq!(
            kinds(&[(
                sshd,
                0o644,
                "Match User backup\n  ForceCommand /usr/bin/true\n"
            )]),
            one(sshd, Kind::Interpreted)
        );
        assert_eq!(
            kinds(&[(sshd, 0o644, "ForceCommand none\n#ForceCommand cvs\n")]),
            []
        );

        let keys = "etc/ssh/authorized_keys/backup";
        assert_eq!(
            kinds(&[(keys, 0o644, "command=\"x\",restrict ssh-ed25519 AAAA a\n")]),
            one(keys, Kind::Interpreted)
        );
        assert_eq!(
            kinds(&[(keys, 0o644, "restrict ssh-ed25519 AAAA command=\"x\"\n")]),
            []
        );
        for line in [
            "Command=\"x\" ssh-ed25519 AAAA a\n",
            "from=\"a, b\",command=\"x y\" ssh-ed25519 AAAA a\n",
        ] {
            assert_eq!(
                kinds(&[(keys, 0o644, line)]),
                one(keys, Kind::Interpreted),
                "{line}"
            );
        }

        let modprobe = "etc/modprobe.d/a.conf";
        assert_eq!(
            kinds(&[(
                modprobe,
                0o644,
                "blacklist a\ninstall b /bin/false\nremove c \\\n  /bin/true\noptions d e=1\n"
            )]),
            one(modprobe, Kind::Interpreted)
        );
        assert_eq!(
            kinds(&[(modprobe, 0o644, "blacklist a\noptions d install=1\n")]),
            []
        );

        let bus = "usr/share/dbus-1/system-services/a.service";
        assert_eq!(
            kinds(&[(bus, 0o644, "[D-BUS Service]\nExec=/bin/sh -c true\n")]),
            one(bus, Kind::Interpreted)
        );
        assert_eq!(
            kinds(&[(bus, 0o644, "[D-BUS Service]\nExec=/bin/false\n")]),
            []
        );
        let entry = "usr/share/applications/a.desktop";
        assert_eq!(
            kinds(&[(entry, 0o644, "[Desktop Entry]\nExec=sh -c %U\n")]),
            one(entry, Kind::Interpreted)
        );

        let script = "#!/bin/sh\nexec true\n";
        assert_eq!(
            kinds(&[
                ("usr/local/bin/menu", 0o755, script),
                (
                    "etc/passwd",
                    0o644,
                    "a:x:1:1::/:/usr/local/bin/menu\nb:x:2:2::/:/bin/sh\n"
                ),
            ]),
            one("usr/local/bin/menu", Kind::Script)
        );
    }

    #[test]
    fn the_project_s_own_service_is_said_and_only_the_list_s_members_pass() {
        let declared =
            "[Unit]\n[Service]\nX-AtomosOperatorService=mine\nExecStart=/bin/sh -c true\n";
        let image = tree(&[
            ("etc/systemd/system/mine.service", 0o644, declared),
            (
                "etc/systemd/system/atomos-sensors.service",
                0o644,
                "[Service]\nExecStart=/bin/sh -c true\n",
            ),
            ("usr/lib/x/hook", 0o755, "#!/bin/sh\n"),
        ]);
        let audited = audited(&image);
        assert_eq!(audited.members(), [Makeshift::Sensors]);
        assert_eq!(
            audited
                .declared
                .iter()
                .map(|finding| finding.path.as_str())
                .collect::<Vec<_>>(),
            ["etc/systemd/system/mine.service"]
        );
        assert_eq!(
            audited.unlisted,
            [Finding {
                path: "usr/lib/x/hook".to_owned(),
                kind: Kind::Script,
                lines: vec!["#!/bin/sh".to_owned()],
            }]
        );
    }

    #[test]
    fn a_word_is_split_as_systemd_splits_a_command_line() {
        assert_eq!(
            words("a 'b c' \"d \\\" e\" f\\ g  \"\""),
            ["a", "b c", "d \" e", "f g", ""]
        );
        assert_eq!(words("   "), Vec::<String>::new());
    }

    /// The shells and interpreters a line may name, by every path they
    /// have in the test's tree.
    const SHELLS: &[&str] = &[
        "/bin/sh",
        "/usr/bin/dash",
        "sh",
        "/usr/lib/atomos/helper",
        "/usr/bin/busybox",
    ];

    proptest! {
        /// Property: whatever prefixes a unit's command carries and
        /// however its line is continued, a shell it starts is found, and
        /// `+` or `!` is found as such.
        #[test]
        fn what_systemd_would_run_with_a_shell_is_found(
            key in prop::sample::select(super::STARTS),
            failing in any::<bool>(),
            named in any::<bool>(),
            lifted in prop::sample::select(&["", "+", "!", "!!"][..]),
            shell in prop::sample::select(SHELLS),
            script in "[a-z0-9 $%;|&]{0,24}",
            broken in any::<bool>(),
        ) {
            let prefix = format!(
                "{}{}{}",
                if failing { "-" } else { "" },
                if named { "@" } else { "" },
                lifted
            );
            let name = if named { " name" } else { "" };
            let joint = if broken { " \\\n  " } else { " " };
            let text = format!("[Service]\n{key}={prefix}{shell}{name}{joint}-c '{script}'\n");
            let found = kinds(&[(UNIT, 0o644, &text)]);
            prop_assert!(found.contains(&(UNIT.to_owned(), Kind::Interpreted)), "{text}");
            prop_assert_eq!(
                found.contains(&(UNIT.to_owned(), Kind::Privileged)),
                !lifted.is_empty(),
                "{}",
                text
            );
        }
    }
}
