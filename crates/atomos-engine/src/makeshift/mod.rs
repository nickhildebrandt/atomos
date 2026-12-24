// SPDX-License-Identifier: Apache-2.0

//! Every makeshift a finished tree holds ([`atomos_config::makeshift`]),
//! whoever wrote the file: each kind of file read by a reader of its own --
//! units and their drop-ins, udev's rules, PAM's stacks, sshd's
//! configuration and the keys it is given, D-Bus's activation files and the
//! desktop's entries, kmod's configuration, the accounts' login shells --
//! and every executable read for an interpreter line.
//!
//! Each reader reads as its program does: a unit's lines joined and its
//! command lines decoded as systemd.service(5) and systemd.syntax(7) say,
//! comments inside a continued line passed over, C escapes decoded,
//! specifiers resolved; a udev rule's keys, operators and values (`e"..."`
//! with its escapes) as udev(7) says, and its commands split as udev
//! splits them. What a line starts is followed as the kernel finds it,
//! through every link in the tree -- a link named `sh` to `dash`, a unit
//! that is a link to another -- and through every wrapper, each read by its
//! own grammar ([`atomos_config::wrapped`]): `env`, `nice`, `setpriv` or
//! `systemd-run` handing its words to a shell, a program that is itself a
//! script. A link to a unit, a rule or a script is read under the link's
//! path, where its reader finds it.
//!
//! What a reader cannot read -- an escape its program does not decode, a
//! token it does not understand, a word only the machine resolves (a
//! variable, a specifier) where it decides what runs, a wrapper's words its
//! grammar does not read -- is a finding of its own ([`Kind::Unreadable`]),
//! never passed by.

mod files;
mod sshd;
mod udev;
mod unit;

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::makeshift::handed;
use atomos_config::makeshift::{Finding, Kind, Makeshift, an_interpreter};
use atomos_config::schema::FileCopy;
use atomos_config::schema::services::Service;
use atomos_config::warnings::{self, Warning};
use atomos_config::wrapped::{DEPTH, MOVING, Wrapped, wrapped};
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

use files::{
    a_bus_configuration, a_file_of_keys, a_modprobe_file, a_pam_stack, an_exec_file,
    an_sshd_configuration, an_sshrc, exec_lines, field_codes, key_file_value, keyed_commands,
    login_shells, modprobe_commands, pam_programs, service_helpers,
};
use udev::{a_udev_rule, udev_programs, udev_words};
use unit::{Unit, UnitCommand, a_unit, unit_commands, unit_lines};

/// Why a reader does not take a line as its program reads it: what
/// systemd, udev or GLib refuses, warns of, or reads otherwise than
/// written.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
enum Error {
    /// A program only the machine determines.
    #[error("only the machine determines the program {word:?}")]
    FilledIn {
        /// The word, as the line writes it.
        word: String,
    },
    /// A quote, an attribute or a value never closed.
    #[error("{what} is never closed")]
    Unclosed {
        /// What is open.
        what: String,
    },
    /// An escape the reader does not decode.
    #[error("{escape} is no escape its reader decodes")]
    Escape {
        /// The escape.
        escape: String,
    },
    /// A specifier systemd does not know.
    #[error("{word:?} holds a specifier systemd does not know")]
    Specifier {
        /// The word.
        word: String,
    },
    /// A token of a udev rule udev does not understand.
    #[error("udev does not read {part:?}: {why}")]
    Token {
        /// The part of the rule, as written.
        part: String,
        /// What it is not.
        why: &'static str,
    },
}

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

/// Where systemd looks for a program a unit names without a path, and
/// where a wrapper looks for its command (`PATH`).
const SEARCHED: &[&str] = &[
    "usr/local/sbin",
    "usr/local/bin",
    "usr/sbin",
    "usr/bin",
    "sbin",
    "bin",
];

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

/// The blanks systemd and udev part words at (`WHITESPACE`).
const BLANKS: [char; 4] = [' ', '\t', '\n', '\r'];

/// What a word holds where only the machine fills it in: a variable, a
/// specifier the image does not determine, a substitution of udev's. No
/// reader decodes a NUL byte into a word -- systemd and udev refuse one --
/// so it stands for nothing a file says. The wrappers' grammar fills it in
/// for what `xargs` reads from its input.
const UNKNOWN: char = atomos_config::wrapped::UNKNOWN;

/// A finding of the tree's, and whether only a service the project declares
/// (`services:`) reaches it: the person's own, said and not refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The finding.
    pub finding: Finding,
    /// Whether only the units of services the project declares hold it,
    /// or start it.
    pub declared: bool,
    /// Where its file is a link, the file it names, of which it is another
    /// name.
    pub target: Option<String>,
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

    /// What the build says of the project's own services: each of their
    /// findings a warning, never a refusal.
    #[must_use]
    pub fn warnings(&self) -> Vec<Warning> {
        self.declared
            .iter()
            .map(|finding| {
                Warning::new(
                    &warnings::MAKESHIFT_IN_A_DECLARED_SERVICE,
                    format!(
                        "/{} holds {}: {}",
                        finding.path,
                        finding.kind.said(),
                        finding.lines.join(" | ")
                    ),
                )
            })
            .collect()
    }
}

/// What a project declares that the audit holds as the person's own,
/// taken from the configuration, never from a file's text, which anybody's
/// unit could copy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Declared {
    /// The units of the services it declares (`services:`), each by the
    /// path the build writes it at: the only units whose findings are the
    /// person's own.
    pub units: BTreeSet<String>,
    /// What its `files:` lays, each by its path in the image: a file, or a
    /// tree's directory ending in `/`. A script there that only the units
    /// of `units` start is the person's own too (the coordinator's ruling
    /// of 2026-12-24, 3 a).
    pub laid: BTreeSet<String>,
}

impl Declared {
    /// What the project with `services` and `files` declares.
    #[must_use]
    pub fn of(services: &[Service], files: &[FileCopy]) -> Self {
        Self {
            units: services
                .iter()
                .map(|service| format!("etc/systemd/system/{}.service", service.name.value))
                .collect(),
            laid: files
                .iter()
                .map(|file| {
                    // A path the configuration takes is absolute and
                    // normalised: no slash at its end.
                    let to = file.to.value.trim_start_matches('/');
                    if file.is_recursive() {
                        format!("{to}/")
                    } else {
                        to.to_owned()
                    }
                })
                .collect(),
        }
    }

    /// Whether the project's `files:` lays the file at `path`.
    fn lays(&self, path: &str) -> bool {
        self.laid.contains(path)
            || self
                .laid
                .iter()
                .any(|laid| laid.ends_with('/') && path.starts_with(laid.as_str()))
    }
}

/// Every makeshift `image` holds, judged against the closed list, with
/// `declared` what the project declares ([`Declared`]). A finding in a link
/// is the finding of the file the link names, another name for it: the
/// member that covers that file covers it, and removes it with the file.
#[must_use]
pub fn audited(image: &Rootfs, declared: &Declared) -> Audited {
    let mut audited = Audited::default();
    for Found {
        finding,
        declared,
        target,
    } in found(image, declared)
    {
        let covering = Makeshift::covering(&finding).or_else(|| {
            target.and_then(|target| {
                Makeshift::covering(&Finding {
                    path: target,
                    ..finding.clone()
                })
            })
        });
        match covering {
            Some(member) => audited.listed.push((member, finding)),
            None if declared => audited.declared.push(finding),
            None => audited.unlisted.push(finding),
        }
    }
    audited
}

/// Every makeshift `image` holds, in the order of the files that carry
/// them, one finding a file and a kind; `declared` what the project
/// declares ([`Declared`]).
#[must_use]
pub fn found(image: &Rootfs, declared: &Declared) -> Vec<Found> {
    let entries = image.entries();
    let files = files(entries);
    let elsewhere = Elsewhere::of(&files);
    let commanded = commanded(entries);
    let mut found = Findings::default();
    for file in &files {
        let path = file.path.as_str();
        // A link is judged by the file it names; a linked directory gives
        // its files a place of their own, read as that place's.
        found.reading = (
            path.to_owned(),
            (!file.through_a_directory && file.at != path).then(|| file.at.clone()),
        );
        found.declaring = false;
        // A script is a person's command in the directories of the
        // commands a person types, and so is every link on the way from one
        // to it: another name for that command. A file reached through a
        // linked directory is read by its readers alone; its first line is
        // its own path's. One the project's `files:` lays waits for what
        // starts it: only the project's services, and it is the person's.
        if !file.through_a_directory
            && !in_a_command_directory(path)
            && !commanded.contains(path)
            && let Some(line) = interpreter_line(mode(entries, &file.at), file.bytes)
        {
            if declared.lays(path) {
                found.laid.insert(path.to_owned(), line);
            } else {
                found.add(path, Kind::Script, line);
            }
        }
        let text = String::from_utf8_lossy(file.bytes);
        if a_unit(path) {
            found.declaring = declared.units.contains(path);
            let unit = Unit::of(path, &file.at);
            let lookup = elsewhere.lookup(&unit);
            for line in unit_lines(&text) {
                found.unit_line(entries, (path, &unit, &lookup), &line);
            }
        } else if a_udev_rule(path) {
            for (line, command) in udev_programs(&text) {
                match command {
                    Ok(command) => found.started(
                        entries,
                        (path, &line),
                        &udev_words(&command),
                        (Searched::Udev, &Lookup::pathed()),
                    ),
                    Err(_) => found.add(path, Kind::Unreadable, line),
                }
            }
        } else if a_pam_stack(path) {
            for (line, command) in pam_programs(&text) {
                let searched = (Searched::Absolute, &Lookup::pathed());
                found.started(entries, (path, &line), &command, searched);
            }
        } else if an_sshd_configuration(path) {
            found.sshd_configuration(entries, path, &text);
        } else if an_sshrc(path) {
            found.add(
                path,
                Kind::Interpreted,
                "sshd runs it with /bin/sh".to_owned(),
            );
        } else if a_bus_configuration(path) {
            for (line, command) in service_helpers(&text) {
                let searched = (Searched::Absolute, &Lookup::default());
                found.started(entries, (path, &line), &command, searched);
            }
        } else if a_file_of_keys(path) {
            for line in keyed_commands(&text) {
                found.add(path, Kind::Interpreted, line);
            }
        } else if let Some(searched) = an_exec_file(path) {
            // A bus file's program runs in the bus's environment; a desktop
            // entry's in the person's session, whose PATH is atomos's own.
            let lookup = match searched {
                Searched::Absolute => Lookup::pathed(),
                _ => Lookup::default(),
            };
            for (line, command) in exec_lines(&text) {
                let read = match searched {
                    Searched::Path => {
                        key_file_value(&command).and_then(|value| words(&field_codes(&value)))
                    }
                    _ => words(&command),
                };
                match read {
                    Ok(command) => {
                        found.started(entries, (path, &line), &command, (searched, &lookup));
                    }
                    Err(_) => found.add(path, Kind::Unreadable, line),
                }
            }
        } else if a_modprobe_file(path) {
            for line in modprobe_commands(&text) {
                found.add(path, Kind::Interpreted, line);
            }
        } else if path == "etc/passwd" {
            // A login shell is a shell: a person's, or the rescue's. Only
            // a script there is a makeshift.
            for shell in login_shells(&text) {
                found.script(entries, &shell);
            }
        }
    }
    sshd::sshd_configurations(&mut found, entries, &files);
    found.laid_unstarted();
    found.all.into_values().collect()
}

/// A file of the tree as its readers find it: at `path`, which is the file
/// at `at` once every link is followed, of `bytes`; and whether `path` goes
/// through a link to a directory.
struct File<'a> {
    path: String,
    at: String,
    bytes: &'a [u8],
    through_a_directory: bool,
}

/// Every file of `entries`, at its own path and at each path a link to a
/// directory gives it where a reader reads it: a drop-in directory, a
/// directory of rules or of a unit's, linked elsewhere. A path a linked
/// directory gives a file that the same reader reads already by the same
/// name -- `/lib/systemd/system` where `/lib` is `/usr/lib` -- is the file
/// its reader reads once.
fn files(entries: &BTreeMap<String, Entry>) -> Vec<File<'_>> {
    let mut files = Vec::new();
    for (path, entry) in entries {
        if matches!(entry.content, Content::Directory) {
            continue;
        }
        if matches!(entry.content, Content::Symlink(_))
            && let Some(directory) = crate::deliver::directory(entries, path)
        {
            // The root's entries begin with no slash of its own.
            let inside = if directory.is_empty() {
                String::new()
            } else {
                format!("{directory}/")
            };
            for (held, what) in entries
                .range(inside.clone()..)
                .take_while(|(held, _)| held.starts_with(&inside))
            {
                if matches!(what.content, Content::Directory) {
                    continue;
                }
                let through = format!("{path}/{}", &held[inside.len()..]);
                let Some(reader) = read_as(&through) else {
                    continue;
                };
                if read_as(held).as_ref() == Some(&reader) {
                    continue;
                }
                if let Some((at, bytes, _)) = crate::deliver::followed(entries, &through) {
                    files.push(File {
                        path: through,
                        at,
                        bytes,
                        through_a_directory: true,
                    });
                }
            }
        }
        // A link is read as what it names, under its own path: where the
        // reader of its kind finds it. One that names no file of the tree
        // -- a unit masked to /dev/null -- is nothing.
        if let Some((at, bytes, _)) = crate::deliver::followed(entries, path) {
            files.push(File {
                path: path.clone(),
                at,
                bytes,
                through_a_directory: false,
            });
        }
    }
    files
}

/// The reader that reads `path`, with the name it reads it by: a unit's by
/// its manager's kind and its path in the unit directory, a rule, a PAM
/// stack and kmod's configuration by their file names, everything else by
/// its path.
fn read_as(path: &str) -> Option<(&'static str, String)> {
    if a_unit(path) {
        return atomos_config::schema::UNIT_DIRECTORIES
            .iter()
            .find_map(|directory| {
                let directory = directory.trim_start_matches('/');
                path.strip_prefix(directory)?.strip_prefix('/').map(|rest| {
                    let manager = if directory.ends_with("/user") {
                        "a person's unit"
                    } else {
                        "a unit"
                    };
                    (manager, rest.to_owned())
                })
            });
    }
    let name = file_name(path).to_owned();
    if a_udev_rule(path) {
        Some(("a rule", name))
    } else if a_pam_stack(path) {
        Some(("a PAM stack", name))
    } else if a_modprobe_file(path) {
        Some(("kmod's configuration", name))
    } else if an_sshd_configuration(path)
        || an_sshrc(path)
        || a_bus_configuration(path)
        || a_file_of_keys(path)
        || an_exec_file(path).is_some()
        || path == "etc/passwd"
    {
        Some(("a file", path.to_owned()))
    } else {
        None
    }
}

/// The mode of the file at `at`: a hard link's, the file's it names.
fn mode(entries: &BTreeMap<String, Entry>, at: &str) -> u32 {
    entries.get(at).map_or(0, |entry| match &entry.content {
        Content::HardLink(target) => entries.get(target).map_or(0, |file| file.mode),
        _ => entry.mode,
    })
}

/// The settings of a unit that set the `PATH` its programs' own lookups
/// use -- a wrapper's `execvp` -- beyond systemd's: its environment, one
/// handed on, and a file of it, whose lines only the machine may hold.
const PATHED: &[&str] = &[
    "Environment",
    "PassEnvironment",
    "UnsetEnvironment",
    "EnvironmentFile",
    "PAMName",
];

/// Every setting of [`MOVING`] and [`PATHED`] the tree's units and
/// drop-ins give, each with the unit it is of -- none for a drop-in over
/// every unit of a type -- an alias's by the unit it names.
#[derive(Default)]
struct Elsewhere {
    settings: Vec<(Option<String>, String, String)>,
}

impl Elsewhere {
    fn of(files: &[File<'_>]) -> Self {
        let units = files.iter().filter(|file| a_unit(&file.path));
        // An alias, a link in a unit directory to a unit of another name:
        // its drop-ins are the named unit's.
        let aliases: BTreeMap<String, String> = units
            .clone()
            .filter(|file| a_unit(&file.at) && file_name(&file.path) != file_name(&file.at))
            .map(|file| {
                (
                    file_name(&file.path).to_owned(),
                    file_name(&file.at).to_owned(),
                )
            })
            .collect();
        let mut settings = Vec::new();
        for file in units {
            let unit = Unit::of(&file.path, &file.at);
            let name = unit
                .name
                .map(|name| aliases.get(&name).cloned().unwrap_or(name));
            for line in unit_lines(&String::from_utf8_lossy(file.bytes)) {
                if let Some((key, value)) = line.split_once('=')
                    && (MOVING.contains(&key.trim()) || PATHED.contains(&key.trim()))
                    && !value.trim().is_empty()
                {
                    settings.push((name.clone(), key.trim().to_owned(), value.trim().to_owned()));
                }
            }
        }
        Self { settings }
    }

    /// Where the programs of `unit` are looked up, by every setting that
    /// may be its: its own, its template's, an instance's where it is the
    /// template every instance runs, a prefix's, and a drop-in's over every
    /// unit. A setting a later file empties is still counted: what may move
    /// a lookup is never taken for what does not.
    fn lookup(&self, unit: &Unit) -> Lookup {
        let mut lookup = Lookup::default();
        let applies = |of: Option<&str>| match (of, unit.name.as_deref()) {
            (None, _) | (_, None) => true,
            (Some(of), Some(name)) => {
                of == name
                    || template_of(name).is_some_and(|template| template == of)
                    || template_of(of).is_some_and(|template| template == name)
                    || of
                        .rsplit_once('.')
                        .and_then(|(stem, _)| stem.strip_suffix('-'))
                        .is_some_and(|prefix| name.starts_with(&format!("{prefix}-")))
            }
        };
        for (_, key, value) in self
            .settings
            .iter()
            .filter(|(of, ..)| applies(of.as_deref()))
        {
            match key.as_str() {
                "ExecSearchPath" => lookup.searched = true,
                "BindPaths" | "BindReadOnlyPaths" => match bound(value) {
                    Some(places) => lookup.bound.extend(places),
                    None => lookup.moved = true,
                },
                "TemporaryFileSystem" | "InaccessiblePaths" | "NoExecPaths" => {
                    match hidden(value) {
                        Some(places) => lookup.hidden.extend(places),
                        None => lookup.searched = true,
                    }
                }
                // systemd decodes escapes in an environment's words: one
                // that escapes may name PATH.
                "Environment" | "PassEnvironment" | "UnsetEnvironment" => {
                    lookup.pathed |= value.contains('\\')
                        || value
                            .split_whitespace()
                            .any(|word| word.trim_start_matches(['"', '\'']).starts_with("PATH"));
                }
                // An environment file, and PAM's session (pam_env), say
                // what only the machine holds.
                "EnvironmentFile" | "PAMName" => lookup.pathed = true,
                _ => lookup.moved = true,
            }
        }
        lookup
    }
}

/// The template a unit's name `name` is an instance of: `a@.service` for
/// `a@b.service`.
fn template_of(name: &str) -> Option<String> {
    let (prefix, rest) = name.split_once('@')?;
    let (_, kind) = rest.rsplit_once('.')?;
    Some(format!("{prefix}@.{kind}"))
}

/// The places a `BindPaths=` value binds over, each `[-]SOURCE[:DESTINATION
/// [:OPTIONS]]`: none where it quotes, escapes or specifies, which only
/// systemd resolves.
fn bound(value: &str) -> Option<Vec<String>> {
    if value.contains(['"', '\'', '\\', '%', '$']) {
        return None;
    }
    Some(
        value
            .split_whitespace()
            .map(|entry| {
                let mut parts = entry.trim_start_matches('-').split(':');
                let source = parts.next().unwrap_or_default();
                let destination = parts.next().filter(|destination| !destination.is_empty());
                destination
                    .unwrap_or(source)
                    .trim_start_matches('+')
                    .to_owned()
            })
            .collect(),
    )
}

/// The places a `TemporaryFileSystem=` or `InaccessiblePaths=` value hides,
/// each `[-+]PATH[:OPTIONS]`: none where it quotes, escapes or specifies --
/// then any place of the search path may be hidden.
fn hidden(value: &str) -> Option<Vec<String>> {
    if value.contains(['"', '\'', '\\', '%', '$']) {
        return None;
    }
    Some(
        value
            .split_whitespace()
            .map(|entry| {
                let entry = entry.trim_start_matches(['-', '+']);
                entry.split(':').next().unwrap_or(entry).to_owned()
            })
            .collect(),
    )
}

/// Where a unit's programs are looked up, beyond the tree's own lookup.
#[derive(Clone, Default)]
struct Lookup {
    /// Another root, or images or directories laid over the tree: no
    /// program of the unit's is where the tree has it.
    moved: bool,
    /// A search path of its own (`ExecSearchPath=`), which is its `PATH`.
    searched: bool,
    /// A `PATH` the tree does not say, which a wrapper's own lookup of a
    /// name uses: a unit's environment that sets or hands one on, and the
    /// environment of a udev rule's, a PAM stack's or a bus file's program.
    pathed: bool,
    /// Paths bound over others.
    bound: Vec<String>,
    /// Paths hidden: a program at one fails to start, and a name searched
    /// for is found further on in the search path.
    hidden: Vec<String>,
}

impl Lookup {
    /// A lookup whose `PATH` the tree does not say.
    fn pathed() -> Self {
        Self {
            pathed: true,
            ..Self::default()
        }
    }

    /// Whether the lookup of `program`, found as `searched` says, is not
    /// the tree's: a path bound over is one the program is at, one its
    /// links go through, or the file they end at; a path hidden is one a
    /// name is searched for at.
    fn moves(&self, entries: &BTreeMap<String, Entry>, program: &str, searched: Searched) -> bool {
        let named = !program.contains('/');
        if self.moved
            || (self.searched && named)
            || (self.pathed && named && matches!(searched, Searched::Path))
        {
            return true;
        }
        let candidates: Vec<String> = if program.starts_with('/') {
            vec![program.to_owned()]
        } else {
            SEARCHED
                .iter()
                .map(|directory| format!("/{directory}/{program}"))
                .collect()
        };
        // A place as systemd takes it (`path_simplify`), and where its
        // links lead: a mount point that is a link is mounted where it ends.
        let places = |places: &[String]| -> Vec<String> {
            places
                .iter()
                .flat_map(|place| {
                    let place = simplified(place);
                    let real = crate::deliver::followed(entries, &place)
                        .map(|(at, _, _)| at)
                        .or_else(|| crate::deliver::directory(entries, &place))
                        .map(|at| simplified(&at));
                    std::iter::once(place).chain(real)
                })
                .collect()
        };
        let under = |path: &str, place: &String| {
            place == "/" || path == place || path.starts_with(&format!("{place}/"))
        };
        // Each path a candidate is reached by: its own, each link's on the
        // way, and the file they end at.
        let reached = |candidate: &String| {
            let mut paths = vec![simplified(candidate)];
            if let Some((at, _, links)) = crate::deliver::followed(entries, candidate) {
                paths.push(simplified(&at));
                paths.extend(links.into_iter().map(|(here, _)| simplified(&here)));
            }
            paths
        };
        let (hidden, bound) = (places(&self.hidden), places(&self.bound));
        candidates.iter().flat_map(reached).any(|path| {
            bound.iter().any(|place| under(&path, place))
                || (named && hidden.iter().any(|place| under(&path, place)))
        })
    }
}

/// `path` as systemd simplifies a setting's path: absolute, each `/` once,
/// no `.` part, no `/` at its end.
fn simplified(path: &str) -> String {
    let parts: Vec<&str> = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    format!("/{}", parts.join("/"))
}

/// How a file's program is found where its word is no absolute path.
#[derive(Clone, Copy)]
enum Searched {
    /// As systemd finds a unit's: a name in its fixed search path; a
    /// relative path it refuses, which runs nothing.
    Unit,
    /// As `execvp` finds it, a wrapper's command or a desktop entry's: a
    /// name in `PATH`; a relative path from the working directory, which
    /// the tree does not say.
    Path,
    /// As udev finds a rule's: under its own directory.
    Udev,
    /// By its path alone, as `execve` takes it, a PAM stack's or a bus
    /// file's: a relative one from the working directory, which the tree
    /// does not say.
    Absolute,
}

/// What a program's word names in the tree.
enum Located<'a> {
    /// A file: where it really is, and its bytes.
    File(String, &'a [u8]),
    /// No file of the tree: nothing runs.
    Absent,
    /// A file the tree does not determine.
    Undetermined,
}

/// The file `program` names, followed through every link, with its bytes:
/// by its path, or looked for as `searched` says.
fn located<'a>(
    entries: &'a BTreeMap<String, Entry>,
    program: &str,
    searched: Searched,
) -> Located<'a> {
    // A file no one may run is passed over by a lookup, and runs nothing
    // where it is named by its path.
    let file = |path: &str| {
        crate::deliver::followed(entries, path)
            .filter(|(at, _, _)| mode(entries, at) & 0o111 != 0)
            .map(|(at, bytes, _)| (at, bytes))
    };
    let found = if program.starts_with('/') {
        file(program)
    } else {
        match (searched, program.contains('/')) {
            (Searched::Udev, _) => file(&format!("usr/lib/udev/{program}")),
            (Searched::Unit, true) => None,
            (Searched::Unit | Searched::Path, false) => SEARCHED
                .iter()
                .find_map(|directory| file(&format!("{directory}/{program}"))),
            (Searched::Path, true) | (Searched::Absolute, _) => return Located::Undetermined,
        }
    };
    found.map_or(Located::Absent, |(at, bytes)| Located::File(at, bytes))
}

/// The findings, by their file and kind, each with its lines once.
#[derive(Default)]
struct Findings {
    all: BTreeMap<(String, Kind), Found>,
    /// The file read now, and the file it names where it is a link.
    reading: (String, Option<String>),
    /// Whether the file read now is a unit of a service the project
    /// declares.
    declaring: bool,
    /// The configurations of sshd's named beyond its own, each a pattern
    /// as [`atomos_config::makeshift::matches`] reads it, and whether only
    /// the units of services the project declares named it.
    sshd: BTreeMap<String, bool>,
    /// The scripts the project's `files:` lays, each with its first line:
    /// judged by what starts them.
    laid: BTreeMap<String, String>,
}

/// A unit read: its path, the unit it is of, and where its programs are
/// looked up.
type UnitRead<'a> = (&'a str, &'a Unit, &'a Lookup);

impl Findings {
    fn add(&mut self, path: &str, kind: Kind, line: String) {
        let declaring = self.declaring;
        let target = if path == self.reading.0 {
            self.reading.1.clone()
        } else {
            None
        };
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
                target,
            });
        // Reached once from anything else, it is no person's own.
        found.declared &= declaring;
        if !found.finding.lines.contains(&line) {
            found.finding.lines.push(line);
        }
    }

    /// A unit's line: its prefixes, and what its program is.
    fn unit_line(
        &mut self,
        entries: &BTreeMap<String, Entry>,
        (path, unit, lookup): UnitRead<'_>,
        line: &str,
    ) {
        let Some((key, value)) = line.split_once('=') else {
            return;
        };
        if !STARTS.contains(&key.trim()) {
            return;
        }
        let Ok(commands) = unit_commands(value.trim(), unit) else {
            return self.add(path, Kind::Unreadable, line.to_owned());
        };
        for UnitCommand { prefixes, words } in commands {
            if prefixes.contains(['+', '!']) {
                self.add(path, Kind::Privileged, line.to_owned());
            }
            if prefixes.contains('|') {
                self.add(path, Kind::Interpreted, line.to_owned());
                continue;
            }
            self.program(entries, (path, line), &words, (Searched::Unit, lookup), 0);
        }
    }

    /// A line of a file that starts the command `words`, whose program is
    /// found as `searched` says, and a wrapper's as `lookup` says.
    fn started(
        &mut self,
        entries: &BTreeMap<String, Entry>,
        (path, line): (&str, &str),
        words: &[String],
        (searched, lookup): (Searched, &Lookup),
    ) {
        self.program(entries, (path, line), words, (searched, lookup), 0);
    }

    /// What the command `words` of the line `line` of `path` runs: an
    /// interpreter, a wrapper's command judged again, or a script; nothing
    /// where its program names no file of the tree, which runs nothing; a
    /// finding of its own where the tree does not determine what it runs --
    /// a word only the machine fills in, a lookup elsewhere, a wrapper's
    /// words its grammar does not read, a program of no grammar's handed an
    /// interpreter.
    fn program(
        &mut self,
        entries: &BTreeMap<String, Entry>,
        (path, line): (&str, &str),
        words: &[String],
        (searched, lookup): (Searched, &Lookup),
        depth: usize,
    ) {
        let Some((program, arguments)) = words.split_first() else {
            return;
        };
        let unreadable = |found: &mut Self| found.add(path, Kind::Unreadable, line.to_owned());
        if program.contains(UNKNOWN) {
            return unreadable(self);
        }
        let named = file_name(program);
        // An interpreter by its name is one wherever a lookup finds it.
        if an_interpreter(named) {
            return self.add(path, Kind::Interpreted, line.to_owned());
        }
        if lookup.moves(entries, program, searched) {
            return unreadable(self);
        }
        let (found, resolved) = match located(entries, program, searched) {
            Located::Undetermined => return unreadable(self),
            Located::Absent => (None, None),
            Located::File(at, bytes) => {
                let resolved = file_name(&at).to_owned();
                (Some((at, bytes)), Some(resolved))
            }
        };
        let name = resolved.as_deref().unwrap_or(named);
        // A hard link is the file it shares, by that file's name too.
        let shared = found
            .as_ref()
            .and_then(|(at, _)| match &entries.get(at)?.content {
                Content::HardLink(file) => Some(file_name(file).to_owned()),
                _ => None,
            });
        if an_interpreter(named)
            || an_interpreter(name)
            || shared.as_deref().is_some_and(an_interpreter)
        {
            return self.add(path, Kind::Interpreted, line.to_owned());
        }
        if named == "sshd" || name == "sshd" {
            self.sshd_started(entries, (path, line), arguments);
        }
        if let Some((at, bytes)) = &found {
            self.script_at(at, bytes);
            // execvp, and GLib's spawning after it, hand a file that is
            // neither a program nor a script to /bin/sh.
            if matches!(searched, Searched::Path)
                && !bytes.starts_with(b"\x7fELF")
                && !bytes.starts_with(b"#!")
            {
                self.add(path, Kind::Interpreted, line.to_owned());
            }
        }
        let verdict = match wrapped(named, arguments) {
            Wrapped::Not => wrapped(name, arguments),
            verdict => verdict,
        };
        match verdict {
            Wrapped::Shell => self.add(path, Kind::Interpreted, line.to_owned()),
            Wrapped::Unread(_) => unreadable(self),
            Wrapped::Nothing if arguments.iter().any(|word| word.contains(UNKNOWN)) => {
                unreadable(self);
            }
            Wrapped::Command(inner) => {
                if depth >= DEPTH || decided_by_the_machine(arguments, &inner) {
                    unreadable(self);
                } else {
                    // A wrapper that sets or clears the environment's PATH
                    // moves the lookups of every command inside it.
                    let mut lookup = lookup.clone();
                    lookup.pathed |= sets_the_path(named, own_words(arguments, &inner));
                    let searched = (Searched::Path, &lookup);
                    self.program(entries, (path, line), &inner, searched, depth + 1);
                }
            }
            // A program no grammar reads, handed an interpreter among its
            // words: whether it runs it, the tree does not say.
            Wrapped::Not if found.is_some() && hands_on_an_interpreter(entries, arguments) => {
                unreadable(self);
            }
            Wrapped::Not | Wrapped::Nothing => {}
        }
    }

    /// Each script the project lays that nothing started: no service's, it
    /// is judged as any script is.
    fn laid_unstarted(&mut self) {
        for (path, line) in std::mem::take(&mut self.laid) {
            if !self.all.contains_key(&(path.clone(), Kind::Script)) {
                self.reading = (path.clone(), None);
                self.declaring = false;
                self.add(&path, Kind::Script, line);
            }
        }
    }

    /// The login shell `shell`, where it is a script.
    fn script(&mut self, entries: &BTreeMap<String, Entry>, shell: &str) {
        if let Located::File(at, bytes) = located(entries, shell, Searched::Absolute) {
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

/// Whether one of `arguments` names an interpreter: by its name alone, or
/// by its path, through every link of the tree -- as a word, an option's
/// value, or a path attached to a short option ([`handed`]).
fn hands_on_an_interpreter(entries: &BTreeMap<String, Entry>, arguments: &[String]) -> bool {
    arguments.iter().flat_map(|word| handed(word)).any(|word| {
        if word.starts_with('/') {
            an_interpreter(file_name(word))
                || crate::deliver::followed(entries, word)
                    .is_some_and(|(at, _, _)| an_interpreter(file_name(&at)))
        } else {
            !word.contains('/') && an_interpreter(word)
        }
    })
}

/// Whether a word only the machine fills in stands where it decides what a
/// wrapper given `arguments` runs: among the words the wrapper takes for
/// itself -- its options, its duration, its file to lock -- or as the
/// program of its command `inner`. The command's own arguments, which the
/// wrapper hands on as they are, decide nothing of it.
fn decided_by_the_machine(arguments: &[String], inner: &[String]) -> bool {
    own_words(arguments, inner)
        .iter()
        .chain(inner.first())
        .any(|word| word.contains(UNKNOWN))
}

/// The words of `arguments` a wrapper takes for itself: all but those it
/// hands on as they are to its command `inner`.
fn own_words<'a>(arguments: &'a [String], inner: &[String]) -> &'a [String] {
    let handed_on = arguments
        .iter()
        .rev()
        .zip(inner.iter().skip(1).rev())
        .take_while(|(given, handed)| given == handed)
        .count();
    &arguments[..arguments.len() - handed_on]
}

/// Whether the wrapper `name`'s own words `own` set, hand on or clear the
/// `PATH` its command looks a name up in: a word that names it (`PATH=`,
/// `-u PATH`, `--setenv=PATH=`), or an environment emptied (`env -i`,
/// `env -`, `setpriv --reset-env`).
fn sets_the_path(name: &str, own: &[String]) -> bool {
    own.iter().any(|word| {
        word.contains("PATH")
            || matches!(word.as_str(), "--ignore-environment" | "--reset-env")
            || (name == "env"
                && (word == "-"
                    || (word.starts_with('-') && !word.starts_with("--") && word.contains('i'))))
    })
}

/// The file name of `path`: what is after its last `/`.
fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The interpreter line of a file of `mode`: none for a file no one may
/// run or that does not begin with one.
fn interpreter_line(mode: u32, contents: &[u8]) -> Option<String> {
    if mode & 0o111 == 0 {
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

/// The alternatives' links on the way from a command a person types to its
/// file -- `/etc/alternatives/which` of `/usr/bin/which` -- which name
/// nothing but that command. Any other link to a script is the script of
/// the place it is at, which may run it.
fn commanded(entries: &BTreeMap<String, Entry>) -> BTreeSet<String> {
    entries
        .iter()
        .filter(|(path, entry)| {
            in_a_command_directory(path) && matches!(entry.content, Content::Symlink(_))
        })
        .filter_map(|(path, _)| crate::deliver::followed(entries, path))
        .flat_map(|(_, _, links)| links.into_iter().map(|(here, _)| here))
        .filter(|here| here.starts_with("etc/alternatives/"))
        .collect()
}

/// Whether `path` is in one of the directories of the commands a person
/// types, directly.
fn in_a_command_directory(path: &str) -> bool {
    path.rsplit_once('/')
        .is_some_and(|(directory, _)| COMMANDS.contains(&directory))
}

/// The words of a D-Bus activation file's or a desktop entry's command, as
/// GLib's `g_shell_parse_argv` splits them: at a space, a tab or a newline;
/// a `#` that begins a word a comment to the line's end; a backslash keeping
/// the character after it, a newline after it nothing; inside single quotes
/// every character itself; inside double quotes a backslash only before
/// `$`, `` ` ``, `"`, `\\` or a newline.
///
/// # Errors
///
/// A quote never closed, or a backslash at the end, for which GLib refuses
/// the command.
fn words(command: &str) -> Result<Vec<String>, Error> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut characters = command.chars();
    while let Some(character) = characters.next() {
        match (quote, character) {
            (Some('\''), '\'') => quote = None,
            (Some('\''), _) => word.push(character),
            (Some(_), '\\') => match characters.next() {
                Some('\n') => {}
                Some(next @ ('$' | '`' | '"' | '\\')) => word.push(next),
                Some(next) => {
                    word.push('\\');
                    word.push(next);
                }
                None => break,
            },
            (Some(_), '"') => quote = None,
            (Some(_), _) => word.push(character),
            (None, '\\') => {
                match characters.next() {
                    Some('\n') => {}
                    Some(next) => word.push(next),
                    None => {
                        return Err(Error::Escape {
                            escape: "a backslash at the end of the command".to_owned(),
                        });
                    }
                }
                started = true;
            }
            (None, '"' | '\'') => {
                quote = Some(character);
                started = true;
            }
            (None, ' ' | '\t' | '\n') => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (None, '#') if !started => {
                for skipped in characters.by_ref() {
                    if skipped == '\n' {
                        break;
                    }
                }
            }
            (None, _) => {
                word.push(character);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return Err(Error::Unclosed {
            what: "a quote".to_owned(),
        });
    }
    if started {
        words.push(word);
    }
    Ok(words)
}

#[cfg(test)]
mod tests {
    //! Every way a makeshift comes into a tree, each found where it is
    //! (technique: equivalence partitioning over the kinds of file and the
    //! ways a line names its program -- a shell by its name, by a link, by
    //! `env`, by `busybox`, a script by its first line, each prefix; a
    //! property over the unit reader; oracle: systemd.service(5)'s prefixes
    //! and command lines, udev(7)'s keys, `pam_exec(8)`, `sshd_config(5)`).

    use std::collections::{BTreeMap, BTreeSet};

    use atomos_config::makeshift::{Finding, Kind, Makeshift};
    use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
    use proptest::prelude::*;

    use super::files::{field_codes, key_file_value};
    use super::files::{kmod_lines, pam_lines, pam_words};
    use super::udev::{udev_keys, udev_lines};
    use super::unit::{read_lines, unit_word};
    use super::{
        Declared, Error, Found, UNKNOWN, Unit, audited, found, udev_words, unit_commands,
        unit_lines, words,
    };

    /// A program of the tree's that is no script.
    const BINARY: &[u8] = b"\x7fELF\x02\x01\x01\x00";

    /// A tree of the programs every test's lines name -- a shell, `env`,
    /// `busybox`, a binary -- and `files`, each a path, its mode and its
    /// text.
    pub(super) fn tree(files: &[(&str, u32, &str)]) -> Rootfs {
        linked(files, &[])
    }

    /// [`tree`], with `links`, each a path and what it is: `/x` or `x` a
    /// symbolic link, `=x` a hard link to the file `x`.
    pub(super) fn linked(files: &[(&str, u32, &str)], links: &[(&str, &str)]) -> Rootfs {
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
        for (path, target) in links {
            let entry = match target.strip_prefix('=') {
                Some(file) => {
                    let mut entry = Entry::file(Vec::new(), 0o644);
                    entry.content = Content::HardLink(file.to_owned());
                    entry
                }
                None => link(target),
            };
            entries.insert((*path).to_owned(), entry);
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
    pub(super) fn kinds(files: &[(&str, u32, &str)]) -> Vec<(String, Kind)> {
        kinds_of(&tree(files))
    }

    pub(super) fn kinds_of(image: &Rootfs) -> Vec<(String, Kind)> {
        found(image, &Declared::default())
            .into_iter()
            .map(|Found { finding, .. }| (finding.path, finding.kind))
            .collect()
    }

    pub(super) fn one(path: &str, kind: Kind) -> Vec<(String, Kind)> {
        vec![(path.to_owned(), kind)]
    }

    pub(super) const UNIT: &str = "etc/systemd/system/a.service";

    pub(super) fn unit(line: &str) -> String {
        format!("[Service]\n{line}\n")
    }

    #[test]
    fn a_unit_s_command_a_shell_runs_is_found_however_the_shell_is_named() {
        for line in [
            "ExecStart=/bin/sh -c \"echo $$x\"",
            "ExecStartPre=-/usr/bin/dash -c true",
            "ExecCondition=@/bin/sh name -c true",
            "ExecReload=/usr/lib/atomos/helper -c true",
            "ExecStopPost=/usr/bin/env -i FOO=1 sh -c true",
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
            "ExecStart=/usr/bin/setpriv --reuid=1 --nnp /bin/sh -c x",
            "ExecStart=/usr/bin/nice -n5 /usr/bin/timeout -k 3 9 /bin/sh",
            "ExecStart=/usr/bin/systemd-run --wait -p A=b --shell",
            "ExecStart=/usr/bin/flock /run/lock -c true",
            "ExecStart=/usr/sbin/runuser -u nobody -- /usr/bin/env sh",
            "ExecStart=/bin/\\x73h -c x",
            "ExecStart=/usr/bin/\\145nv \\163h",
            "ExecStart=\"/bin/sh\" -c x",
            "ExecStart=/bin/s\"h\" -c x",
            "ExecStart=%E/../bin/sh -c x",
            "ExecStart=/usr/bin/true \\; x ; /bin/sh",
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
            "ExecStart=/usr/bin/true $X ${Y} %H %m",
            "ExecStart=/usr/bin/timeout 5 /usr/bin/true $ARGUMENTS",
            "ExecStart=/usr/bin/ionice -c3 -n7 /usr/bin/true",
            "ExecStart=/usr/bin/true \\; /bin/true",
            "ExecStart=:/usr/bin/env $X",
            "ExecStart=/usr/bin/true \\u00e9 \\U0001F600 \\x41 \\101 \\s",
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
        // An external subsystem runs as a forced command does, through
        // the account's shell; the in-process one starts nothing.
        assert_eq!(
            kinds(&[(sshd, 0o644, "Subsystem sftp /usr/lib/openssh/sftp-server\n")]),
            one(sshd, Kind::Interpreted)
        );
        assert_eq!(
            kinds(&[(
                sshd,
                0o644,
                "Subsystem sftp internal-sftp\nForceCommand internal-sftp -d /srv\n"
            )]),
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
    fn a_script_the_project_lays_that_only_its_services_start_is_the_person_s() {
        // Technique: equivalence partitioning over who starts a script the
        // project's `files:` lays -- only its services, another unit too,
        // nothing -- and over a file laid alone and one of a tree; oracle:
        // the coordinator's ruling of 2026-12-24 (3 a), and the warning's
        // page, docs/warnings/makeshift-in-a-declared-service.md.
        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "services:\n  - name: mine\n    command: [/usr/local/libexec/mine]\nfiles:\n  - from: \
             mine\n    to: /usr/local/libexec/mine\n  - from: tools\n    to: /opt/tools\n    \
             recursive: true\n    dot_files: false\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let declared = Declared::of(&config.services, &config.files);
        assert_eq!(
            declared.laid,
            BTreeSet::from(["opt/tools/".to_owned(), "usr/local/libexec/mine".to_owned()])
        );
        let mine = "etc/systemd/system/mine.service";
        let other = "etc/systemd/system/other.service";
        let starting = |program: &str| format!("[Service]\nExecStart={program}\n");
        let said = |files: &[(&str, u32, &str)]| {
            let audited = audited(&tree(files), &declared);
            let paths = |findings: &[Finding]| {
                findings
                    .iter()
                    .map(|finding| finding.path.clone())
                    .collect::<Vec<_>>()
            };
            (paths(&audited.declared), paths(&audited.unlisted))
        };
        for script in ["usr/local/libexec/mine", "opt/tools/bin/run"] {
            let started = starting(&format!("/{script}"));
            // Only the project's service starts it: the person's, a warning.
            assert_eq!(
                said(&[(mine, 0o644, &started), (script, 0o755, "#!/bin/sh\n")]),
                (vec![script.to_owned()], vec![]),
                "{script}"
            );
            // Another unit starts it too: atomos's, refused.
            assert_eq!(
                said(&[
                    (mine, 0o644, &started),
                    (other, 0o644, &started),
                    (script, 0o755, "#!/bin/sh\n"),
                ]),
                (vec![], vec![script.to_owned()]),
                "{script}"
            );
            // Nothing starts it: a script as any other, refused.
            assert_eq!(
                said(&[(script, 0o755, "#!/bin/sh\n")]),
                (vec![], vec![script.to_owned()]),
                "{script}"
            );
        }
        // The same script the project does not lay: refused, as before.
        let elsewhere = "usr/libexec/mine";
        assert_eq!(
            said(&[
                (mine, 0o644, &starting("/usr/libexec/mine")),
                (elsewhere, 0o755, "#!/bin/sh\n"),
            ]),
            (vec![], vec![elsewhere.to_owned()])
        );
    }

    #[test]
    fn the_project_s_own_service_is_said_by_its_path_and_only_the_list_s_members_pass() {
        let shell = "[Unit]\n[Service]\nX-AtomosOperatorService=mine\nExecStart=/bin/sh -c true\n";
        let image = tree(&[
            ("etc/systemd/system/mine.service", 0o644, shell),
            // The marker copied into anybody's unit makes it nobody's own.
            ("etc/systemd/system/copied.service", 0o644, shell),
            (
                "etc/systemd/system/atomos-sensors.service",
                0o644,
                "[Service]\nExecStart=/bin/sh -c true\n",
            ),
            ("usr/lib/x/hook", 0o755, "#!/bin/sh\n"),
        ]);
        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "services:\n  - name: mine\n    command: [/usr/bin/true]\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let audited = audited(&image, &Declared::of(&config.services, &config.files));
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
            audited
                .unlisted
                .iter()
                .map(|finding| (finding.path.as_str(), finding.kind))
                .collect::<Vec<_>>(),
            [
                ("etc/systemd/system/copied.service", Kind::Interpreted),
                ("usr/lib/x/hook", Kind::Script),
            ]
        );
        assert_eq!(
            audited.unlisted[1],
            Finding {
                path: "usr/lib/x/hook".to_owned(),
                kind: Kind::Script,
                lines: vec!["#!/bin/sh".to_owned()],
            }
        );
        // The project's own is a warning of its own entry, naming the unit
        // and its line.
        let warned = audited.warnings();
        assert_eq!(
            warned
                .iter()
                .map(|warning| (warning.entry.id, warning.text.as_str()))
                .collect::<Vec<_>>(),
            [(
                "makeshift-in-a-declared-service",
                "/etc/systemd/system/mine.service holds a command a command interpreter runs: \
                 ExecStart=/bin/sh -c true"
            )]
        );
    }

    #[test]
    fn a_word_is_split_as_a_shell_quotes_for_bus_files_and_desktop_entries() {
        // Technique: equivalence partitioning over g_shell_parse_argv's
        // quoting; oracle: GLib's gshell.c.
        let split = |command: &str| words(command).map_err(|error| atomos_error::said(&error));
        let owned = |said: &[&str]| Ok(said.iter().map(|word| (*word).to_owned()).collect());
        for (command, said) in [
            (
                "a 'b c' \"d \\\" e\" f\\ g  \"\"",
                &["a", "b c", "d \" e", "f g", ""][..],
            ),
            ("   ", &[]),
            ("'x\\' y", &["x\\", "y"]),
            // Inside double quotes a backslash escapes `$`, `` ` ``, `"`,
            // `\\` and a newline alone.
            ("\"\\$\\`\\\\\\q a\\\nb\"", &["$`\\\\q ab"]),
            ("a\\\nb", &["ab"]),
            // Blanks are a space, a tab and a newline; a carriage return is
            // a character of the word.
            ("a\tb\nc\rd", &["a", "b", "c\rd"]),
            // A `#` that begins a word comments out the rest of its line.
            ("/usr/bin/true # sh\n/x", &["/usr/bin/true", "/x"]),
            ("a#b", &["a#b"]),
        ] {
            assert_eq!(split(command), owned(said), "{command:?}");
        }
        for command in ["a b\\", "'open", "\"open", "\"open\\"] {
            assert!(split(command).is_err(), "{command:?}");
        }
    }

    #[test]
    fn a_desktop_entry_s_value_is_decoded_as_glib_decodes_it() {
        assert_eq!(
            key_file_value("a\\sb\\nc\\td\\re\\\\f"),
            Ok("a b\nc\td\re\\f".to_owned())
        );
        assert!(key_file_value("a\\q").is_err());
        assert!(key_file_value("a\\").is_err());
        let unknown = UNKNOWN.to_string();
        assert_eq!(
            field_codes("100%% %U %"),
            format!("100% {unknown} {unknown}")
        );
    }

    /// The words of a unit's command line `line`, or why systemd does not
    /// read it as written.
    fn unit_words(line: &str) -> Result<Vec<String>, Error> {
        let mut rest = line;
        let mut words = Vec::new();
        while let Some(word) = unit_word(&mut rest)? {
            words.push(word);
        }
        Ok(words)
    }

    #[test]
    fn a_unit_s_word_is_decoded_as_systemd_decodes_it() {
        // Technique: equivalence partitioning over systemd.syntax(7)'s
        // escapes, each class and its boundaries; oracle: the manual's
        // table, and `cunescape_one`'s limits (no NUL, no byte past 255, a
        // character's code only).
        for (line, decoded) in [
            ("a 'b c' \"d \\\" e\"", &["a", "b c", "d \" e"][..]),
            ("x\"y z\"w", &["xy zw"]),
            ("'a\\tb'", &["a\tb"]),
            ("\\a\\b\\f\\n\\r\\t\\v", &["\x07\x08\x0c\n\r\t\x0b"]),
            ("\\\\ \\\" \\' \\s", &["\\", "\"", "'", " "]),
            ("\\x41\\x7e\\x01", &["A~\x01"]),
            ("\\101\\001\\177", &["A\x01\x7f"]),
            ("\\u00e9\\U0001F600", &["\u{e9}\u{1F600}"]),
            ("/bin/\\u0073h", &["/bin/sh"]),
            ("''", &[""]),
            ("  a\t\tb  ", &["a", "b"]),
        ] {
            assert_eq!(
                unit_words(line),
                Ok(decoded.iter().map(|word| (*word).to_owned()).collect()),
                "{line}"
            );
        }
        for line in [
            "\\q",
            "a\\ b",
            "\\x0",
            "\\x00",
            "\\xg1",
            "\\000",
            "\\400",
            "\\18",
            "\\u0000",
            "\\U00110000",
            "\\U0000D800",
            "\\U0000FFFE",
            "\\U0000FDD0",
            "\\u12",
            "\\",
            "'a",
            "\"a",
        ] {
            assert!(unit_words(line).is_err(), "{line}");
        }
        // `\u` takes any code but 0, as systemd does; bytes that are no
        // text are a word no path of the tree's is.
        assert_eq!(
            unit_words("\\uFFFE\\uFDD0"),
            Ok(vec!["\u{FFFE}\u{FDD0}".to_owned()])
        );
        assert_eq!(unit_words("\\uD800"), Ok(vec!["\u{FFFD}".repeat(3)]));
        assert_eq!(unit_words("a\\xffb"), Ok(vec!["a\u{FFFD}b".to_owned()]));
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
        for value in ["%i/x", "/x %z", "/x %", "%H"] {
            assert!(read(value, &template).is_err(), "{value}");
        }
    }

    #[test]
    fn a_unit_s_lines_are_joined_as_systemd_joins_them() {
        assert_eq!(
            unit_lines("[Service]\n  # a\n; b\nA=1 \\\n  # c \\\n; d\n  2\nB=3 \\\\\nC=4 \\"),
            ["[Service]", "A=1    2", "B=3 \\\\", "C=4"]
        );
        // A comment inside a continued line neither ends nor joins it: the
        // words after it are the line's.
        // Read as a line of its own, it hands env a word `#`; as systemd
        // reads it, env runs the shell.
        let hidden = "[Service]\nExecStart=/usr/bin/env \\\n# a comment\n  sh -c x\n";
        assert_eq!(
            kinds(&[(UNIT, 0o644, hidden)]),
            one(UNIT, Kind::Interpreted)
        );
        let swallowed = "[Service]\nDescription=a \\\n# a comment\nExecStart=/bin/sh -c x\n";
        assert_eq!(kinds(&[(UNIT, 0o644, swallowed)]), []);
    }

    #[test]
    fn what_systemd_does_not_read_as_written_is_a_finding_of_its_own() {
        for line in [
            "ExecStart=/usr/bin/true \\q",
            "ExecStart=/usr/bin/true 'open",
            "ExecStart=/usr/bin/true \\x00",
            "ExecStart=/usr/bin/true %z",
            "ExecStart=/usr/bin/env $COMMAND",
            "ExecStart=/usr/bin/timeout $SECONDS /usr/bin/true",
            "ExecStart=/usr/bin/timeout --brand-new 5 /usr/bin/true",
            "ExecStart=/usr/bin/nice -n",
            "ExecStart=/usr/bin/env -S 'sh -c \"x\"'",
            "ExecStart=/usr/bin/ionice -p $MAINPID",
            "ExecStart=%H/x",
        ] {
            let text = unit(line);
            assert_eq!(
                kinds(&[(UNIT, 0o644, &text)]),
                one(UNIT, Kind::Unreadable),
                "{line}"
            );
        }
        let template = "etc/systemd/system/a@.service";
        assert_eq!(
            kinds(&[(template, 0o644, "[Service]\nExecStart=/usr/bin/env %i\n")]),
            one(template, Kind::Unreadable)
        );
        assert_eq!(
            kinds(&[(template, 0o644, "[Service]\nExecStart=/usr/bin/true %i\n")]),
            []
        );
        // Ten wrappers deep is past the depth a command is read to.
        let deep = format!("ExecStart={}/usr/bin/true", "/usr/bin/nice ".repeat(10));
        assert_eq!(
            kinds(&[(UNIT, 0o644, &unit(&deep))]),
            one(UNIT, Kind::Unreadable)
        );
    }

    #[test]
    fn an_empty_program_runs_nothing_and_a_prefix_s_drop_in_moves_its_units() {
        // Technique: boundary values (no word at all) and equivalence
        // partitioning over the units a prefix's drop-in (`a-.service.d`)
        // is of; oracle: systemd's and udev's manuals.
        let rules = "etc/udev/rules.d/90-a.rules";
        assert_eq!(kinds(&[(rules, 0o644, "RUN+=\"\"\nRUN+=\"  \"\n")]), []);
        let image = tree(&[
            (
                "etc/systemd/system/a-.service.d/x.conf",
                0o644,
                "[Service]\nExecSearchPath=/opt\n",
            ),
            (
                "etc/systemd/system/a-b.service",
                0o644,
                "[Service]\nExecStart=true\n",
            ),
            (
                "etc/systemd/system/c.service",
                0o644,
                "[Service]\nExecStart=true\n",
            ),
        ]);
        assert_eq!(
            kinds_of(&image),
            one("etc/systemd/system/a-b.service", Kind::Unreadable)
        );
    }

    #[test]
    fn a_udev_rule_is_read_key_by_key_as_udev_reads_it() {
        let keys = |line: &str| {
            udev_keys(line).map(|keys| {
                keys.into_iter()
                    .map(|key| (key.name, key.attribute, key.value))
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(
            keys(
                "ACTION==\"add\",ENV{A}=e\"\\x41\\t\\\"\" , RUN{program}+=\"a \\\"b\\\" \\\\c\"\tTAG-=i\"x\""
            ),
            Ok(vec![
                ("ACTION".to_owned(), None, "add".to_owned()),
                ("ENV".to_owned(), Some("A".to_owned()), "A\t\"".to_owned()),
                (
                    "RUN".to_owned(),
                    Some("program".to_owned()),
                    "a \"b\" \\\\c".to_owned()
                ),
                ("TAG".to_owned(), None, "x".to_owned()),
            ])
        );
        assert_eq!(keys(" , "), Ok(Vec::new()));
        for line in [
            "FOO=\"x\"",
            "RUN+=x",
            "RUN+=\"x",
            "RUN+=\"x\"y",
            "RUN+=e\"\\q\"",
            "RUN+=e\"\\x00\"",
            "RUN+=e\"x",
            "ENV{A=\"x\"",
            "RUN",
            "RUN=>\"x\"",
            "RUN \"x\"",
            "run+=\"x\"",
        ] {
            assert!(keys(line).is_err(), "{line}");
        }
    }

    #[test]
    fn a_udev_command_is_split_as_udev_splits_it_and_its_formats_are_the_machine_s() {
        let unknown = UNKNOWN.to_string();
        assert_eq!(
            udev_words("/a 'b c' x\"y z\"w \\q \\\" 'open"),
            // The backslash escapes nothing: the quote after it opens a
            // part, which the end closes.
            ["/a", "b c", "xy zw", "\\q", "\\ 'open"]
        );
        assert_eq!(udev_words("  a  b  "), ["a", "b"]);
        // A blank line is no line, and a comment none either.
        assert_eq!(udev_lines("\n  \n# c\nRUN+=\"/a\"\n"), ["RUN+=\"/a\""]);
        assert_eq!(
            udev_words("/a $$x %%y $kernel %k $env{A}"),
            vec![
                "/a".to_owned(),
                "$x".to_owned(),
                "%y".to_owned(),
                unknown.clone(),
                unknown.clone(),
                unknown
            ]
        );
    }

    #[test]
    fn a_udev_rule_udev_cannot_read_or_whose_program_the_machine_fills_in_is_a_finding() {
        let rules = "etc/udev/rules.d/90-a.rules";
        for rule in [
            "RUN+=e\"/bin/\\x73h -c x\"",
            "ACTION==\"add\", \\\n# a comment \\\n  RUN+=\"/bin/sh -c x\"",
            "RUN+=\"/usr/bin/nice -n 5 /bin/sh\"",
        ] {
            assert_eq!(
                kinds(&[(rules, 0o644, rule)]),
                one(rules, Kind::Interpreted),
                "{rule}"
            );
        }
        for rule in [
            "RUN+=e\"\\q\"",
            "FOO==\"x\", RUN+=\"/bin/sh -c x\"",
            "RUN+=\"/bin/true",
            "RUN{bogus}+=\"/usr/bin/true\"",
            "RUN+=\"$env{PROGRAM}\"",
            "RUN+=\"/usr/bin/env $env{COMMAND}\"",
        ] {
            assert_eq!(
                kinds(&[(rules, 0o644, rule)]),
                one(rules, Kind::Unreadable),
                "{rule}"
            );
        }
        for rule in ["RUN+=\"/usr/bin/true $kernel %k\"", "RUN+=\"/bin/s\\h\""] {
            assert!(kinds(&[(rules, 0o644, rule)]).is_empty(), "{rule}");
        }
    }

    #[test]
    fn a_link_to_a_unit_a_rule_or_a_script_is_read_under_its_own_path() {
        let shell = "[Service]\nExecStart=/bin/sh -c x\n";
        let real = "usr/lib/systemd/system/real.service";
        let image = linked(
            &[
                (real, 0o644, shell),
                ("usr/lib/x/rules", 0o644, "RUN+=\"/bin/sh -c x\"\n"),
                ("usr/share/x/hook.sh", 0o755, "#!/bin/sh\n"),
                ("usr/bin/tool", 0o755, "#!/bin/sh\n"),
            ],
            &[
                (
                    "etc/systemd/system/alias.service",
                    "/usr/lib/systemd/system/real.service",
                ),
                (
                    "etc/systemd/system/hard.service",
                    "=usr/lib/systemd/system/real.service",
                ),
                ("etc/systemd/system/masked.service", "/dev/null"),
                ("etc/udev/rules.d/90-a.rules", "../../../usr/lib/x/rules"),
                ("usr/lib/x/hook", "/usr/share/x/hook.sh"),
                ("usr/lib/x/also", "=usr/share/x/hook.sh"),
                ("usr/lib/x/tool", "/usr/bin/tool"),
                ("usr/sbin/hook", "/usr/share/x/hook.sh"),
            ],
        );
        assert_eq!(
            kinds_of(&image),
            [
                (
                    "etc/systemd/system/alias.service".to_owned(),
                    Kind::Interpreted
                ),
                (
                    "etc/systemd/system/hard.service".to_owned(),
                    Kind::Interpreted
                ),
                ("etc/udev/rules.d/90-a.rules".to_owned(), Kind::Interpreted),
                (real.to_owned(), Kind::Interpreted),
                ("usr/lib/x/also".to_owned(), Kind::Script),
                ("usr/lib/x/hook".to_owned(), Kind::Script),
                // A command a person types, linked from a place no command
                // directory leads to: that place's script.
                ("usr/lib/x/tool".to_owned(), Kind::Script),
                ("usr/share/x/hook.sh".to_owned(), Kind::Script),
            ]
        );
    }

    #[test]
    fn lines_end_as_systemd_ends_them_and_a_carriage_return_hides_no_line() {
        assert_eq!(
            read_lines("a\nb\r\nc\rd\0e\n\nf"),
            ["a", "b", "c", "d", "e", "", "f"]
        );
        for text in [
            "[Service]\nExecStart=/usr/bin/true\rExecStartPost=/bin/sh -c x\n",
            "[Service]\nExecStart=/usr/bin/true\0ExecStartPost=/bin/sh -c x\n",
        ] {
            assert_eq!(
                kinds(&[(UNIT, 0o644, text)]),
                one(UNIT, Kind::Interpreted),
                "{text:?}"
            );
        }
        let rules = "etc/udev/rules.d/90-a.rules";
        assert_eq!(
            kinds(&[(rules, 0o644, "ACTION==\"add\"\rRUN+=\"/bin/sh -c x\"")]),
            one(rules, Kind::Interpreted)
        );
    }

    #[test]
    fn a_lookup_a_unit_moves_elsewhere_is_a_finding_of_its_own() {
        for (unit_text, drop_in) in [
            ("[Service]\nExecSearchPath=/opt/bin\nExecStart=true\n", None),
            (
                "[Service]\nRootDirectory=/srv/root\nExecStart=/usr/bin/true\n",
                None,
            ),
            (
                "[Service]\nExtensionDirectories=/srv/x\nExecStart=/usr/bin/true\n",
                None,
            ),
            (
                "[Service]\nBindReadOnlyPaths=/srv/x:/usr/bin/true\nExecStart=/usr/bin/true\n",
                None,
            ),
            (
                "[Service]\nBindPaths=-/srv/x:/usr\nExecStart=/usr/bin/env /usr/bin/true\n",
                None,
            ),
            (
                "[Service]\nBindPaths=\"/srv/x\"\nExecStart=/usr/bin/true\n",
                None,
            ),
            (
                "[Service]\nExecStart=/usr/bin/true\n",
                Some((
                    "etc/systemd/system/a.service.d/x.conf",
                    "[Service]\nRootImage=/x.raw\n",
                )),
            ),
            (
                "[Service]\nExecStart=/usr/bin/true\n",
                Some((
                    "etc/systemd/system/service.d/x.conf",
                    "[Service]\nMountImages=/x.raw:/usr\n",
                )),
            ),
        ] {
            let mut files = vec![(UNIT, 0o644, unit_text)];
            files.extend(drop_in.map(|(path, text)| (path, 0o644, text)));
            assert!(
                kinds(&files).contains(&(UNIT.to_owned(), Kind::Unreadable)),
                "{unit_text:?} {drop_in:?}"
            );
        }
        // A bind elsewhere, and a setting of another unit's, move nothing.
        assert_eq!(
            kinds(&[
                (
                    UNIT,
                    0o644,
                    "[Service]\nBindPaths=/srv/x:/var/lib/x\nExecStart=/usr/bin/true\n"
                ),
                (
                    "etc/systemd/system/b.service",
                    0o644,
                    "[Service]\nRootDirectory=/srv\n"
                ),
            ]),
            []
        );
    }

    #[test]
    fn a_relative_program_is_found_as_its_starter_finds_it() {
        // A wrapper's command from the working directory, a PAM stack's and
        // a bus file's by their paths alone: the tree does not say which.
        assert_eq!(
            kinds(&[(UNIT, 0o644, &unit("ExecStart=/usr/bin/env usr/bin/true"))]),
            one(UNIT, Kind::Unreadable)
        );
        let pam = "etc/pam.d/login";
        assert_eq!(
            kinds(&[(pam, 0o644, "session optional pam_exec.so helper\n")]),
            one(pam, Kind::Unreadable)
        );
        let bus = "usr/share/dbus-1/system-services/a.service";
        assert_eq!(
            kinds(&[(bus, 0o644, "[D-BUS Service]\nExec=true\n")]),
            one(bus, Kind::Unreadable)
        );
        // systemd refuses a unit's relative path, which runs nothing; udev
        // finds a rule's under its own directory, a path with a slash too.
        assert_eq!(kinds(&[(UNIT, 0o644, &unit("ExecStart=usr/bin/true"))]), []);
        let rules = "etc/udev/rules.d/90-a.rules";
        assert_eq!(
            kinds(&[
                ("usr/lib/udev/x/helper", 0o755, "#!/bin/sh\n"),
                (rules, 0o644, "RUN+=\"x/helper\""),
            ]),
            one("usr/lib/udev/x/helper", Kind::Script)
        );
    }

    #[test]
    fn an_interpreter_handed_to_a_program_no_grammar_reads_is_a_finding() {
        for line in [
            "ExecStart=/usr/bin/true /bin/sh -c x",
            "ExecStart=/usr/bin/true sh",
            "ExecStart=/usr/bin/true /usr/lib/atomos/helper",
            "ExecStart=@/usr/bin/env $NAME /usr/bin/true",
        ] {
            assert_eq!(
                kinds(&[(UNIT, 0o644, &unit(line))]),
                one(UNIT, Kind::Unreadable),
                "{line}"
            );
        }
        // An argument that only looks like one is none.
        assert_eq!(
            kinds(&[(UNIT, 0o644, &unit("ExecStart=/usr/bin/true ./sh x/sh -sh"))]),
            []
        );
    }

    #[test]
    fn pam_and_kmod_lines_are_joined_as_their_readers_join_them() {
        assert_eq!(
            pam_lines("auth optional \\\n\n  # c\n pam_exec.so /bin/sh # d \\\nx\n"),
            ["auth optional   pam_exec.so /bin/sh", "x"]
        );
        // A line continued at the end of the file ends with it.
        assert_eq!(
            pam_lines("auth optional pam_exec.so /bin/sh \\"),
            ["auth optional pam_exec.so /bin/sh"]
        );
        // A control in square brackets is one word, `\]` a bracket in it,
        // and an unclosed one runs to the end of the line.
        assert_eq!(
            pam_words("auth [success=1 a=\\]b] pam_exec.so /bin/sh"),
            ["auth", "success=1 a=]b", "pam_exec.so", "/bin/sh"]
        );
        assert_eq!(pam_words("auth [open end"), ["auth", "open end"]);
        let pam = "etc/pam.d/login";
        assert_eq!(
            kinds(&[(
                pam,
                0o644,
                "auth optional pam_exec.so \\\n# a comment\n/bin/sh -c x\n"
            )]),
            one(pam, Kind::Interpreted)
        );
        // pam_exec with its options alone runs nothing.
        assert_eq!(
            kinds(&[(pam, 0o644, "auth [default=ignore] pam_exec.so quiet\n")]),
            []
        );
        assert_eq!(
            kmod_lines("\\install a b\nc \\\nd\ne \\\\\nf\\"),
            ["install a b", "c d", "e \\", "f"]
        );
        let modprobe = "etc/modprobe.d/a.conf";
        for text in [
            "\\install a /bin/true\n",
            "options a b=\\\\\ninstall c /bin/true\n",
            "\tinstall a /bin/true\n",
        ] {
            assert_eq!(
                kinds(&[(modprobe, 0o644, text)]),
                one(modprobe, Kind::Interpreted),
                "{text:?}"
            );
        }
        for text in ["#install a /bin/true\n", "options a \\\ninstall=1\n"] {
            assert_eq!(kinds(&[(modprobe, 0o644, text)]), [], "{text:?}");
        }
    }

    #[test]
    fn a_linked_directory_is_read_where_its_reader_finds_it_and_once() {
        let shell = "[Service]\nExecStartPost=/bin/sh -c y\n";
        let image = linked(
            &[
                ("usr/share/pkg/d/x.conf", 0o644, shell),
                ("usr/lib/systemd/system/b.service", 0o644, shell),
                (
                    "usr/lib/udev/rules.d/90-b.rules",
                    0o644,
                    "RUN+=\"/bin/sh -c x\"",
                ),
            ],
            &[
                ("etc/systemd/system/a.service.d", "/usr/share/pkg/d"),
                ("lib", "usr/lib"),
            ],
        );
        assert_eq!(
            kinds_of(&image),
            [
                (
                    "etc/systemd/system/a.service.d/x.conf".to_owned(),
                    Kind::Interpreted
                ),
                (
                    "usr/lib/systemd/system/b.service".to_owned(),
                    Kind::Interpreted
                ),
                (
                    "usr/lib/udev/rules.d/90-b.rules".to_owned(),
                    Kind::Interpreted
                ),
            ]
        );
    }

    #[test]
    fn a_link_is_judged_by_the_member_that_covers_the_file_it_names() {
        let script = "#!/bin/sh\n";
        let image = linked(
            &[
                ("etc/init.d/x", 0o755, script),
                ("usr/bin/which.debianutils", 0o755, script),
                ("usr/share/x/hook", 0o755, script),
            ],
            &[
                ("etc/rc2.d/S01x", "../init.d/x"),
                ("usr/bin/which", "/etc/alternatives/which"),
                ("etc/alternatives/which", "/usr/bin/which.debianutils"),
                ("usr/lib/x/hook", "/usr/share/x/hook"),
            ],
        );
        let audited = audited(&image, &Declared::default());
        // The link to a listed script is listed with it; a link on the way
        // from a person's command to its file is that command; a link to an
        // unlisted script is as unlisted as the script.
        assert_eq!(audited.members(), [Makeshift::SysvScripts]);
        assert_eq!(
            audited
                .listed
                .iter()
                .map(|(_, finding)| finding.path.as_str())
                .collect::<Vec<_>>(),
            ["etc/init.d/x", "etc/rc2.d/S01x"]
        );
        assert_eq!(
            audited
                .unlisted
                .iter()
                .map(|finding| finding.path.as_str())
                .collect::<Vec<_>>(),
            ["usr/lib/x/hook", "usr/share/x/hook"]
        );
    }

    /// The shells and interpreters a line may name, by every path they
    /// have in the test's tree, and through a wrapper.
    /// Each a program and the words after its name: a wrapper's own, and
    /// its command's.
    const SHELLS: &[(&str, &str)] = &[
        ("/bin/sh", ""),
        ("/usr/bin/dash", ""),
        ("sh", ""),
        ("/usr/lib/atomos/helper", ""),
        ("/usr/bin/busybox", ""),
        ("/usr/bin/nice", " -n 5 /bin/sh"),
        ("/usr/bin/setpriv", " --nnp -- sh"),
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
            let (program, wrapped) = shell;
            // A `%` is a specifier's, which `%%` writes as itself.
            let script = script.replace('%', "%%");
            let text = format!(
                "[Service]\n{key}={prefix}{program}{name}{wrapped}{joint}-c '{script}'\n"
            );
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

    #[test]
    fn a_lookup_moved_by_a_link_an_instance_an_alias_or_a_path_is_a_finding() {
        // Technique: error guessing from the second review's cases;
        // oracle: systemd.exec(5) (BindPaths over the resolved path, an
        // instance's drop-ins, an alias's drop-ins, Environment's PATH for
        // a wrapper's execvp, InaccessiblePaths), path_resolution(7).
        let unreadable = |image: &Rootfs, path: &str| {
            kinds_of(image).contains(&(path.to_owned(), Kind::Unreadable))
        };
        for text in [
            "[Service]\nBindReadOnlyPaths=/opt/x:/usr/bin\nExecStart=/bin/true\n",
            "[Service]\nEnvironment=PATH=/opt/e\nExecStart=/usr/bin/env true\n",
            "[Service]\nEnvironment=\"A=b\" \"PATH=/opt/e\"\nExecStart=/usr/bin/env true\n",
            "[Service]\nPassEnvironment=PATH\nExecStart=/usr/bin/env true\n",
            "[Service]\nEnvironmentFile=-/etc/default/a\nExecStart=/usr/bin/env true\n",
            "[Service]\nInaccessiblePaths=-/usr/local/sbin\nExecStart=true\n",
            "[Service]\nTemporaryFileSystem=/usr/local/bin:ro\nExecStart=true\n",
            "[Service]\nInaccessiblePaths=-%t/systemd\nExecStart=true\n",
        ] {
            assert!(unreadable(&tree(&[(UNIT, 0o644, text)]), UNIT), "{text:?}");
        }
        // A hidden path moves no absolute program: it fails to start.
        assert_eq!(
            kinds(&[(
                UNIT,
                0o644,
                "[Service]\nInaccessiblePaths=-%t/systemd /usr/bin\nExecStart=/usr/bin/true\n"
            )]),
            []
        );
        // PATH set for the unit moves no absolute program, nor systemd's
        // own lookup of the unit's.
        assert_eq!(
            kinds(&[(
                UNIT,
                0o644,
                "[Service]\nEnvironment=PATH=/opt/e\nExecStart=true\nExecStartPre=/usr/bin/env \
                 /usr/bin/true\n"
            )]),
            []
        );
        let template = "etc/systemd/system/getty@.service";
        let instanced = tree(&[
            (template, 0o644, "[Service]\nExecStart=/usr/bin/true\n"),
            (
                "etc/systemd/system/getty@tty1.service.d/x.conf",
                0o644,
                "[Service]\nRootDirectory=/srv/r\n",
            ),
        ]);
        assert!(unreadable(&instanced, template));
        let aliased = linked(
            &[
                (UNIT, 0o644, "[Service]\nExecStart=/usr/bin/true\n"),
                (
                    "etc/systemd/system/b.service.d/x.conf",
                    0o644,
                    "[Service]\nRootDirectory=/srv/r\n",
                ),
            ],
            &[("etc/systemd/system/b.service", "a.service")],
        );
        assert!(unreadable(&aliased, UNIT));
        // A udev rule's wrapper looks a name up in udev's environment.
        let rule = "etc/udev/rules.d/1.rules";
        assert!(unreadable(
            &tree(&[(rule, 0o644, "RUN+=\"/usr/bin/env true\"\n")]),
            rule
        ));
    }

    #[test]
    fn a_wrapper_s_input_another_root_or_an_attached_interpreter_is_read() {
        // Technique: error guessing from the second review's cases;
        // oracle: xargs(1), env(1), chroot(8), and a program no grammar
        // reads handed an interpreter as an option's value.
        for (text, kind) in [
            (
                "ExecStart=/usr/bin/xargs -a /etc/list /usr/bin/env",
                Kind::Unreadable,
            ),
            (
                "ExecStart=/usr/bin/xargs -I{} /usr/bin/env {}",
                Kind::Unreadable,
            ),
            ("ExecStart=/usr/bin/env =x /bin/sh -c y", Kind::Interpreted),
            (
                "ExecStart=/usr/bin/env chroot /srv /usr/bin/true",
                Kind::Unreadable,
            ),
            ("ExecStart=/usr/bin/tool --exec=/bin/sh", Kind::Unreadable),
            ("ExecStart=/usr/bin/tool -e/bin/sh", Kind::Unreadable),
        ] {
            let found = kinds_of(&tree(&[
                (UNIT, 0o644, &unit(text)),
                ("usr/bin/tool", 0o755, "\x7fELF"),
                ("usr/bin/xargs", 0o755, "\x7fELF"),
                ("usr/sbin/chroot", 0o755, "\x7fELF"),
            ]));
            assert!(
                found.contains(&(UNIT.to_owned(), kind)),
                "{text}: {found:?}"
            );
        }
    }

    #[test]
    fn a_line_end_a_key_file_escape_and_kmod_s_alias_files_are_read_as_their_readers_do() {
        // Technique: boundary values of systemd's read_line_full and of
        // GLib's key file escapes; oracle: systemd's fileio.c, GLib's
        // g_key_file_parse_value_as_string, kmod's conf_files_filter_out.
        assert_eq!(read_lines("a\n\rb"), ["a", "b"]);
        assert_eq!(read_lines("a\r\n\0b"), ["a", "b"]);
        assert_eq!(read_lines("a\n\nb"), ["a", "", "b"]);
        assert_eq!(read_lines("a\0\nb"), ["a", "", "b"]);
        assert_eq!(read_lines("a\n\r\nb"), ["a", "", "b"]);
        assert_eq!(
            kinds(&[(
                UNIT,
                0o644,
                "[Service]\nExecStart=/usr/bin/env \\\n\r/bin/sh -c x\n"
            )]),
            one(UNIT, Kind::Interpreted)
        );
        let entry = "usr/share/applications/a.desktop";
        assert_eq!(
            kinds(&[(entry, 0o644, "[Desktop Entry]\nExec=/bin/sh\\s-c\\s\"x\"\n")]),
            one(entry, Kind::Interpreted)
        );
        assert_eq!(
            kinds(&[(entry, 0o644, "[Desktop Entry]\nExec=/usr/bin/true\\q\n")]),
            one(entry, Kind::Unreadable)
        );
        let alias = "etc/modprobe.d/a.alias";
        assert_eq!(
            kinds(&[(alias, 0o644, "install a /bin/false\n")]),
            one(alias, Kind::Interpreted)
        );
    }

    #[test]
    fn a_link_into_a_place_that_runs_it_or_a_linked_drop_in_is_its_place_s() {
        // Technique: error guessing from the second review's cases; oracle:
        // the rule that a finding belongs to the file a link names, never to
        // a role the link gives it.
        let generator = "usr/lib/systemd/system-generators/g";
        let image = linked(
            &[("usr/bin/g.sh", 0o755, "#!/bin/sh\ntrue\n")],
            &[(generator, "/usr/bin/g.sh")],
        );
        assert_eq!(kinds_of(&image), one(generator, Kind::Script));
        // The alternatives' links of a person's command are that command.
        let image = linked(
            &[("usr/bin/which.debianutils", 0o755, "#!/bin/sh\ntrue\n")],
            &[
                ("usr/bin/which", "/etc/alternatives/which"),
                ("etc/alternatives/which", "/usr/bin/which.debianutils"),
            ],
        );
        assert_eq!(kinds_of(&image), []);
        // Each reader's directory reached through a link, one by a path
        // ending in a dot, one the root: a person's unit, a rule, a PAM
        // stack, sshd's configuration, kmod's; a link inside that names
        // nothing is nothing.
        let image = linked(
            &[
                (
                    "opt/u/a.service",
                    0o644,
                    "[Service]\nExecStart=/bin/sh -c x\n",
                ),
                ("opt/r/1.rules", 0o644, "RUN+=\"/bin/sh -c x\"\n"),
                (
                    "opt/p/login",
                    0o644,
                    "auth optional pam_exec.so /bin/sh -c x\n",
                ),
                ("opt/s/sshd_config", 0o644, "ForceCommand x\n"),
                ("opt/m/a.conf", 0o644, "install x /bin/sh -c y\n"),
                ("other", 0o644, "auth optional pam_exec.so /bin/sh -c x\n"),
            ],
            &[
                ("etc/systemd/user", "/opt/u"),
                ("opt/u/gone.service", "/nowhere"),
                ("etc/udev/rules.d", "/opt/r"),
                ("etc/pam.d", "/opt/p/."),
                ("etc/ssh", "/opt/s"),
                ("etc/modprobe.d", "/opt/m"),
                ("usr/lib/pam.d", "/"),
            ],
        );
        let mut through = kinds_of(&image);
        through.sort();
        assert_eq!(
            through,
            [
                ("etc/modprobe.d/a.conf".to_owned(), Kind::Interpreted),
                ("etc/pam.d/login".to_owned(), Kind::Interpreted),
                ("etc/ssh/sshd_config".to_owned(), Kind::Interpreted),
                ("etc/systemd/user/a.service".to_owned(), Kind::Interpreted),
                ("etc/udev/rules.d/1.rules".to_owned(), Kind::Interpreted),
                ("usr/lib/pam.d/other".to_owned(), Kind::Interpreted),
            ]
        );
        // A drop-in reached through a linked directory is the place's,
        // never covered by the member of the file it is.
        let image = linked(
            &[(
                "usr/lib/systemd/system/a.service.d/x.conf",
                0o644,
                "[Service]\nExecStartPre=+/usr/bin/true\n",
            )],
            &[(
                "etc/systemd/system/sshd.service.d",
                "/usr/lib/systemd/system/a.service.d",
            )],
        );
        let through = found(&image, &Declared::default());
        let linked_in = through
            .iter()
            .find(|found| found.finding.path == "etc/systemd/system/sshd.service.d/x.conf")
            .expect("found where the link places it");
        assert_eq!(linked_in.target, None);
    }

    #[test]
    fn a_lookup_finds_what_its_starter_finds_and_a_field_code_is_the_launch_s() {
        // Technique: error guessing from the third review's cases; oracle:
        // systemd's find_executable (X_OK), glibc's execvp (ENOEXEC to
        // /bin/sh, PATH), env(1), link(2), path_simplify, GLib's
        // expand_macro and g_shell_parse_argv.
        let programs = [
            ("usr/bin/nice", 0o755, "\x7fELF"),
            ("usr/local/bin/foo", 0o644, "\x7fELF"),
            ("usr/bin/foo", 0o755, "#!/bin/sh\n"),
            ("usr/lib/x/job", 0o755, "echo hi\n"),
            ("opt/x/bar", 0o755, "\x7fELF"),
            ("usr/bin/bar", 0o755, "\x7fELF"),
        ];
        let with = |text: &str| {
            let mut files = programs.to_vec();
            files.push((UNIT, 0o644, text));
            kinds_of(&linked(
                &files,
                &[
                    ("usr/lib/x/run", "=usr/bin/dash"),
                    ("usr/local/sbin/bar", "/opt/x/bar"),
                ],
            ))
        };
        // A file no one may run is passed over: the script after it runs.
        assert!(with(&unit("ExecStart=foo")).contains(&("usr/bin/foo".to_owned(), Kind::Script)));
        for (line, kind) in [
            ("ExecStart=/usr/bin/nice /usr/lib/x/job", Kind::Interpreted),
            ("ExecStart=/usr/lib/x/run -c x", Kind::Interpreted),
            (
                "ExecStart=/usr/bin/env PATH=/usr/games /usr/bin/nice true",
                Kind::Unreadable,
            ),
            (
                "ExecStart=/usr/bin/env -i /usr/bin/nice true",
                Kind::Unreadable,
            ),
            ("InaccessiblePaths=/opt/x\nExecStart=bar", Kind::Unreadable),
            (
                "InaccessiblePaths=/usr//local/bin\nExecStart=true",
                Kind::Unreadable,
            ),
            (
                "NoExecPaths=/usr/local/sbin\nExecStart=true",
                Kind::Unreadable,
            ),
            (
                "BindReadOnlyPaths=/srv/e:/bin\nExecStart=/usr/bin/true",
                Kind::Unreadable,
            ),
            (
                "UnsetEnvironment=PATH\nExecStart=/usr/bin/env true",
                Kind::Unreadable,
            ),
            (
                "PAMName=login\nExecStart=/usr/bin/env true",
                Kind::Unreadable,
            ),
            (
                "Environment=\\x50ATH=/x\nExecStart=/usr/bin/env true",
                Kind::Unreadable,
            ),
        ] {
            let found = with(&unit(line));
            assert!(
                found.contains(&(UNIT.to_owned(), kind)),
                "{line}: {found:?}"
            );
        }
        let entry = "usr/share/applications/sub/a.desktop";
        for (exec, kind) in [
            ("Exec=/bin/sh -c x", Some(Kind::Interpreted)),
            ("Exec=/usr/bin/env s%xh -c x", Some(Kind::Unreadable)),
            ("Exec=/usr/bin/true %U", None),
            // GLib's escapes of a key file's value.
            ("Exec=/usr/bin/env\\tsh\\s-c\\nx", Some(Kind::Interpreted)),
        ] {
            let found = kinds(&[(entry, 0o644, &format!("[Desktop Entry]\n{exec}\n"))]);
            assert_eq!(
                found,
                kind.map_or_else(Vec::new, |kind| one(entry, kind)),
                "{exec}"
            );
        }
        // GLib refuses a command whose quote is never closed.
        assert_eq!(
            kinds(&[(entry, 0o644, "[Desktop Entry]\nExec=/usr/bin/true 'sh\n")]),
            one(entry, Kind::Unreadable)
        );
        // A link a command directory leads to is that place's all the same
        // where a program of the system runs it.
        let generator = "usr/lib/systemd/system-generators/g";
        let image = linked(
            &[("usr/bin/g.sh", 0o755, "#!/bin/sh\ntrue\n")],
            &[
                (generator, "/usr/bin/g.sh"),
                ("usr/bin/x", "../lib/systemd/system-generators/g"),
            ],
        );
        assert_eq!(kinds_of(&image), one(generator, Kind::Script));
    }

    #[test]
    fn every_program_sshd_and_the_bus_start_is_read() {
        // Technique: equivalence partitioning over sshd_config(5)'s and
        // dbus-daemon(1)'s settings that start a program; oracle: their
        // manuals.
        let sshd = "etc/ssh/sshd_config.d/a.conf";
        let helper = "usr/lib/x/helper";
        let script = (helper, 0o755, "#!/bin/sh\n");
        assert!(
            kinds(&[
                (sshd, 0o644, "AuthorizedKeysCommand /usr/lib/x/helper %u\n"),
                script
            ])
            .contains(&(helper.to_owned(), Kind::Script))
        );
        assert!(
            kinds(&[(sshd, 0o644, "AuthorizedPrincipalsCommand /bin/sh -c x\n")])
                .contains(&(sshd.to_owned(), Kind::Interpreted))
        );
        assert_eq!(kinds(&[(sshd, 0o644, "AuthorizedKeysCommand none\n")]), []);
        for rc in ["etc/ssh/sshrc", "root/.ssh/rc"] {
            assert_eq!(
                kinds(&[(rc, 0o644, "xauth add\n")]),
                one(rc, Kind::Interpreted)
            );
        }
        let bus = "usr/share/dbus-1/system.conf";
        assert!(
            kinds(&[
                (
                    bus,
                    0o644,
                    "<busconfig><servicehelper>/usr/lib/x/helper</servicehelper></busconfig>\n"
                ),
                script
            ])
            .contains(&(helper.to_owned(), Kind::Script))
        );
    }
}
