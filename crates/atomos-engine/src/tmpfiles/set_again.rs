// SPDX-License-Identifier: Apache-2.0

//! The seventeenth rule of the image audit: nothing of a finished image
//! sets the state of one of its machine's persistent places again at every
//! start -- no line of a `tmpfiles.d` file `systemd-tmpfiles` reads, and no
//! command of a service that runs whose program is directly one that
//! changes a place's state (D-20261226-1659, D-20261226-1701,
//! D-20261223-0423-2). The audit ([`crate::audit`]) holds every image to
//! it; this is where it is judged, by the grammar of [`crate::tmpfiles`].

use atomos_config::repairs::RepairDebt;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_unit_file::specifier::UNKNOWN;

use crate::audit::Carries;
use crate::tmpfiles::{self, reach::Persistent, reach::reaching};
use crate::units::reader::{a_drop_in, unit_of, unit_starts};
use crate::units::{SHIPPED, WRITTEN};

/// A person's own, whose findings the build says rather than refuses: what
/// they declare their machine does (`files:`, `services:`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Own {
    /// Where `files:` copies a file or a tree, absolute: what is there or
    /// below it.
    pub files: Vec<String>,
    /// The units of `services:`, by their file names.
    pub units: Vec<String>,
}

impl Own {
    /// What `config` declares of its own.
    #[must_use]
    pub fn of(config: &atomos_config::schema::Config) -> Self {
        Self {
            files: config
                .files
                .iter()
                .map(|file| file.to.value.clone())
                .collect(),
            units: config
                .services
                .iter()
                .map(atomos_config::schema::services::Service::unit)
                .collect(),
        }
    }
}

impl Own {
    /// Whether the file at `path` is the person's own: a file `files:`
    /// copies, one of a tree it copies, or a unit of `services:` -- by its
    /// file name, a drop-in by its directory's.
    fn holds(&self, path: &str) -> bool {
        let mut names = path.rsplit('/');
        let name = names.next().unwrap_or_default();
        let unit = names
            .next()
            .and_then(|directory| directory.strip_suffix(".d"))
            .unwrap_or(name);
        self.files.iter().any(|to| {
            path.strip_prefix(to.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        }) || self.units.iter().any(|own| own == unit)
    }
}

/// A line or a command that sets a persistent place's state again at every
/// start: where it is said, and the place it reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetAgain {
    /// The `tmpfiles.d` file or the unit that says it, absolute.
    pub file: String,
    /// The `tmpfiles.d` file whose line it is, where a unit's
    /// `systemd-tmpfiles` is given it: the line is of the file, whoever
    /// runs it.
    pub through: Option<String>,
    /// The line's number, where it is a `tmpfiles.d` file's.
    pub line: Option<usize>,
    /// What it says: the line's type and path, or the command.
    pub said: String,
    /// The persistent place it reaches, absolute.
    pub place: String,
    /// Whether it stands at a persistent place itself -- a line whose path
    /// is a dataset's top --, rather than only reaching places from below
    /// or above.
    pub at: bool,
    /// What the place is.
    pub what: String,
}

/// The seventeenth rule, alone: nothing of `image` sets the state of one of
/// `places`, the persistent places of its machine, again at every start --
/// no line of a `tmpfiles.d` file `systemd-tmpfiles` reads, and no command
/// of a service that runs whose program is directly one that changes a
/// place's state (D-20261226-1659, D-20261226-1701, D-20261223-0423-2).
/// Whoever wrote it: a package, a recipe, atomos. A security invariant of
/// class S (decision 0279): a package's file is not written through
/// atomos's one writer of `tmpfiles.d` lines, so this is where it is held.
///
/// A finding a member of [`atomos_config::repairs::RepairDebt`] covers is
/// the closed list's, until its carrier removes it; one of a person's
/// `own` is theirs, returned to be said. A line that reaches more than one
/// place is a finding at each. A line of `x` or `X`, which only keeps a
/// path from being cleaned, sets nothing. A command a shell runs is not
/// read (D-20261224-1354). The units asked are every one the packages
/// ship, the system's and a person's manager's, whatever starts it or
/// none does, with every drop-in the packages ship, and a person's own of
/// `services:`; atomos's own units are not read
/// (the coordinator's ruling 1 on the review of 2026-12-27).
///
/// Verifies: REQ-PERM-279.
///
/// # Errors
///
/// [`Carries::SetAgain`] naming the first other finding -- the file, the
/// line and the place -- and [`Carries::UnreadTmpfiles`] for a file whose
/// line does not read as systemd reads it.
pub fn nothing_set_again_at_start(
    image: &Rootfs,
    places: &[Persistent],
    own: &Own,
) -> Result<Vec<SetAgain>, Carries> {
    let mut found = Vec::new();
    for file in tmpfiles::files(image) {
        lines_set_again(
            image,
            (&file.path, None),
            (&file.text, file.manager),
            places,
            &mut found,
        )?;
    }
    for (path, contents) in run_by_their_owners(image, own) {
        commands_set_again(image, (&path, contents), places, &mut found)?;
    }
    let mut said = Vec::new();
    for one in found {
        let of = one.through.as_deref().unwrap_or(&one.file);
        if RepairDebt::covering_reached(of, &one.place, one.at).is_some() {
            continue;
        }
        if own.holds(&one.file) || one.through.as_deref().is_some_and(|file| own.holds(file)) {
            // Once for each file or unit: its first finding.
            if !said.iter().any(|before: &SetAgain| before.file == one.file) {
                said.push(one);
            }
            continue;
        }
        return Err(Carries::SetAgain {
            file: one.file,
            line: one.line,
            said: one.said,
            place: one.place,
            what: one.what,
        });
    }
    Ok(said)
}

/// Each line of the `tmpfiles.d` file at `path`, of `text`, of `manager`'s,
/// that reaches one of `places`, added to `found`, once for each place it
/// reaches; said of the unit `run_by` where a unit's `systemd-tmpfiles` is
/// given it.
fn lines_set_again(
    image: &Rootfs,
    (path, run_by): (&str, Option<&str>),
    (text, manager): (&str, tmpfiles::Manager),
    places: &[Persistent],
    found: &mut Vec<SetAgain>,
) -> Result<(), Carries> {
    let lines = tmpfiles::read(text, manager).map_err(|why| Carries::UnreadTmpfiles {
        file: path.to_owned(),
        why,
    })?;
    // A line that only makes its place where it is not there, setting
    // nothing on what is (`:` on every field it says), sets nothing again:
    // its place is made once (the coordinator's ruling on tmpfilestyped,
    // 2026-12-30).
    for line in lines
        .iter()
        .filter(|line| line.kind.sets_state() && !line.made_once())
    {
        let below = line.reaches_below();
        let said = format!("{:?} on {}", line.kind, line.path.replace(UNKNOWN, "*"));
        let reached = reaching(image, &line.path, (line.kind.globs(), below), places);
        // Whether the line stands at a persistent place itself -- a
        // dataset's top -- whatever else it reaches from below.
        let at = reached.iter().any(|place| place.path == line.path);
        for place in reached {
            found.push(match run_by {
                None => SetAgain {
                    file: path.to_owned(),
                    through: None,
                    line: Some(line.number),
                    said: said.clone(),
                    place: place.path.clone(),
                    at,
                    what: place.what.clone(),
                },
                Some(unit) => SetAgain {
                    file: unit.to_owned(),
                    through: Some(path.to_owned()),
                    line: None,
                    said: format!(
                        "systemd-tmpfiles, given {path}, whose line {} is {said}",
                        line.number
                    ),
                    place: place.path.clone(),
                    at,
                    what: place.what.clone(),
                },
            });
        }
    }
    Ok(())
}

/// The packages' units' directories: the system's service manager's and a
/// person's (systemd.unit(5), the vendor's paths).
const SHIPPED_UNITS: [&str; 2] = [SHIPPED, "usr/lib/systemd/user/"];

/// The units whose commands the seventeenth rule reads, as the image keys
/// their files: a person's own of `services:` -- written for this machine,
/// with each drop-in over it -- and every unit the packages ship, in the
/// system's and the user's manager's directories of them, with every
/// drop-in the packages ship there: whatever starts it, a link, another
/// unit's `Wants=`, `Requires=`, `BindsTo=` or `Upholds=`, D-Bus, a person,
/// or nothing today. A unit that runs at no start of this image is judged
/// by what it would do, never excused (the coordinator's ruling 1 on the
/// second review, 2026-12-29). atomos's own units are not read: what a
/// module writes is its own decision, held by its tests (the coordinator's
/// ruling 1 on the review, 2026-12-27).
fn run_by_their_owners<'a>(image: &'a Rootfs, own: &Own) -> Vec<(String, &'a [u8])> {
    let mut read = Vec::new();
    for (key, entry) in image.entries() {
        let Content::File(contents) = &entry.content else {
            continue;
        };
        // A person's own, and every drop-in over it.
        if let Some(name) = key.strip_prefix(WRITTEN) {
            let unit = name
                .split_once('/')
                .map_or(name, |(directory, _)| directory.trim_end_matches(".d"));
            if own.units.iter().any(|own| own == unit) {
                read.push((key.clone(), contents.as_slice()));
            }
            continue;
        }
        // Every unit a package ships, and every drop-in: `<unit>.d/*.conf`,
        // or `<kind>.d/*.conf` over every unit of a kind.
        let shipped = SHIPPED_UNITS.iter().find_map(|root| key.strip_prefix(root));
        let read_there = shipped.is_some_and(|name| match name.split_once('/') {
            None => name.contains('.'),
            Some((directory, file)) => {
                directory
                    .rsplit_once('.')
                    .is_some_and(|(_, kind)| kind == "d")
                    && !file.contains('/')
                    && std::path::Path::new(file)
                        .extension()
                        .is_some_and(|extension| extension == "conf")
            }
        });
        if read_there {
            read.push((key.clone(), contents.as_slice()));
        }
    }
    read
}

/// The programs that change the state of the paths they are given, by
/// their file names, and whether a flag of theirs makes them reach below a
/// path: its short letters and its long name.
const STATE_CHANGERS: &[(&str, Option<(&str, &str)>)] = &[
    ("chown", Some(("R", "--recursive"))),
    ("chmod", Some(("R", "--recursive"))),
    ("chgrp", Some(("R", "--recursive"))),
    ("setfacl", Some(("R", "--recursive"))),
    ("rm", Some(("rR", "--recursive"))),
    ("install", None),
    ("mkdir", None),
];

/// The subcommands of ZFS's programs that change a dataset's or a pool's
/// state.
const ZFS_CHANGES: &[(&str, &[&str])] = &[
    (
        "zfs",
        &[
            "create",
            "destroy",
            "snapshot",
            "snap",
            "rollback",
            "clone",
            "promote",
            "rename",
            "set",
            "inherit",
            "allow",
            "unallow",
            "hold",
            "release",
            "receive",
            "recv",
            "bookmark",
            "upgrade",
            "change-key",
        ],
    ),
    (
        "zpool",
        &[
            "create",
            "destroy",
            "add",
            "remove",
            "attach",
            "detach",
            "replace",
            "split",
            "set",
            "upgrade",
            "labelclear",
            "online",
            "offline",
            "clear",
            "reguid",
        ],
    ),
];

/// Each command of the unit at `path`, of `contents`, whose program changes
/// the state of one of `places`, added to `found`: a path it is given at or
/// below one -- above one too where it reaches below --, a dataset or a
/// pool of one ZFS's programs change, and each line of a `tmpfiles.d` file
/// `systemd-tmpfiles` is given that reaches one.
fn commands_set_again(
    image: &Rootfs,
    (path, contents): (&str, &[u8]),
    places: &[Persistent],
    found: &mut Vec<SetAgain>,
) -> Result<(), Carries> {
    let file = format!("/{path}");
    let unit = unit_of(path, path);
    // A line systemd refuses is the sixth rule's to say; of a drop-in,
    // what stands before it is read, as systemd reads it.
    let (starts, _) = unit_starts(&String::from_utf8_lossy(contents), &unit, a_drop_in(path));
    for (_, commands) in starts {
        // What systemd does not read as written starts nothing this rule
        // could name; the sixth rule says what it starts.
        let Ok(commands) = commands else {
            continue;
        };
        for (command, (program, arguments)) in commands
            .iter()
            .filter(|command| !command.prefixes.contains('|'))
            .filter_map(|command| Some((command, command.words.split_first()?)))
        {
            let name = program.rsplit('/').next().unwrap_or_default();
            if name == "systemd-tmpfiles" {
                let manager = if arguments.iter().any(|word| word == "--user") {
                    tmpfiles::Manager::User
                } else {
                    tmpfiles::Manager::System
                };
                for given in arguments.iter().filter(|word| word.starts_with('/')) {
                    if let Some(text) = image.read(given).map(String::from_utf8_lossy) {
                        lines_set_again(
                            image,
                            (given, Some(&file)),
                            (&text, manager),
                            places,
                            found,
                        )?;
                    }
                }
                continue;
            }
            let said = command.words.join(" ").replace(UNKNOWN, "*");
            let mut hit = |place: &Persistent| {
                found.push(SetAgain {
                    file: file.clone(),
                    through: None,
                    line: None,
                    said: said.clone(),
                    place: place.path.clone(),
                    at: false,
                    what: place.what.clone(),
                });
            };
            if let Some((_, changes)) = ZFS_CHANGES.iter().find(|(zfs, _)| *zfs == name) {
                if arguments
                    .first()
                    .is_some_and(|sub| changes.contains(&sub.as_str()))
                {
                    for place in places.iter().filter(|place| {
                        place.dataset.as_deref().is_some_and(|dataset| {
                            arguments.iter().any(|word| zfs_names(word, dataset))
                        })
                    }) {
                        hit(place);
                    }
                }
                continue;
            }
            let Some((_, recursion)) = STATE_CHANGERS.iter().find(|(changer, _)| *changer == name)
            else {
                continue;
            };
            let below = recursion.is_some_and(|(letters, long)| {
                arguments.iter().any(|word| {
                    word == long
                        || word.strip_prefix('-').is_some_and(|flags| {
                            !flags.starts_with('-') && flags.contains(|flag| letters.contains(flag))
                        })
                })
            });
            // `--reference` names a file it reads, not one it changes,
            // whether its value is joined to it or the next word.
            let read = |at: usize| at > 0 && arguments[at - 1] == "--reference";
            let given = arguments.iter().enumerate().filter_map(|(at, word)| {
                if word.starts_with('/') {
                    (!read(at)).then_some(word.as_str())
                } else {
                    word.strip_prefix("--")
                        .and_then(|option| option.split_once('='))
                        .filter(|(option, _)| *option != "reference")
                        .map(|(_, value)| value)
                        .filter(|value| value.starts_with('/'))
                }
            });
            for place in given.flat_map(|given| reaching(image, given, (false, below), places)) {
                hit(place);
            }
        }
    }
    Ok(())
}

/// Whether the word `word` of a ZFS program's command names `dataset`: the
/// dataset, a snapshot or a bookmark of it (`@`, `#`), a dataset below it,
/// or one above it -- its pool among them -- whose property it inherits and
/// whose `-r` reaches it.
fn zfs_names(word: &str, dataset: &str) -> bool {
    let named = word.split(['@', '#']).next().unwrap_or(word);
    let below = |upper: &str, lower: &str| {
        lower
            .strip_prefix(upper)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    !named.is_empty() && (named == dataset || below(named, dataset) || below(dataset, named))
}
