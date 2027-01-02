// SPDX-License-Identifier: Apache-2.0

//! Files copied into the image at build time.
//!
//! The escape hatch for everything no module covers yet, and deliberately a
//! narrow one: a path in, a path out, and the metadata the destination needs.
//! There is no templating and no content in the file itself, because a
//! configuration that carries payload stops being readable at a glance.
//!
//! **A mode not written is Git's.** A file copied without one is `0644`, or
//! `0755` where it is executable -- the one bit of a mode Git records, as
//! the index of the checkout it lies in records it, or, for a file Git does
//! not record, its owner's bit on disk (roadmap M2.42) -- and a directory
//! `0755`. The rest of the source's mode is the umask of whoever checked the
//! project out, so an image that carried it would differ by who built it
//! (§13); a setuid or setgid bit is therefore never carried either
//! (`atomos_modulekit::sources` decides the bit, in one place), and a
//! written mode that has one is refused at its line: no file of an image
//! raises a privilege (decision 0325). A source Git does not record that its
//! owner keeps private on disk, where [`crate::inputs`] looks at it,
//! declares its mode: Git's mode never widens what a source withholds. One
//! Git records is the project's as Git records it, whatever its mode on
//! disk.
//!
//! **A source is a file of the project** (D-20261224-1424-2, Nick,
//! 2026-12-24 14:24): relative to the configuration file, no `..` in it,
//! and no link on its way leading out of the project -- never a file of the
//! build machine, so that one project is one image wherever it is built. A
//! secret file or a token is the vault's.
//!
//! ## A directory is copied only when it is asked for
//!
//! `recursive: true` copies a whole tree. It is not inferred from the source
//! being a directory: a `from` that has quietly become a directory would
//! otherwise turn one file into a thousand, and the configuration would look
//! the same before and after.
//!
//! `dot_files` then says whether names beginning with a dot come along, and it
//! has **no default**. Both answers are wrong often enough that neither can be
//! the quiet one — leaving them out drops an `.htaccess` or a `.env` without
//! saying so, taking them along ships a `.git` directory into the image. The
//! configuration has to say which it meant.

use atomos_objects::{
    GENERATOR_DIRECTORIES, KernelDirectory, PRESET_DIRECTORIES, SHUTDOWN_AND_SLEEP_DIRECTORIES,
    UNIT_DIRECTORIES, leads_into_systemd_s_directories,
};
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value};

/// One file copied into the image.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileCopy {
    /// A file of the project, by its path from the configuration file --
    /// never one of the build machine (D-20261224-1424-2).
    pub from: Spanned<String>,

    /// Absolute destination path inside the image.
    pub to: Spanned<String>,

    /// Permission bits, octal and quoted: `"0644"` (Q-337). An unquoted
    /// number is refused as it is read -- YAML reads `0644` as octal or as
    /// decimal by its version. Absent means Git's: `0644`, or `0755` for a
    /// source Git records executable -- for one it does not record, one its
    /// owner may execute; required for a source Git does not record that is
    /// private on disk ([`crate::inputs`]). A tree's directories take it as
    /// `chmod X` does.
    #[serde(default)]
    pub mode: Option<Spanned<Mode>>,

    /// Owning user, by name (C-4, Q-337). Absent means `root`, which is what
    /// the filesystem gives a file the build writes.
    #[serde(default)]
    pub owner: Option<Spanned<String>>,

    /// Owning group, by name, as `owner`. Absent means `root`.
    #[serde(default)]
    pub group: Option<Spanned<String>>,

    /// Copy a whole directory tree rather than one file.
    ///
    /// Asked for, never inferred. A source that has become a directory would
    /// otherwise silently turn one file into a thousand.
    ///
    /// Where it was written, so that a claim about the tree can point at it.
    #[serde(default)]
    pub recursive: Option<Spanned<bool>>,

    /// Whether names beginning with a dot come along, for a recursive copy.
    ///
    /// Required when `recursive` is set, and meaningless without it. There is
    /// no default because both answers are wrong often enough: leaving them
    /// out drops an `.htaccess` without saying so, taking them along ships a
    /// `.git` directory into the image.
    #[serde(default)]
    pub dot_files: Option<Spanned<bool>>,

    /// That this copy replaces a file atomos writes itself (Q-099).
    ///
    /// Every file atomos writes has one writer, and a copy over one is refused
    /// unless the configuration says, here, that it means it -- never through a
    /// switch on the command line. Only for one named file, never where the
    /// hardening lives, and never over a file another block of the
    /// configuration describes: that would be two answers in one file.
    #[serde(default)]
    pub replaces_atomos: Option<Spanned<bool>>,

    /// What the supplier of what this copy brings in says of it (decision
    /// 0281, R3; roadmap M4.105): its bill of materials and its statements
    /// on vulnerabilities, each a path resolved as `from` is, and read by
    /// its content -- CycloneDX's JSON or OpenVEX. A document that names
    /// the SHA-256 of what it describes is held to the bytes copied, and
    /// refused where it names other bytes; the advisory step matches the
    /// components a bill declares as the copy's, and says each statement
    /// beside the finding it speaks of. A supplier's program is never
    /// refused for having come by `files:` (Q11).
    #[serde(default)]
    pub security_documents: Vec<Spanned<String>>,
}

impl Described for FileCopy {
    const BLOCK: &'static Block = {
        let (
            from,
            to,
            mode,
            owner,
            group,
            recursive,
            dot_files,
            replaces_atomos,
            security_documents,
        ) = match None::<&Self> {
            Some(Self {
                from,
                to,
                mode,
                owner,
                group,
                recursive,
                dot_files,
                replaces_atomos,
                security_documents,
            }) => (
                Some(from),
                Some(to),
                Some(mode),
                Some(owner),
                Some(group),
                Some(recursive),
                Some(dot_files),
                Some(replaces_atomos),
                Some(security_documents),
            ),
            None => (None, None, None, None, None, None, None, None, None),
        };
        &Block {
            name: "FileCopy",
            help: "One file copied into the image.",
            closed: true,
            fields: &[
                Field::of(
                    from,
                    "from",
                    Kind::Fact,
                    Absence::Refused("what is copied; nothing else says it"),
                    "Source path on the build machine, relative to the configuration file.",
                ),
                Field::of(
                    to,
                    "to",
                    Kind::Fact,
                    Absence::Refused("where it goes in the image; nothing else says it"),
                    "Absolute destination path inside the image.",
                ),
                Field::of(
                    mode,
                    "mode",
                    Kind::Fact,
                    Absence::Derived(
                        "derived: Git's, 0644, or 0755 where Git records the source executable \
                            (untracked: where its owner may execute it); refused without for an \
                            untracked source private on disk",
                    ),
                    "Permission bits, octal and quoted: `\"0644\"` (Q-337). An unquoted number is \
                        refused as it is read -- YAML reads `0644` as octal or as decimal by its \
                        version. Absent means `0644`, or `0755` for a source Git records \
                        executable (untracked: one its owner may execute); required for an \
                        untracked source private on disk. A tree's directories take it as \
                        `chmod X` does.",
                ),
                Field::of(
                    owner,
                    "owner",
                    Kind::Fact,
                    Absence::Filled("root"),
                    "Owning user, by name (C-4, Q-337). Absent means `root`, which is what the \
                        filesystem gives a file the build writes.",
                ),
                Field::of(
                    group,
                    "group",
                    Kind::Fact,
                    Absence::Filled("root"),
                    "Owning group, by name, as `owner`. Absent means `root`.",
                ),
                Field::of(
                    recursive,
                    "recursive",
                    Kind::Fact,
                    Absence::Filled("false, one file"),
                    "Copy a whole directory tree rather than one file. Asked for, never inferred. \
                        A source that has become a directory would otherwise silently turn one \
                        file into a thousand. Where it was written, so that a claim about the tree \
                        can point at it.",
                ),
                Field::of(
                    dot_files,
                    "dot_files",
                    Kind::Fact,
                    Absence::Nothing(
                        "none; beside `recursive: true`, which needs it, refused without",
                    ),
                    "Whether names beginning with a dot come along, for a recursive copy. Required \
                        when `recursive` is set, and meaningless without it. There is no default \
                        because both answers are wrong often enough: leaving them out drops an \
                        `.htaccess` without saying so, taking them along ships a `.git` directory \
                        into the image.",
                ),
                Field::of(
                    replaces_atomos,
                    "replaces_atomos",
                    Kind::Opening,
                    Absence::Nothing("none: nothing atomos writes is replaced"),
                    "That this copy replaces a file atomos writes itself (Q-099). Every file \
                        atomos writes has one writer, and a copy over one is refused unless the \
                        configuration says, here, that it means it -- never through a switch on \
                        the command line. Only for one named file, never where the hardening \
                        lives, and never over a file another block of the configuration describes: \
                        that would be two answers in one file.",
                ),
                Field::of(
                    security_documents,
                    "security_documents",
                    Kind::Fact,
                    Absence::Nothing("none: no supplier's document is read for the copy"),
                    "The documents the supplier of what this copy brings in publishes of it -- \
                        its bill of materials and its statements on vulnerabilities, CycloneDX's \
                        JSON or OpenVEX --, each a path resolved as `from` is, and held to the \
                        bytes copied where it names their SHA-256.",
                ),
            ],
        }
    };
}

impl FileCopy {
    /// Whether this copy says it replaces a file atomos writes.
    #[must_use]
    pub fn replaces_atomos(&self) -> bool {
        self.replaces_atomos
            .as_ref()
            .is_some_and(|replaces| replaces.value)
    }

    /// Whether a whole tree is copied, which is only ever when it says so.
    #[must_use]
    pub fn is_recursive(&self) -> bool {
        self.recursive
            .as_ref()
            .is_some_and(|recursive| recursive.value)
    }

    /// The owner this file will have, declared or defaulted.
    #[must_use]
    pub fn owner_or_default(&self) -> &str {
        self.owner.as_ref().map_or("root", |o| &o.value)
    }

    /// The group this file will have, declared or defaulted.
    #[must_use]
    pub fn group_or_default(&self) -> &str {
        self.group.as_ref().map_or("root", |g| &g.value)
    }

    /// The declared mode as permission bits, or `None` when none was declared.
    ///
    /// Level one rejects a mode that is not octal, so a declared mode that
    /// reaches here always parses.
    #[must_use]
    pub fn declared_mode(&self) -> Option<u32> {
        self.mode
            .as_ref()
            .and_then(|m| parse_mode(m.value.written()))
    }
}

/// A file's mode as the file writes it, a copy's and a test's file's: text,
/// which a quoted mode is and a symbolic one too, never a number YAML made of
/// an unquoted one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mode(String);

impl Mode {
    /// The mode as the file writes it: `0644`.
    #[must_use]
    pub fn written(&self) -> &str {
        &self.0
    }
}

impl Shaped for Mode {
    const SHAPE: Shape = Shape::Value(Value::Text);
}

impl<'de> Deserialize<'de> for Mode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// What a mode is read from.
        struct Written;

        impl serde::de::Visitor<'_> for Written {
            type Value = Mode;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a mode, octal and quoted: \"0644\"")
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Mode, E> {
                Ok(Mode(text.to_owned()))
            }

            fn visit_u64<E: serde::de::Error>(self, number: u64) -> Result<Mode, E> {
                Err(E::custom(format!(
                    "a mode written as the unquoted number {number}, which is decimal where a \
                     mode is octal: write it quoted, as octal -- \"0644\""
                )))
            }

            fn visit_u128<E: serde::de::Error>(self, number: u128) -> Result<Mode, E> {
                Err(E::custom(format!(
                    "a mode written as the unquoted number {number}, past every mode: write it \
                     quoted, as octal -- \"0644\""
                )))
            }

            fn visit_i128<E: serde::de::Error>(self, number: i128) -> Result<Mode, E> {
                Err(E::custom(format!(
                    "a mode written as the unquoted number {number}, past every mode: write it \
                     quoted, as octal -- \"0644\""
                )))
            }

            fn visit_f64<E: serde::de::Error>(self, number: f64) -> Result<Mode, E> {
                Err(E::custom(format!(
                    "a mode written as the unquoted number {number}, with a fraction no mode \
                     has: write it quoted, as octal -- \"0644\""
                )))
            }

            fn visit_i64<E: serde::de::Error>(self, number: i64) -> Result<Mode, E> {
                Err(E::custom(format!(
                    "a mode written as the unquoted number {number}: write it quoted, as octal \
                     -- \"0644\""
                )))
            }
        }

        deserializer.deserialize_any(Written)
    }
}

/// Permission bits from octal notation, three or four digits: `0644`,
/// `644`, `1777`.
///
/// A symbolic mode (`rw-r--r--`, `u+x`) is not read: one spelling for one
/// thing (Q-337), and a relative one needs a starting value, which here
/// would be whatever the source file happens to have.
#[must_use]
pub fn parse_mode(value: &str) -> Option<u32> {
    if (3..=4).contains(&value.len()) && value.chars().all(|c| ('0'..='7').contains(&c)) {
        return u32::from_str_radix(value, 8).ok();
    }
    None
}

/// Check every declared copy.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, files: &[FileCopy]) -> Result<(), Error> {
    for file in files {
        validate_source(path, &file.from, "files.from")?;
        validate_destination(path, &file.to, "files.to", !file.is_recursive())?;
        validate_recursion(path, file)?;
        if let Some(replaces) = file
            .replaces_atomos
            .as_ref()
            .filter(|_| file.is_recursive())
        {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(replaces),
                field: "files.replaces_atomos".to_owned(),
                problem: "a tree that replaces what atomos writes".to_owned(),
                expected: "one named file".to_owned(),
                found: "`recursive: true`".to_owned(),
                remedy: "a file atomos writes is replaced only where the configuration names it: \
                         a tree would replace however many of them it happens to hold, out of \
                         sight. Copy that one file on its own, with `replaces_atomos`"
                    .to_owned(),
            }
            .at());
        }
        validate_stated_mode(path, file.mode.as_ref(), "files.mode")?;
        for (field, value) in [("files.owner", &file.owner), ("files.group", &file.group)] {
            if let Some(value) = value {
                validate_account(path, value, field)?;
            }
        }
        validate_documents(path, &file.security_documents, "files.security_documents")?;
    }
    Ok(())
}

/// A subject's security documents, written in `field` -- a copy's or a
/// workload's: each a source as `from` is, and each named
/// once -- a document named twice would say the same twice, however its
/// path is written: `./a.json`, `a.json` and `.//a.json` are one file.
pub(super) fn validate_documents(
    path: &str,
    documents: &[Spanned<String>],
    field: &str,
) -> Result<(), Error> {
    /// The file a path names, as it resolves: its components, `.` and
    /// empty ones passed over (`..` is refused before).
    fn place(named: &str) -> std::path::PathBuf {
        std::path::Path::new(named)
            .components()
            .filter(|part| !matches!(part, std::path::Component::CurDir))
            .collect()
    }
    for (number, document) in documents.iter().enumerate() {
        validate_source(path, document, field)?;
        if let Some(first) = documents[..number]
            .iter()
            .find(|earlier| place(&earlier.value) == place(&document.value))
        {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(document),
                field: field.to_owned(),
                problem: "a document named twice".to_owned(),
                expected: "each document of the copy once".to_owned(),
                found: format!(
                    "{:?}, named at line {} already",
                    document.value,
                    first.defined.line()
                ),
                remedy: "take out the second: one document says what it says once".to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// Where a copy goes -- a copy's `to`, and a test's file's (roadmap M3.151),
/// each its block's `field`: an absolute path, out of the hardening -- and,
/// for `a_file` rather than a tree, nowhere above systemd's directories --
/// and no file of SSH keys in a home.
///
/// # Errors
///
/// The [`Error::Invalid`] of the first rule it breaks.
pub(super) fn validate_destination(
    path: &str,
    to: &Spanned<String>,
    field: &str,
    a_file: bool,
) -> Result<(), Error> {
    super::validate_absolute_path(path, to, field)?;
    let landing = if a_file {
        where_no_file_lands(&to.value)
    } else {
        where_the_hardening_lives(&to.value)
    };
    if let Some(place) = landing {
        return Err(out_of_the_hardening(
            path,
            at(to),
            field,
            format!("{:?}", to.value),
            place,
        ));
    }
    if a_key_file_in_a_home(&to.value) {
        return Err(grants_nothing(
            path,
            at(to),
            field,
            format!("{:?}", to.value),
        ));
    }
    Ok(())
}

/// A copy's mode where it writes one -- a copy's and a test's file's
/// alike, `field` the block's `mode`.
///
/// # Errors
///
/// The [`Error::Invalid`] of a mode that is none.
pub(super) fn validate_stated_mode(
    path: &str,
    mode: Option<&Spanned<Mode>>,
    field: &str,
) -> Result<(), Error> {
    mode.map_or(Ok(()), |mode| validate_mode(path, mode, field))
}

/// A place the hardening lives: a directory a program reads every file of, in
/// name order, and decides by -- or the one file that says what it reads.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HardeningPlace {
    /// The place, as a refusal names it.
    pub(crate) place: &'static str,
    /// What reads it, and how that turns a copy into a switch.
    pub(crate) read_by: &'static str,
    /// What a configuration writes instead.
    pub(crate) instead: Instead,
}

/// What a configuration writes instead of a copy into a place the
/// hardening lives.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Instead {
    /// Nothing yet: what a machine legitimately needs there becomes a field
    /// of the module that owns the place.
    Unwritten,
    /// The field that says what is wanted there.
    Field(&'static str),
    /// What is written instead, said whole: a field and how it is used.
    Said(&'static str),
}

/// Every directory `systemd-tmpfiles` reads the system's files from, in
/// the order a file of one name is taken (`tmpfiles.d(5)`, "Configuration
/// Directories and Precedence"): a file in an earlier one masks the file of
/// the same name in every later one.
///
/// What the build's system-file writer refuses to everything but the one
/// writer of `tmpfiles.d` lines, and what the image's audit reads.
pub const TMPFILES_DIRECTORIES: &[&str] = &[
    "/etc/tmpfiles.d",
    "/run/tmpfiles.d",
    "/usr/local/lib/tmpfiles.d",
    "/usr/lib/tmpfiles.d",
];

/// Every directory of an image a person's `systemd-tmpfiles --user` reads
/// their files from (the user manager's `systemd-tmpfiles-setup.service`;
/// `user_config_paths`, `sd_path_lookup_strv`): `$XDG_CONFIG_DIRS`' where
/// it is set, then `/etc`'s, then `$XDG_DATA_DIRS`', in the order a file of
/// one name is taken. Those in the person's home and runtime directory come
/// first, and are none of the image's.
///
/// What the build's system-file writer refuses, as
/// [`TMPFILES_DIRECTORIES`], and what the image's audit reads.
pub const USER_TMPFILES_DIRECTORIES: &[&str] = &[
    "/etc/xdg/user-tmpfiles.d",
    "/etc/user-tmpfiles.d",
    "/usr/local/share/user-tmpfiles.d",
    "/usr/share/user-tmpfiles.d",
];

/// The directories, as a path is under them.
const HARDENING_DIRECTORIES: &[(&[&str], HardeningPlace)] = &[
    (
        &["/etc/ssh/sshd_config.d"],
        HardeningPlace {
            place: "/etc/ssh/sshd_config.d",
            read_by: "sshd takes the first value it reads for a setting, and atomos's \
                      sshd_config includes this directory before its own, so a file here \
                      undoes it",
            instead: Instead::Field("ssh"),
        },
    ),
    (
        // udev's search path, `/run` aside, which no image carries: a rule
        // read after atomos's can grant a graphics card to the person in
        // front again (decision 0293, rule 1).
        &[
            "/etc/udev/rules.d",
            "/usr/local/lib/udev/rules.d",
            "/usr/lib/udev/rules.d",
            "/lib/udev/rules.d",
        ],
        HardeningPlace {
            place: "a directory udev reads rules from",
            read_by: "udev reads every file there in name order, so a rule after atomos's \
                      grants a graphics card to the person in front again",
            instead: Instead::Unwritten,
        },
    ),
    (
        UNIT_DIRECTORIES,
        HardeningPlace {
            place: "a directory systemd reads units from",
            read_by: "systemd starts what it finds there, so a unit is a service without the \
                      baseline and a drop-in can lift the baseline from one that had it",
            instead: Instead::Unwritten,
        },
    ),
    (
        GENERATOR_DIRECTORIES,
        HardeningPlace {
            place: "a directory systemd runs generators from",
            read_by: "systemd runs every program there at boot, as root and before any unit, \
                      and what it writes is a unit without the baseline",
            instead: Instead::Unwritten,
        },
    ),
    (
        PRESET_DIRECTORIES,
        HardeningPlace {
            place: "a directory systemd reads presets from",
            read_by: "`systemctl preset` -- a package's script, a machine's first boot -- \
                      enables what an `enable` line there names, so it starts a unit no build \
                      wrote with the baseline",
            instead: Instead::Said(
                "A service runs where the configuration declares it: say what is wanted with \
                 `services` instead, whose unit atomos writes with the baseline and enables",
            ),
        },
    ),
    (
        SHUTDOWN_AND_SLEEP_DIRECTORIES,
        HardeningPlace {
            place: "a directory systemd runs programs from at shutdown or around sleep",
            read_by: "systemd runs every program there as root, outside every unit and so \
                      without the baseline",
            instead: Instead::Said(
                "What runs at shutdown or around sleep is a unit's: a unit whose `ExecStop=` \
                 runs it as the unit stops -- at shutdown, or before sleep for a unit bound to \
                 `sleep.target` -- written by the unit builder with the baseline. atomos has no \
                 field for one of a configuration's own yet: what a machine needs there \
                 becomes a field of the module that owns it",
            ),
        },
    ),
];

/// The directories the kernel is set by at boot, each with the files a
/// package links into it, as the image's tree holds them to the kernel's
/// realisers ([`KernelDirectory::holding`], the tree's own answer).
fn the_kernel_s(directory: KernelDirectory) -> &'static HardeningPlace {
    match directory {
        KernelDirectory::Sysctl => &SYSCTL_D,
        KernelDirectory::ModulesLoad => &MODULES_LOAD_D,
        KernelDirectory::Modprobe => &MODPROBE_D,
    }
}

/// `sysctl.d`, wherever sysctl searches it, and `/etc/sysctl.conf`.
const SYSCTL_D: HardeningPlace = HardeningPlace {
    place: "a sysctl.d directory, or /etc/sysctl.conf, which is linked into one",
    read_by: "sysctl takes the last value it reads, so a file that sorts after atomos's undoes \
              it; what is there is written by the kernel's realisers alone, each line a \
              setting a module declares",
    instead: Instead::Unwritten,
};

/// `modules-load.d`, wherever systemd-modules-load searches it, and
/// `/etc/modules`.
const MODULES_LOAD_D: HardeningPlace = HardeningPlace {
    place: "a modules-load.d directory, or /etc/modules, which is linked into one",
    read_by: "systemd-modules-load loads every module a file there names at boot, one the \
              image leaves unloaded too; what is there is written by the kernel's realisers \
              alone, each name there a module atomos declares it loads",
    instead: Instead::Field("hardware"),
};

/// `modprobe.d`, wherever modprobe searches it.
const MODPROBE_D: HardeningPlace = HardeningPlace {
    place: "a modprobe.d directory",
    read_by: "modprobe reads every file there, and runs an `install` line's command through a \
              shell for the module it names; what is there is written by the kernel's \
              realisers alone, each line a module's setting a module declares",
    instead: Instead::Field("hardware"),
};

/// Above systemd's directories, or the kernel's: `/usr/lib/systemd`,
/// `/etc/systemd`, `/lib` ([`leads_into_systemd_s_directories`],
/// [`KernelDirectory::decides`]). A file or a link a copy puts there -- not
/// a directory -- decides where systemd or the kernel reads from below it.
const ABOVE_SYSTEMD_S_DIRECTORIES: HardeningPlace = HardeningPlace {
    place: "a place above a directory systemd reads units, presets or programs from, or one \
            the kernel is set by",
    read_by: "a file or a link there decides what systemd or the kernel finds below it, so it \
              is one of those directories as much as what is in them",
    instead: Instead::Said(
        "Copy the file somewhere of its own, below a directory that is no ancestor of \
         systemd's",
    ),
};

/// The files that say what is read: one that replaced them could leave out the
/// directory the hardening is in.
const HARDENING_FILES: &[(&str, HardeningPlace)] = &[
    (
        "/etc/ssh/sshd_config",
        HardeningPlace {
            place: "/etc/ssh/sshd_config",
            read_by: "sshd reads it, and it is where atomos writes the hardening, whole",
            instead: Instead::Field("ssh"),
        },
    ),
    (
        "/etc/udisks2/mount_options.conf",
        HardeningPlace {
            place: "/etc/udisks2/mount_options.conf",
            read_by: "udisks reads it at every mount, and a list there lets a person mount UDF \
                      read and written, which Q-636 rules out",
            instead: Instead::Unwritten,
        },
    ),
    ("/etc/passwd", ACCOUNTS),
    ("/etc/group", ACCOUNTS),
    ("/etc/shadow", ACCOUNTS),
    ("/etc/gshadow", ACCOUNTS),
    ("/etc/ssl/openssl.cnf", OPENSSL),
    ("/usr/lib/ssl/openssl.cnf", OPENSSL),
];

/// The machine's OpenSSL configuration, and Debian's link to it where its
/// libssl reads it: the one policy every program on the machine starts its
/// TLS from, written from the cryptography standard (its section 3.5,
/// roadmap M4.25) -- a copy there would decide what TLS the machine speaks.
const OPENSSL: HardeningPlace = HardeningPlace {
    place: "the machine's OpenSSL configuration",
    read_by: "every program that speaks TLS through OpenSSL starts each connection from it, so \
              a copy decides which versions, suites and groups the whole machine speaks",
    instead: Instead::Unwritten,
};

/// The account database, which atomos puts together from the root, the
/// packages and `users`: a copy of one of its files could give an account a
/// password, root a way in, or a stranger root's id -- everything `users`
/// holds back (§12).
const ACCOUNTS: HardeningPlace = HardeningPlace {
    place: "the account database",
    read_by: "every login and every program that asks who somebody is reads it, so a copy \
              decides who can log in and as whom",
    instead: Instead::Field("users"),
};

/// systemd's own daemons read a `*.conf.d` directory beside their configuration
/// the same way: every file, in name order.
const SYSTEMD_CONF_D: HardeningPlace = HardeningPlace {
    place: "a .conf.d directory of systemd's",
    read_by: "systemd and its daemons read every file there in name order, and the last \
              word wins",
    instead: Instead::Unwritten,
};

/// Where in the image the hardening lives, if `path` is one of those places or
/// under one (Q-099).
///
/// §12: the hardening has no switch, and a copy into one of these places is a
/// switch with more steps -- a file read in name order ahead of, or after,
/// atomos's own. Refused for every copy; what a machine legitimately needs
/// there becomes a field of the module that owns the place (§11b).
#[must_use]
pub(crate) fn where_the_hardening_lives(path: &str) -> Option<&'static HardeningPlace> {
    let path = path.trim_end_matches('/');
    let under = |directory: &str| {
        path == directory
            || path
                .strip_prefix(directory)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    if let Some((_, place)) = HARDENING_DIRECTORIES
        .iter()
        .find(|(directories, _)| directories.iter().any(|directory| under(directory)))
    {
        return Some(place);
    }
    if let Some((_, place)) = HARDENING_FILES.iter().find(|(file, _)| path == *file) {
        return Some(place);
    }
    if let Some(directory) = KernelDirectory::holding(path) {
        return Some(the_kernel_s(directory));
    }
    let systemd = ["/etc/systemd/", "/usr/lib/systemd/", "/lib/systemd/"]
        .iter()
        .find_map(|prefix| path.strip_prefix(prefix))?;
    systemd
        .split('/')
        .any(|part| part.ends_with(".conf.d"))
        .then_some(&SYSTEMD_CONF_D)
}

/// [`where_the_hardening_lives`], for a file or a link a copy puts at
/// `path` rather than a directory: above systemd's directories or the
/// kernel's too ([`ABOVE_SYSTEMD_S_DIRECTORIES`]), where a directory is no
/// harm and the tree a copy brings lands in it -- the answer the image's
/// tree gives a writer there, asked when the configuration is read.
#[must_use]
pub(crate) fn where_no_file_lands(path: &str) -> Option<&'static HardeningPlace> {
    where_the_hardening_lives(path).or_else(|| {
        let path = path.trim_end_matches('/');
        (leads_into_systemd_s_directories(path) || KernelDirectory::decides(path))
            .then_some(&ABOVE_SYSTEMD_S_DIRECTORIES)
    })
}

/// The refusal for a copy that would land where the hardening lives.
pub(crate) fn out_of_the_hardening(
    path: &str,
    location: crate::error::Location,
    field: &str,
    found: String,
    place: &HardeningPlace,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: format!("a copy into {}, where the hardening lives", place.place),
        expected: "a place outside the hardening".to_owned(),
        found,
        remedy: format!(
            "{}. The hardening has no switch, and a copy there would be one (§12). {}",
            place.read_by,
            match place.instead {
                Instead::Unwritten => "atomos has no field for what is wanted there yet: what a \
                                       machine legitimately needs in one of these places \
                                       becomes a field of the module that owns it"
                    .to_owned(),
                Instead::Field(field) => format!("Say what is wanted with `{field}` instead"),
                Instead::Said(said) => said.to_owned(),
            }
        ),
    }
    .at()
}

/// Whether `path` is a file of SSH keys in a home -- `~/.ssh/authorized_keys`
/// or one beside it named so, `authorized_keys2` -- which `sshd` reads no
/// more: every account's keys are root's file for it under
/// `/etc/atomos/ssh`, written from `ssh.users` ([decision 0229]).
///
/// [decision 0229]: ../../../../docs/decisions/0229-ssh-keys-are-declared-and-outside-the-home.md
#[must_use]
pub(crate) fn a_key_file_in_a_home(path: &str) -> bool {
    path.rsplit_once('/').is_some_and(|(directory, name)| {
        directory.ends_with("/.ssh") && name.starts_with("authorized_keys")
    })
}

/// The refusal for a copy to a file of keys in a home, which would look like
/// access and grant none.
pub(crate) fn grants_nothing(
    path: &str,
    location: crate::error::Location,
    field: &str,
    found: String,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: "a copy to a file of SSH keys in a home, which grants nothing".to_owned(),
        expected: "the key declared in `ssh.users`".to_owned(),
        found,
        remedy: "sshd reads every account's keys from root's file for it, \
                 /etc/atomos/ssh/<account>, which the build writes from `ssh.users` -- the \
                 account as `user`, its keys under `keys` -- and reads no key in a home \
                 (decision 0229): declare the key there instead"
            .to_owned(),
    }
    .at()
}

/// A source is a file of the project, by its path from the configuration
/// file (D-20261224-1424-2, Nick, 2026-12-24 14:24: a configuration takes
/// no file from the build machine): relative, and no `..` in it. An
/// absolute path, and one that climbs out, would make the image depend on
/// the machine it is built on -- the same project another image on another
/// administrator's computer -- and a secret read that way would pass by the
/// vault's rules. Where links lead out of the project is judged where they
/// lead, by the input check ([`crate::inputs`]).
pub(super) fn validate_source(
    path: &str,
    from: &Spanned<String>,
    field: &str,
) -> Result<(), Error> {
    let value = &from.value;
    let problem = if value.is_empty() {
        "no source path"
    } else if value.starts_with('/') {
        "a source on the build machine, outside the project"
    } else if value.split('/').any(|part| part == "..") {
        "the source climbs out of the configuration's directory"
    } else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(from),
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: "a file of the project, by its path from the configuration file, with no .. \
                   in it: ./motd"
            .to_owned(),
        found: format!("{value:?}"),
        remedy: INSIDE_THE_PROJECT.to_owned(),
    }
    .at())
}

/// Where a source belongs, said by every refusal of one outside the
/// project: the absolute path and the `..` refused here, and the relative
/// path whose links lead out, refused by [`crate::inputs`], because they
/// are one case (D-20261224-1424-2).
pub(crate) const INSIDE_THE_PROJECT: &str = "a configuration takes no file from the build \
     machine, so that one project is one image on every computer it is built on: put the file \
     into the project, beside the configuration, and name it from there, every link on its way \
     relative and inside the project. A secret file or a token is no file of the project: it \
     belongs in the vault (Nick, 2026-12-24) -- given to a service as a credential today; a \
     `files` entry whose source is the vault, laid at its path in memory as the machine starts, \
     comes next";

/// `recursive` and `dot_files` are one decision written in two fields, so
/// neither may be there without the other.
fn validate_recursion(path: &str, file: &FileCopy) -> Result<(), Error> {
    match (file.is_recursive(), &file.dot_files) {
        (true, None) => Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(&file.from),
            field: "files.dot_files".to_owned(),
            problem: "a recursive copy that does not say whether dot files come along".to_owned(),
            expected: "`dot_files: true` or `dot_files: false`".to_owned(),
            found: "neither".to_owned(),
            remedy: "there is no default because both answers are wrong often enough: \
                     leaving them out drops an .htaccess without saying so, taking them \
                     along ships a .git directory into the image"
                .to_owned(),
        }
        .at()),
        (false, Some(dot_files)) => Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(dot_files),
            field: "files.dot_files".to_owned(),
            problem: "dot files answered for a copy that is not recursive".to_owned(),
            expected: "`recursive: true` as well, or the field removed".to_owned(),
            found: format!("dot_files: {}", dot_files.value),
            remedy: "one file is one file; there is nothing for this to decide".to_owned(),
        }
        .at()),
        _ => Ok(()),
    }
}

fn validate_mode(path: &str, mode: &Spanned<Mode>, field: &str) -> Result<(), Error> {
    let value = mode.value.written();
    match parse_mode(value) {
        Some(bits) if bits & SET_ID != 0 => return Err(raises_a_privilege(path, mode, field)),
        Some(_) => return Ok(()),
        None => {}
    }
    // `-` cannot be the signal on its own: it is also how symbolic notation
    // spells an absent permission. A relative mode either uses `+` or `=`,
    // or names a class -- `u`, `g`, `o`, `a` -- before its `-`.
    let relative = value.contains('+')
        || value.contains('=')
        || value.split_once('-').is_some_and(|(classes, _)| {
            !classes.is_empty() && classes.chars().all(|c| matches!(c, 'u' | 'g' | 'o' | 'a'))
        });
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(mode),
        field: field.to_owned(),
        problem: if relative {
            "a relative mode".to_owned()
        } else {
            "not a mode".to_owned()
        },
        expected: "octal, quoted: \"0644\"".to_owned(),
        found: format!("{value:?}"),
        remedy: if relative {
            "a relative mode needs a starting value, and here that would be whatever the \
             source file happens to have -- write the bits you want"
                .to_owned()
        } else {
            "write the bits as three or four octal digits, quoted: \"0644\" is rw-r--r--".to_owned()
        },
    }
    .at())
}

/// The bits of a mode that raise a privilege: set-user-ID and set-group-ID,
/// which no file of an image carries (decision 0325). The one spelling of
/// them: the configuration refuses a mode with either, and the build lays no
/// file with them.
pub const SET_ID: u32 = 0o6000;

/// The refusal of a mode that makes a file set-user-ID or set-group-ID: no
/// file of an image raises a privilege (decision 0325).
fn raises_a_privilege(path: &str, mode: &Spanned<Mode>, field: &str) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location: at(mode),
        field: field.to_owned(),
        problem: "a mode that makes the file set-user-ID or set-group-ID".to_owned(),
        expected: "a mode without the bits 4000 and 2000: \"0755\", \"0644\"".to_owned(),
        found: format!("{:?}", mode.value.written()),
        remedy: "no file of an atomos image raises the privilege of whoever runs it (decision \
                 0325): a program that needs more than its caller runs as a service, by its \
                 unit, and an administrator becomes root through `run0`"
            .to_owned(),
    }
    .at()
}

/// A login or group name, and never a numeric id (C-4, Q-337): an id is
/// whatever the image says it is, and the configuration cannot know. A
/// *name* can be cross-checked, and is -- in [`crate::coherence`].
pub(super) fn validate_account(
    path: &str,
    value: &Spanned<String>,
    field: &str,
) -> Result<(), Error> {
    let text = &value.value;

    if !text.is_empty() && text.chars().all(|c| c.is_ascii_digit()) {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(value),
            field: field.to_owned(),
            problem: "an account by its numeric id".to_owned(),
            expected: "a login or group name".to_owned(),
            found: format!("{text:?}"),
            remedy: "write the account's name: a name is checked against the accounts the image \
                     has, and an id is nothing atomos can check (C-4, Q-337)"
                .to_owned(),
        }
        .at());
    }

    let mut chars = text.chars();
    let ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && text.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'));
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(value),
        field: field.to_owned(),
        problem: "not an account's name".to_owned(),
        expected: "a login or group name".to_owned(),
        found: format!("{text:?}"),
        remedy: "a name is checked against the accounts this image creates".to_owned(),
    }
    .at())
}
