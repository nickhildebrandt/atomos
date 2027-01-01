// SPDX-License-Identifier: Apache-2.0

//! The reader of `tmpfiles.d(5)`: a file's lines as `systemd-tmpfiles`
//! reads them (systemd v263, `src/tmpfiles/tmpfiles.c` `parse_line`), each
//! a typed [`Line`] -- its type and modifiers, its path once its
//! specifiers are resolved, its mode, user, group, age and argument -- or
//! the refusal of the line systemd refuses, at its number.
//!
//! The image's audit reads every such file of a finished image with it
//! ([`crate::audit`]): where a line stands decides whether it sets state
//! again at every start ([`reach`]). It reads what any package, recipe or
//! person wrote, so it is a parser of foreign input, fuzzed
//! (`fuzz/targets/read_tmpfiles.rs`), bounded by the file it is given and
//! never panicking. The one writer of these files, which writes the lines
//! atomos itself needs and nothing on a persistent place, is
//! `atomos_modules::tmpfiles`; its lines are read back by this reader in
//! its tests.
//!
//! What systemd decides on the running machine -- the machine's ID, the
//! boot's, its host name -- is a [`UNKNOWN`] in a path, which matches any
//! run of a component's characters but `/` ([`reach`]). What it reads of
//! an argument beyond whether there is one -- an ACL's entries, a device's
//! numbers but their form, a file's contents -- is not this reader's
//! concern: where a line stands is decided by its type and its path.

pub mod reach;
pub mod set_again;

use atomos_modulekit::rootfs::{Content, LastComponent, Rootfs};
use atomos_unit_file::command::word as unit_word;
use atomos_unit_file::{BLANKS, lines as read_lines};

/// A value only the machine knows, where a path holds it: the character
/// NUL, which no path holds, matched as `*` matches ([`reach`]).
pub const UNKNOWN: char = atomos_unit_file::specifier::UNKNOWN;

/// Whose `systemd-tmpfiles` reads a file: the system's, at every start, or
/// a person's (`--user`), at every start of their manager. Its specifiers
/// say a person's directories where it is theirs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    /// The system's.
    System,
    /// A person's.
    User,
}

/// A `tmpfiles.d` file `systemd-tmpfiles` reads in an image: where it is,
/// absolute, whose it is, and what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read<'a> {
    /// Its path, absolute.
    pub path: String,
    /// Whose `systemd-tmpfiles` reads it.
    pub manager: Manager,
    /// Its text.
    pub text: std::borrow::Cow<'a, str>,
}

/// Every file of `image` `systemd-tmpfiles` reads at a start, the system's
/// and a person's, as it takes them (`tmpfiles.d(5)`, "Configuration
/// Directories and Precedence"; `conf_files_list_with_replacement`): each
/// `*.conf` of [`atomos_config::schema::TMPFILES_DIRECTORIES`], and of
/// [`atomos_config::schema::USER_TMPFILES_DIRECTORIES`], whose name is not
/// hidden, the first of a name masking every later one of its manager's. A link that leads
/// to `/dev/null` masks the name and is read as nothing; any other link, or
/// another name for a file, is read as the file it leads to; one that
/// leads to no file is passed over, and leaves the name to a later one.
///
/// The image's `/run/tmpfiles.d` is none of them: `/run` is a filesystem in
/// memory mounted over it before `systemd-tmpfiles` runs, and what is there
/// on the running machine is written there by what runs.
#[must_use]
pub fn files(image: &Rootfs) -> Vec<Read<'_>> {
    let mut read = files_of(image, Manager::System);
    read.extend(files_of(image, Manager::User));
    read
}

/// The files of `image` the `manager`'s `systemd-tmpfiles` reads.
fn files_of(image: &Rootfs, manager: Manager) -> Vec<Read<'_>> {
    let directories = match manager {
        Manager::System => atomos_config::schema::TMPFILES_DIRECTORIES,
        Manager::User => atomos_config::schema::USER_TMPFILES_DIRECTORIES,
    };
    let mut taken = std::collections::BTreeMap::new();
    for directory in directories
        .iter()
        .filter(|directory| !directory.starts_with("/run/"))
    {
        let key = directory.trim_start_matches('/');
        for (path, entry) in image.under(key) {
            let Some(name) = path
                .strip_prefix(key)
                .and_then(|name| name.strip_prefix('/'))
                .filter(|name| {
                    !name.contains('/')
                        && !name.starts_with('.')
                        && std::path::Path::new(name)
                            .extension()
                            .is_some_and(|extension| extension == "conf")
                })
            else {
                continue;
            };
            if taken.contains_key(name) {
                continue;
            }
            let text = match &entry.content {
                Content::File(contents) => Some(String::from_utf8_lossy(contents)),
                // A mask, whether or not the image has a /dev: systemd
                // chases the link without needing what it leads to there.
                Content::Symlink(target) if masks(image, key, target) => None,
                Content::Symlink(_) | Content::HardLink(_) => {
                    let Ok(resolved) = image.resolve(&format!("/{path}"), LastComponent::Follow)
                    else {
                        continue;
                    };
                    // A link that leads to `/dev/null` is a mask, above.
                    let file = resolved.file.as_deref().unwrap_or(&resolved.key);
                    let Some(contents) = image.read(&format!("/{file}")) else {
                        continue;
                    };
                    Some(String::from_utf8_lossy(contents))
                }
                Content::Directory => continue,
            };
            taken.insert(
                name.to_owned(),
                text.map(|text| Read {
                    path: format!("/{path}"),
                    manager,
                    text,
                }),
            );
        }
    }
    taken.into_values().flatten().collect()
}

/// Whether a link in the directory `key` to `target` leads to `/dev/null`,
/// which masks its name: systemd chases it without needing what it leads
/// to, so an image without a `/dev` masks the same way.
fn masks(image: &Rootfs, key: &str, target: &str) -> bool {
    let target = if target.starts_with('/') {
        target.to_owned()
    } else {
        format!("/{key}/{target}")
    };
    reach::canonical(image, &target, false, LastComponent::Follow) == "/dev/null"
}

/// What a line does, by its type character (`tmpfiles.d(5)`, "Type"), named
/// as systemd names it (`ItemType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// `f`: create a file where none is.
    CreateFile,
    /// `F`: create or truncate a file (deprecated for `f+`).
    TruncateFile,
    /// `w`: write the argument to a file that is there.
    WriteFile,
    /// `d`: create a directory where none is.
    CreateDirectory,
    /// `D`: create a directory, its contents removed with `--remove`.
    TruncateDirectory,
    /// `e`: adjust a directory that is there, its contents cleaned by age.
    EmptyDirectory,
    /// `v`: create a subvolume, or a directory.
    CreateSubvolume,
    /// `q`: create a subvolume in its parent's quota group.
    CreateSubvolumeInheritQuota,
    /// `Q`: create a subvolume with a quota group of its own.
    CreateSubvolumeNewQuota,
    /// `p`: create a named pipe.
    CreateNamedPipe,
    /// `L`: create a symbolic link.
    CreateSymbolicLink,
    /// `c`: create a character device node.
    CreateCharacterDevice,
    /// `b`: create a block device node.
    CreateBlockDevice,
    /// `C`: copy a file or a tree where none is.
    CopyFiles,
    /// `x`: leave a path out of cleaning and removing.
    IgnorePath,
    /// `X`: leave a path out, its contents not.
    IgnoreDirectoryPath,
    /// `r`: remove a file or an empty directory.
    RemovePath,
    /// `R`: remove a path and everything below it.
    RecursiveRemovePath,
    /// `z`: set a path's mode, owner and label.
    RelabelPath,
    /// `Z`: set them on a path and everything below it.
    RecursiveRelabelPath,
    /// `m`: as `z` (legacy).
    AdjustMode,
    /// `t`: set extended attributes.
    SetExtendedAttribute,
    /// `T`: set them recursively.
    RecursiveSetExtendedAttribute,
    /// `a`: set POSIX access control lists.
    SetAccessControlList,
    /// `A`: set them recursively.
    RecursiveSetAccessControlList,
    /// `k`: set file capabilities.
    SetFileCapabilities,
    /// `K`: set them recursively.
    RecursiveSetFileCapabilities,
    /// `h`: set file attributes (`chattr(1)`).
    SetFileAttribute,
    /// `H`: set them recursively.
    RecursiveSetFileAttribute,
}

impl Kind {
    /// The kind of the type character `character`, as `parse_line` knows
    /// it; none for any other.
    #[must_use]
    pub const fn of(character: char) -> Option<Self> {
        Some(match character {
            'f' => Self::CreateFile,
            'F' => Self::TruncateFile,
            'w' => Self::WriteFile,
            'd' => Self::CreateDirectory,
            'D' => Self::TruncateDirectory,
            'e' => Self::EmptyDirectory,
            'v' => Self::CreateSubvolume,
            'q' => Self::CreateSubvolumeInheritQuota,
            'Q' => Self::CreateSubvolumeNewQuota,
            'p' => Self::CreateNamedPipe,
            'L' => Self::CreateSymbolicLink,
            'c' => Self::CreateCharacterDevice,
            'b' => Self::CreateBlockDevice,
            'C' => Self::CopyFiles,
            'x' => Self::IgnorePath,
            'X' => Self::IgnoreDirectoryPath,
            'r' => Self::RemovePath,
            'R' => Self::RecursiveRemovePath,
            'z' => Self::RelabelPath,
            'Z' => Self::RecursiveRelabelPath,
            'm' => Self::AdjustMode,
            't' => Self::SetExtendedAttribute,
            'T' => Self::RecursiveSetExtendedAttribute,
            'a' => Self::SetAccessControlList,
            'A' => Self::RecursiveSetAccessControlList,
            'k' => Self::SetFileCapabilities,
            'K' => Self::RecursiveSetFileCapabilities,
            'h' => Self::SetFileAttribute,
            'H' => Self::RecursiveSetFileAttribute,
            _ => return None,
        })
    }

    /// Whether its path is a pattern of `fnmatch(3)`, matched against what
    /// is there (`needs_glob`); every other kind's path names one path.
    #[must_use]
    pub const fn globs(self) -> bool {
        matches!(
            self,
            Self::WriteFile
                | Self::EmptyDirectory
                | Self::SetExtendedAttribute
                | Self::RecursiveSetExtendedAttribute
                | Self::SetAccessControlList
                | Self::RecursiveSetAccessControlList
                | Self::SetFileCapabilities
                | Self::RecursiveSetFileCapabilities
                | Self::SetFileAttribute
                | Self::RecursiveSetFileAttribute
                | Self::IgnorePath
                | Self::IgnoreDirectoryPath
                | Self::RemovePath
                | Self::RecursiveRemovePath
                | Self::RelabelPath
                | Self::RecursiveRelabelPath
                | Self::AdjustMode
        )
    }

    /// Whether it acts on what is below its path, across the mounts
    /// there: the recursive `Z`, `A`, `T`, `H` and `K`, whose walk
    /// (systemd's `item_do`) does not stop at a mount point, and `C`,
    /// which copies a tree into its path. `D`, `e` and `R` take or clean
    /// contents through systemd's `dir_cleanup`, which skips every other
    /// mount ("different mount points"), so they act at their path's
    /// own mount only.
    #[must_use]
    pub const fn reaches_below(self) -> bool {
        matches!(
            self,
            Self::CopyFiles
                | Self::RecursiveRelabelPath
                | Self::RecursiveSetExtendedAttribute
                | Self::RecursiveSetAccessControlList
                | Self::RecursiveSetFileCapabilities
                | Self::RecursiveSetFileAttribute
        )
    }

    /// Whether it sets a path's state: every kind but `x` and `X`, which
    /// only keep a path from being cleaned or removed.
    #[must_use]
    pub const fn sets_state(self) -> bool {
        !matches!(self, Self::IgnorePath | Self::IgnoreDirectoryPath)
    }

    /// Whether a line of it takes no argument (`parse_line`'s first list,
    /// which ignores one with a warning).
    const fn takes_no_argument(self) -> bool {
        matches!(
            self,
            Self::CreateDirectory
                | Self::CreateSubvolume
                | Self::CreateSubvolumeInheritQuota
                | Self::CreateSubvolumeNewQuota
                | Self::EmptyDirectory
                | Self::TruncateDirectory
                | Self::CreateNamedPipe
                | Self::IgnorePath
                | Self::IgnoreDirectoryPath
                | Self::RemovePath
                | Self::RecursiveRemovePath
                | Self::AdjustMode
                | Self::RelabelPath
                | Self::RecursiveRelabelPath
        )
    }

    /// Whether a line of it needs an argument.
    const fn needs_an_argument(self) -> bool {
        matches!(
            self,
            Self::WriteFile
                | Self::CreateCharacterDevice
                | Self::CreateBlockDevice
                | Self::SetExtendedAttribute
                | Self::RecursiveSetExtendedAttribute
                | Self::SetAccessControlList
                | Self::RecursiveSetAccessControlList
                | Self::SetFileCapabilities
                | Self::RecursiveSetFileCapabilities
                | Self::SetFileAttribute
                | Self::RecursiveSetFileAttribute
        )
    }

    /// Whether its argument may be base64 (`~`): none of a link's, a
    /// copy's, a device's or an attribute's.
    const fn decodes_base64(self) -> bool {
        !matches!(
            self,
            Self::CreateSymbolicLink
                | Self::CopyFiles
                | Self::CreateCharacterDevice
                | Self::CreateBlockDevice
                | Self::SetExtendedAttribute
                | Self::RecursiveSetExtendedAttribute
                | Self::SetAccessControlList
                | Self::RecursiveSetAccessControlList
                | Self::SetFileCapabilities
                | Self::RecursiveSetFileCapabilities
                | Self::SetFileAttribute
                | Self::RecursiveSetFileAttribute
        )
    }

    /// Whether `$` (purged with `--purge`) is taken with it (`needs_purge`).
    const fn purges(self) -> bool {
        matches!(
            self,
            Self::CreateFile
                | Self::TruncateFile
                | Self::CreateDirectory
                | Self::TruncateDirectory
                | Self::CreateSubvolume
                | Self::CreateSubvolumeInheritQuota
                | Self::CreateSubvolumeNewQuota
                | Self::CreateNamedPipe
                | Self::CreateSymbolicLink
                | Self::CreateCharacterDevice
                | Self::CreateBlockDevice
                | Self::CopyFiles
                | Self::WriteFile
                | Self::EmptyDirectory
        )
    }
}

/// The modifiers after a line's type character, each at most once
/// (`tmpfiles.d(5)`, "Type").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "tmpfiles.d(5)'s eight modifiers, each said or not, independent of the others"
)]
pub struct Modifiers {
    /// `!`: only at boot.
    pub boot: bool,
    /// `+`: the type's stronger form -- truncate, replace, append.
    pub force: bool,
    /// `-`: a failure to create is ignored.
    pub failure_allowed: bool,
    /// `=`: an object of another type in the way is removed.
    pub replace: bool,
    /// `~`: the argument is base64.
    pub base64: bool,
    /// `^`: the argument names a credential.
    pub credential: bool,
    /// `$`: removed with `--purge`.
    pub purge: bool,
    /// `?`: a link whose target is missing is not made.
    pub target_present: bool,
}

/// A line's mode field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode {
    /// The bits, `0` to `07777`.
    pub bits: u32,
    /// `~`: the bits masked by what the object has.
    pub masked: bool,
    /// `:`: set only where the line creates the object.
    pub on_creation: bool,
}

/// A line's user or group field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// The name or number.
    pub name: String,
    /// `:`: set only where the line creates the object.
    pub on_creation: bool,
}

/// A line of a `tmpfiles.d` file, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Its number in the file, from 1, as systemd counts the lines.
    pub number: usize,
    /// What it does.
    pub kind: Kind,
    /// Its modifiers.
    pub modifiers: Modifiers,
    /// Its path: absolute, its specifiers resolved -- a value only the
    /// machine knows a [`UNKNOWN`] --, `/var/run/` read as `/run/`, and
    /// simplified as `path_simplify` does.
    pub path: String,
    /// Its mode, where it says one.
    pub mode: Option<Mode>,
    /// Its user, where it says one.
    pub user: Option<Owner>,
    /// Its group, where it says one.
    pub group: Option<Owner>,
    /// Its age, as written, where it says one: what `--clean` removes
    /// below its path once it is older.
    pub age: Option<String>,
    /// Its argument, as written, where it says one.
    pub argument: Option<String>,
}

impl Line {
    /// Whether it only makes its directory where it is not there and sets
    /// nothing on one that is: a `d` line with no age, no `=`, and `:` on
    /// each of its mode, user and group it says (`tmpfiles.d(5)`, "Mode":
    /// "only used when creating").
    #[must_use]
    pub fn made_once(&self) -> bool {
        self.kind == Kind::CreateDirectory
            && self.age.is_none()
            && !self.modifiers.replace
            && self.mode.is_none_or(|mode| mode.on_creation)
            && self.user.as_ref().is_none_or(|user| user.on_creation)
            && self.group.as_ref().is_none_or(|group| group.on_creation)
    }

    /// Whether it acts below its path, across the mounts there: by its
    /// kind only. An age cleans through `dir_cleanup` too, which leaves
    /// every other mount alone.
    #[must_use]
    pub const fn reaches_below(&self) -> bool {
        self.kind.reaches_below()
    }
}

atomos_error::error! {
    /// Why a line does not read as systemd reads it, at its number.
    #[error("line {line}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Refused {
        /// The line's number, from 1.
        pub line: usize,
        /// Why.
        pub why: Unread,
    }
}

atomos_error::error! {
    /// What of a line `parse_line` refuses.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// Its words do not split: a quote never closed, an escape systemd
        /// does not decode.
        #[error("{why}")]
        Words {
            /// Why, as the words' reader says it.
            why: String,
        },
        /// Fewer than two fields.
        #[error("a line names a type and a path at least")]
        TooFewFields,
        /// A type character systemd does not know.
        #[error("{character:?} is no type systemd knows")]
        Type {
            /// The character.
            character: char,
        },
        /// A modifier systemd does not know.
        #[error("{action:?} holds a modifier systemd does not know")]
        Modifier {
            /// The type field.
            action: String,
        },
        /// A modifier said twice.
        #[error("{action:?} says a modifier twice")]
        ModifierTwice {
            /// The type field.
            action: String,
        },
        /// No argument where the type needs one.
        #[error("the type needs an argument")]
        ArgumentMissing,
        /// `~` with a type whose argument is never base64.
        #[error("the type's argument is never base64 (~)")]
        NeverBase64,
        /// `$` with a type that is not purged.
        #[error("the type is not purged ($)")]
        NotPurged,
        /// `?` with a type other than a link's.
        #[error("only a link's line takes ?")]
        TargetPresentOffLink,
        /// A device's argument that is not its numbers.
        #[error("a device's argument is its major and minor number")]
        DeviceNumbers,
        /// A path that is not absolute once its specifiers are resolved.
        #[error("the path {written:?} is not absolute")]
        NotAbsolute {
            /// The path, as written.
            written: String,
        },
        /// A specifier systemd does not know.
        #[error("{word:?} holds a specifier systemd does not know")]
        Specifier {
            /// The word.
            word: String,
        },
        /// A mode field that is no mode.
        #[error("{field:?} is no mode")]
        Mode {
            /// The field.
            field: String,
        },
        /// An age field that is no age.
        #[error("{field:?} is no age")]
        Age {
            /// The field.
            field: String,
        },
        /// `~` in the age of an `r` line.
        #[error("an r line's age keeps no first level (~)")]
        FirstLevelOnRemove,
    }
}

/// Every line of `text`, a `tmpfiles.d` file of `manager`'s, as its
/// `systemd-tmpfiles` reads it: lines ended as `read_line` ends them, each
/// stripped of its blanks, an empty one and one that starts with `#`
/// skipped.
///
/// # Errors
///
/// The first line systemd refuses ([`Refused`]): a quote not closed, an
/// escape or a specifier it does not know, fewer than two fields, a type or
/// a modifier it does not know, a path that is not absolute, a mode, an
/// age, an argument the type does not take or lacks.
pub fn read(text: &str, manager: Manager) -> Result<Vec<Line>, Refused> {
    let mut lines = Vec::new();
    for (index, line) in read_lines(text).into_iter().enumerate() {
        let number = index + 1;
        let line = line.trim_matches(BLANKS);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        lines.push(read_line(number, line, manager).map_err(|why| Refused { line: number, why })?);
    }
    Ok(lines)
}

/// The line `text`, the `number`th, its blanks stripped, of a file of
/// `manager`'s.
fn read_line(number: usize, text: &str, manager: Manager) -> Result<Line, Unread> {
    let mut rest = text;
    let mut fields = Vec::new();
    while fields.len() < 6 {
        match unit_word(&mut rest).map_err(|error| Unread::Words {
            why: atomos_error::said(&error),
        })? {
            Some(word) => fields.push(word),
            None => break,
        }
    }
    if fields.len() < 2 {
        return Err(Unread::TooFewFields);
    }
    let argument = Some(rest.trim_matches(BLANKS))
        .filter(|argument| !argument.is_empty() && *argument != "-")
        .map(str::to_owned);
    let field = |index: usize| {
        fields
            .get(index)
            .map(String::as_str)
            .filter(|field| !field.is_empty() && *field != "-")
    };
    let action = fields[0].as_str();
    let mut characters = action.chars();
    let kind_character = characters.next().unwrap_or_default();
    let modifiers = modifiers(characters.as_str(), action)?;
    let kind = Kind::of(kind_character).ok_or(Unread::Type {
        character: kind_character,
    })?;
    let path = path(&fields[1], manager)?;
    // An argument the type takes none of is ignored, as `parse_line` ignores
    // it with a warning ("lines don't take argument fields, ignoring"): the
    // line is applied all the same, and judged so.
    let argument = argument.filter(|_| !kind.takes_no_argument());
    argued(kind, modifiers, argument.as_deref())?;
    Ok(Line {
        number,
        kind,
        modifiers,
        path,
        mode: field(2).map(mode).transpose()?,
        user: field(3).map(owner),
        group: field(4).map(owner),
        age: field(5).map(|field| age(field, kind)).transpose()?,
        argument,
    })
}

/// The modifiers `said` after the type of `action`.
fn modifiers(said: &str, action: &str) -> Result<Modifiers, Unread> {
    let mut modifiers = Modifiers::default();
    for character in said.chars() {
        let flag = match character {
            '!' => &mut modifiers.boot,
            '+' => &mut modifiers.force,
            '-' => &mut modifiers.failure_allowed,
            '=' => &mut modifiers.replace,
            '~' => &mut modifiers.base64,
            '^' => &mut modifiers.credential,
            '$' => &mut modifiers.purge,
            '?' => &mut modifiers.target_present,
            _ => {
                return Err(Unread::Modifier {
                    action: action.to_owned(),
                });
            }
        };
        if *flag {
            return Err(Unread::ModifierTwice {
                action: action.to_owned(),
            });
        }
        *flag = true;
    }
    Ok(modifiers)
}

/// Whether `kind`, with `modifiers`, takes `argument` -- one a kind that
/// takes none was given already dropped -- as `parse_line` judges it.
fn argued(kind: Kind, modifiers: Modifiers, argument: Option<&str>) -> Result<(), Unread> {
    if kind.needs_an_argument() && argument.is_none() {
        return Err(Unread::ArgumentMissing);
    }
    if modifiers.base64 && !kind.decodes_base64() {
        return Err(Unread::NeverBase64);
    }
    if modifiers.purge && !kind.purges() {
        return Err(Unread::NotPurged);
    }
    if modifiers.target_present && kind != Kind::CreateSymbolicLink {
        return Err(Unread::TargetPresentOffLink);
    }
    if matches!(kind, Kind::CreateCharacterDevice | Kind::CreateBlockDevice)
        && !argument.is_some_and(device_numbers)
    {
        return Err(Unread::DeviceNumbers);
    }
    Ok(())
}

/// Whether `argument` is a device's numbers, `major:minor`, as
/// `parse_devnum` reads them.
fn device_numbers(argument: &str) -> bool {
    argument.split_once(':').is_some_and(|(major, minor)| {
        [major, minor]
            .iter()
            .all(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

/// The path `written`, as `parse_line` makes it: its specifiers resolved
/// as `manager`'s ([`specified`]), `/var/run/` read as `/run/`, absolute,
/// and simplified.
fn path(written: &str, manager: Manager) -> Result<String, Unread> {
    let resolved = specified(written, manager)?;
    let resolved = match resolved.strip_prefix("/var/run/") {
        Some(rest) if !rest.trim_matches('/').is_empty() => format!("/run/{rest}"),
        _ => resolved,
    };
    if !resolved.starts_with('/') {
        return Err(Unread::NotAbsolute {
            written: written.to_owned(),
        });
    }
    Ok(simplified(&resolved))
}

/// `path` as `path_simplify` makes it: `/` once between components, no
/// `.` component, no `/` at the end; `..` kept.
#[must_use]
pub fn simplified(path: &str) -> String {
    let components: Vec<&str> = path
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect();
    format!("/{}", components.join("/"))
}

/// The specifiers a system's `tmpfiles.d` line knows (`parse_line`'s
/// table): those of directories, the system's, the credentials' and the
/// temporary directories'.
const SPECIFIERS: &str = "hCDLStaAbBHlqmMovwWgGuUTV";

/// `word` with its specifiers resolved as `systemd-tmpfiles` resolves them
/// for `manager`, by systemd's one walk of them
/// ([`atomos_unit_file::specifier::specified`]) with `tmpfiles.d`'s table
/// ([`SPECIFIERS`], [`specifier_value`]): a letter of it that only the
/// machine resolves stands as [`UNKNOWN`].
fn specified(word: &str, manager: Manager) -> Result<String, Unread> {
    atomos_unit_file::specifier::specified(word, |specifier| {
        SPECIFIERS
            .contains(specifier)
            .then(|| specifier_value(specifier, manager).unwrap_or_else(|| UNKNOWN.to_string()))
    })
    .map_err(|_| Unread::Specifier {
        word: word.to_owned(),
    })
}

/// What `%specifier` of `tmpfiles.d`'s table stands for, for `manager`:
/// for the system, its directories and root's; for a person, their
/// directories (`specifier_directory`'s `paths_user`, each where the XDG
/// Base Directory Specification puts it in a home of
/// [`atomos_config::schema::HOMES`]) and `/run/user/<uid>`; and none for
/// each other, which only the machine knows.
fn specifier_value(specifier: char, manager: Manager) -> Option<String> {
    let home = || format!("{}/{UNKNOWN}", atomos_config::schema::HOMES);
    let system = |path: &str| Some(path.to_owned());
    match (specifier, manager) {
        ('T', _) => system("/tmp"),
        ('V', _) => system("/var/tmp"),
        ('h', Manager::System) => system("/root"),
        ('C', Manager::System) => system("/var/cache"),
        ('D', Manager::System) => system("/usr/share"),
        ('L', Manager::System) => system("/var/log"),
        ('S', Manager::System) => system("/var/lib"),
        ('t', Manager::System) => system("/run"),
        ('u' | 'g', Manager::System) => system("root"),
        ('U' | 'G', Manager::System) => system("0"),
        ('h', Manager::User) => Some(home()),
        ('C', Manager::User) => Some(format!("{}/.cache", home())),
        ('D', Manager::User) => Some(format!("{}/.local/share", home())),
        ('L', Manager::User) => Some(format!("{}/.local/state/log", home())),
        ('S', Manager::User) => Some(format!("{}/.local/state", home())),
        ('t', Manager::User) => Some(format!("/run/user/{UNKNOWN}")),
        _ => None,
    }
}

/// The mode field `field`: `~` and `:` before octal bits up to `07777`.
fn mode(field: &str) -> Result<Mode, Unread> {
    let bits = field.trim_start_matches(['~', ':']);
    let prefixes = &field[..field.len() - bits.len()];
    let refused = || Unread::Mode {
        field: field.to_owned(),
    };
    if bits.is_empty() || !bits.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
        return Err(refused());
    }
    let bits = u32::from_str_radix(bits, 8)
        .ok()
        .filter(|bits| *bits <= 0o7777)
        .ok_or_else(refused)?;
    Ok(Mode {
        bits,
        masked: prefixes.contains('~'),
        on_creation: prefixes.contains(':'),
    })
}

/// A user or group field `field`, `:` before it where it is set only as
/// the object is created.
fn owner(field: &str) -> Owner {
    match field.strip_prefix(':') {
        Some(name) => Owner {
            name: name.to_owned(),
            on_creation: true,
        },
        None => Owner {
            name: field.to_owned(),
            on_creation: false,
        },
    }
}

/// The age field `field` of a line of `kind`, as `parse_line` takes it:
/// `~` first where the first level is kept -- never on an `r` line --, then
/// where `age-by:` letters say which times count (`abcmABCM`, blanks
/// between them passed over), then a time span (`parse_sec`).
fn age(field: &str, kind: Kind) -> Result<String, Unread> {
    let refused = || Unread::Age {
        field: field.to_owned(),
    };
    let rest = match field.strip_prefix('~') {
        Some(_) if kind == Kind::RemovePath => {
            return Err(Unread::FirstLevelOnRemove);
        }
        Some(rest) => rest,
        None => field,
    };
    let span = match rest.split_once(':') {
        Some((by, span)) => {
            let letters: Vec<char> = by
                .chars()
                .filter(|letter| !WHITESPACE.contains(*letter))
                .collect();
            if letters.is_empty() || !letters.iter().all(|letter| "abcmABCM".contains(*letter)) {
                return Err(refused());
            }
            span
        }
        None => rest,
    };
    if time_span(span) {
        Ok(field.to_owned())
    } else {
        Err(refused())
    }
}

/// The characters `parse_time` passes over between the parts of a span.
const WHITESPACE: &str = " \t\n\r";

/// The units of a time span, in the order `extract_multiplier` tries them:
/// the first that begins what follows a number is its unit.
const TIME_UNITS: [&str; 30] = [
    "seconds", "second", "sec", "s", "minutes", "minute", "min", "months", "month", "M", "msec",
    "ms", "m", "hours", "hour", "hr", "h", "days", "day", "d", "weeks", "week", "w", "years",
    "year", "y", "usec", "us", "\u{3bc}s", "\u{b5}s",
];

/// Whether `span` is a time span as `parse_time` reads it: `infinity`, or
/// one number or more, each a run of digits, a `+` before it allowed, a
/// fraction after it -- `.5` and `1.` too --, then blanks and a unit or
/// none (seconds). A number too large for systemd's microseconds is read
/// here and refused there: the line is judged as though systemd took it.
fn time_span(span: &str) -> bool {
    let blank = |character: char| WHITESPACE.contains(character);
    let span = span.trim_start_matches(blank);
    if let Some(after) = span.strip_prefix("infinity") {
        return after.chars().all(blank);
    }
    let mut rest = span;
    let mut something = false;
    loop {
        rest = rest.trim_start_matches(blank);
        if rest.is_empty() {
            return something;
        }
        let (signed, unsigned) = rest
            .strip_prefix('+')
            .map_or((false, rest), |unsigned| (true, unsigned));
        let digits = unsigned
            .find(|character: char| !character.is_ascii_digit())
            .unwrap_or(unsigned.len());
        let after = &unsigned[digits..];
        let after = match after.strip_prefix('.') {
            Some(fraction) if digits > 0 || !signed => {
                fraction.trim_start_matches(|character: char| character.is_ascii_digit())
            }
            _ if digits == 0 => return false,
            _ => after,
        };
        let spaced = after.trim_start_matches(blank);
        let next = TIME_UNITS
            .iter()
            .find(|unit| spaced.starts_with(**unit))
            .map_or(spaced, |unit| &spaced[unit.len()..]);
        if next.len() == after.len() && !next.is_empty() {
            return false;
        }
        rest = next;
        something = true;
    }
}

#[cfg(test)]
mod tests {
    use super::{Kind, Manager, Mode, Owner, UNKNOWN, read, simplified};

    /// The one line `text` reads as.
    fn one(text: &str) -> super::Line {
        let mut lines = read(text, Manager::System)
            .unwrap_or_else(|refused| panic!("{text:?}: {}", atomos_error::said(&refused)));
        assert_eq!(lines.len(), 1, "{text:?}");
        lines.remove(0)
    }

    /// Why `text` is refused.
    fn refused(text: &str) -> String {
        read(text, Manager::System).map_or_else(
            |refused| atomos_error::said(&refused.why),
            |lines| panic!("{text:?} read as {lines:?}"),
        )
    }

    #[test]
    fn every_type_systemd_knows_is_read_with_its_kind() {
        for (character, kind, argument) in [
            ('f', Kind::CreateFile, ""),
            ('F', Kind::TruncateFile, ""),
            ('w', Kind::WriteFile, " x"),
            ('d', Kind::CreateDirectory, ""),
            ('D', Kind::TruncateDirectory, ""),
            ('e', Kind::EmptyDirectory, ""),
            ('v', Kind::CreateSubvolume, ""),
            ('q', Kind::CreateSubvolumeInheritQuota, ""),
            ('Q', Kind::CreateSubvolumeNewQuota, ""),
            ('p', Kind::CreateNamedPipe, ""),
            ('L', Kind::CreateSymbolicLink, ""),
            ('c', Kind::CreateCharacterDevice, " 1:3"),
            ('b', Kind::CreateBlockDevice, " 8:0"),
            ('C', Kind::CopyFiles, ""),
            ('x', Kind::IgnorePath, ""),
            ('X', Kind::IgnoreDirectoryPath, ""),
            ('r', Kind::RemovePath, ""),
            ('R', Kind::RecursiveRemovePath, ""),
            ('z', Kind::RelabelPath, ""),
            ('Z', Kind::RecursiveRelabelPath, ""),
            ('m', Kind::AdjustMode, ""),
            ('t', Kind::SetExtendedAttribute, " user.a=b"),
            ('T', Kind::RecursiveSetExtendedAttribute, " user.a=b"),
            ('a', Kind::SetAccessControlList, " u:x:r"),
            ('A', Kind::RecursiveSetAccessControlList, " u:x:r"),
            ('k', Kind::SetFileCapabilities, " cap_net_raw+ep"),
            ('K', Kind::RecursiveSetFileCapabilities, " cap_net_raw+ep"),
            ('h', Kind::SetFileAttribute, " +C"),
            ('H', Kind::RecursiveSetFileAttribute, " +C"),
        ] {
            let line = one(&format!("{character} /run/a - - - -{argument}\n"));
            assert_eq!(line.kind, kind, "{character}");
            assert_eq!(Kind::of(character), Some(kind));
            assert_eq!(line.path, "/run/a");
        }
        assert_eq!(Kind::of('y'), None);
        assert!(refused("y /run/a\n").contains("no type"));
    }

    #[test]
    fn each_modifier_is_read_once_and_a_second_or_an_unknown_one_is_refused() {
        let line = one("L!+-=?$ /run/a - - - - /b\n");
        let said = line.modifiers;
        assert!(said.boot && said.force && said.failure_allowed && said.replace);
        assert!(said.target_present && said.purge);
        assert!(!said.base64 && !said.credential);
        let line = one("f~^ /run/a - - - - eA==\n");
        assert!(line.modifiers.base64 && line.modifiers.credential);
        assert!(refused("d!! /run/a\n").contains("twice"));
        assert!(refused("d* /run/a\n").contains("does not know"));
        // A modifier's own refusals, by the type it is said with.
        assert!(refused("z$ /run/a\n").contains("not purged"));
        assert!(refused("d? /run/a\n").contains("only a link"));
        assert!(refused("L~ /run/a - - - - eA==\n").contains("base64"));
    }

    #[test]
    fn the_fields_after_the_path_are_optional_and_a_dash_says_none() {
        let line = one("d /run/a\n");
        assert_eq!(
            (line.mode, line.user, line.group, line.age, line.argument),
            (None, None, None, None, None)
        );
        let line = one("d /run/a 0750 kea _kea 10d\n");
        assert_eq!(
            line.mode,
            Some(Mode {
                bits: 0o750,
                masked: false,
                on_creation: false
            })
        );
        assert_eq!(
            line.user,
            Some(Owner {
                name: "kea".to_owned(),
                on_creation: false
            })
        );
        assert_eq!(line.group.map(|group| group.name), Some("_kea".to_owned()));
        assert_eq!(line.age.as_deref(), Some("10d"));
        let line = one("d /run/a - - - -\n");
        assert_eq!((line.mode, line.age), (None, None));
    }

    #[test]
    fn a_colon_sets_a_mode_or_an_owner_only_as_the_line_creates_it() {
        let line = one("d /home/p/.config :0700 :p :p -\n");
        let mode = line.mode.expect("a mode");
        assert!(mode.on_creation && !mode.masked);
        assert_eq!(mode.bits, 0o700);
        assert!(
            line.user
                .is_some_and(|user| user.on_creation && user.name == "p")
        );
        assert!(line.group.is_some_and(|group| group.on_creation));
        let line = one("Z /run/log/journal/%m ~2750 root systemd-journal - -\n");
        assert!(
            line.mode
                .is_some_and(|mode| mode.masked && mode.bits == 0o2750)
        );
        assert!(refused("d /run/a 0999\n").contains("no mode"));
        assert!(refused("d /run/a 17777\n").contains("no mode"));
        assert!(refused("d /run/a :\n").contains("no mode"));
    }

    #[test]
    fn an_age_is_a_time_span_after_its_tilde_and_its_letters() {
        for age in [
            "10d",
            "2w",
            "0",
            "1h30min",
            "~1d",
            "bA:10d",
            "~ac:5m",
            "1.5h",
            "infinity",
            ".5s",
            "1.s",
            "+5d",
            ".",
            "2\u{3bc}s",
            "2\u{b5}s",
            "1M2m3ms",
        ] {
            assert_eq!(
                one(&format!("d /tmp/a - - - {age}\n")).age.as_deref(),
                Some(age)
            );
        }
        // Blanks, inside quotes: between the parts of a span and among the
        // letters before its colon.
        for (written, age) in [
            ("\"1h 30min\"", "1h 30min"),
            ("\"5 d\"", "5 d"),
            ("\" infinity \"", " infinity "),
            ("\"b A:1d\"", "b A:1d"),
        ] {
            assert_eq!(
                one(&format!("d /tmp/a - - - {written}\n")).age.as_deref(),
                Some(age)
            );
        }
        for age in [
            "d",
            "x:1d",
            ":1d",
            "1..5s",
            "1d!",
            "+.5s",
            "-1d",
            "~",
            "a:",
            "\"1 x\"",
            "infinityd",
            "1secs",
        ] {
            assert!(
                refused(&format!("d /tmp/a - - - {age}\n")).contains("no age"),
                "{age}"
            );
        }
        assert!(refused("r /tmp/a - - - ~1d\n").contains("first level"));
        assert_eq!(one("R /tmp/a - - - ~1d\n").age.as_deref(), Some("~1d"));
    }

    #[test]
    fn the_argument_is_the_rest_of_the_line_and_the_type_says_whether_it_has_one() {
        let line = one("a+ /run/log/journal    - - - - d:group::r-x,group:adm:r-x\n");
        assert_eq!(line.argument.as_deref(), Some("d:group::r-x,group:adm:r-x"));
        let line = one("f+! /run/nologin 0644 - - - \"System is booting up.\"\n");
        assert_eq!(line.argument.as_deref(), Some("\"System is booting up.\""));
        // An argument the type takes none of is ignored, the line applied.
        for kind in [
            "d", "D", "e", "v", "q", "Q", "p", "x", "X", "r", "R", "m", "z", "Z",
        ] {
            let line = one(&format!("{kind} /run/a 0755 root root - junk\n"));
            assert_eq!(line.argument, None, "{kind}");
            assert_eq!(line.mode.map(|mode| mode.bits), Some(0o755), "{kind}");
        }
        assert!(refused("w /run/a\n").contains("needs an argument"));
        assert!(refused("c /dev/a - - - - 1\n").contains("major and minor"));
        assert!(refused("b /dev/a - - - - x:1\n").contains("major and minor"));
    }

    #[test]
    fn a_path_is_resolved_absolute_and_simplified() {
        assert_eq!(one("d %S/kea\n").path, "/var/lib/kea");
        assert_eq!(one("d %t//a/./b/\n").path, "/run/a/b");
        assert_eq!(one("d /var/run/a\n").path, "/run/a");
        assert_eq!(one("L /var/run - - - - ../run\n").path, "/var/run");
        assert_eq!(one("d %h/.ssh\n").path, "/root/.ssh");
        assert_eq!(one("d /run/%%\n").path, "/run/%");
        assert_eq!(one("d /run/a%\n").path, "/run/a%");
        for (written, path) in [
            ("%C/a", "/var/cache/a"),
            ("%D/a", "/usr/share/a"),
            ("%L/a", "/var/log/a"),
            ("%T/a", "/tmp/a"),
            ("%V/a", "/var/tmp/a"),
            ("/run/%u-%g-%U-%G", "/run/root-root-0-0"),
        ] {
            assert_eq!(one(&format!("d {written}\n")).path, path);
        }
        assert_eq!(
            one("d /run/%b/%H/%M\n").path,
            format!("/run/{UNKNOWN}/{UNKNOWN}/{UNKNOWN}")
        );
        // A person's file: their directories, in a home.
        for (written, path) in [
            ("%h/a", format!("/home/{UNKNOWN}/a")),
            ("%C/a", format!("/home/{UNKNOWN}/.cache/a")),
            ("%D/a", format!("/home/{UNKNOWN}/.local/share/a")),
            ("%L/a", format!("/home/{UNKNOWN}/.local/state/log/a")),
            ("%S/a", format!("/home/{UNKNOWN}/.local/state/a")),
            ("%t/a", format!("/run/user/{UNKNOWN}/a")),
            ("%T/%u", format!("/tmp/{UNKNOWN}")),
            ("%V/%G", format!("/var/tmp/{UNKNOWN}")),
        ] {
            let lines = read(&format!("d {written}\n"), Manager::User).expect("it reads");
            assert_eq!(lines[0].path, path, "{written}");
        }
        assert_eq!(
            one("z /var/log/journal/%m\n").path,
            format!("/var/log/journal/{UNKNOWN}")
        );
        assert_eq!(one("d \"/run/a b\"\n").path, "/run/a b");
        assert_eq!(one("d /run/a\\x20b\n").path, "/run/a b");
        assert!(refused("d run/a\n").contains("not absolute"));
        assert!(refused("d /run/%Z\n").contains("specifier"));
        assert!(refused("d \"/run/a\n").contains("never closed"));
        assert!(refused("d /run/a\\q\n").contains("escape"));
        assert!(refused("d\n").contains("at least"));
        assert_eq!(simplified("/a/../b"), "/a/../b");
    }

    #[test]
    fn comments_and_empty_lines_are_skipped_and_lines_keep_their_numbers() {
        let lines = read(
            "# a comment\n\n   \n  d /run/a\r\n\t# another\nd /run/b\n",
            Manager::System,
        )
        .expect("it reads");
        let numbers: Vec<usize> = lines.iter().map(|line| line.number).collect();
        assert_eq!(numbers, [4, 6]);
        let refusal =
            read("d /run/a\n\nd run/b\n", Manager::System).expect_err("the third line is no path");
        assert_eq!(refusal.line, 3);
        assert!(atomos_error::said(&refusal).starts_with("line 3: "));
        assert_eq!(
            refusal.why,
            super::Unread::NotAbsolute {
                written: "run/b".to_owned()
            }
        );
    }

    #[test]
    fn a_line_reaches_across_mounts_below_its_path_by_its_kind_only() {
        assert!(!one("d /run/a\n").reaches_below());
        assert!(!one("d /run/a - - - 1d\n").reaches_below());
        for kind in ["D", "e", "X", "R", "r", "x"] {
            assert!(!one(&format!("{kind} /run/a\n")).reaches_below(), "{kind}");
        }
        for line in [
            "C /run/a\n",
            "Z /run/a\n",
            "A /run/a - - - - u:x:r\n",
            "T /run/a - - - - user.x=1\n",
            "H /run/a - - - - +i\n",
        ] {
            assert!(one(line).reaches_below(), "{line}");
        }
        assert!(Kind::RelabelPath.globs() && !Kind::CreateDirectory.globs());
        assert!(!Kind::IgnorePath.sets_state() && !Kind::IgnoreDirectoryPath.sets_state());
        assert!(Kind::RemovePath.sets_state() && Kind::CreateFile.sets_state());
    }
}
