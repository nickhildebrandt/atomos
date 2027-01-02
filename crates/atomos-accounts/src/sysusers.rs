// SPDX-License-Identifier: MIT OR Apache-2.0

//! The accounts a system declares in sysusers.d(5), and the four account
//! databases they make.
//!
//! A project says which system accounts it needs in a file of
//! `/usr/lib/sysusers.d/`, a line a declaration: `u` a user, `g` a group,
//! `m` a membership. `systemd-sysusers` reads them at boot, or into a tree
//! with `--root`, and writes what is missing into `/etc/passwd`,
//! `/etc/group`, `/etc/shadow` and `/etc/gshadow`. An image's base carries
//! those files as `systemd-sysusers --root` would write them from nothing,
//! so that what the image holds is what its declarations say and a boot
//! with an empty `/etc` makes the same accounts again (decision 0300;
//! roadmap M24.3).
//!
//! The shapes read here are closed ([`read`]): every account's id is
//! written in its line. sysusers.d(5) lets a line ask for an id to be
//! allocated (`-`), taken from a path's owner, or drawn from a range (`r`);
//! what those give depends on what a tree already holds, and a file's owner
//! in an image is a number, so each is refused with its reason rather than
//! read. A `%` specifier is refused likewise: what it expands to is the
//! machine's. Everything else is read as `systemd-sysusers` reads it --
//! fields split at blanks, quoted with `"` or `'`, a backslash taking the
//! next character as it is, `-` for a field left unset -- and what it would
//! do silently or with a warning (allocate another id where the written one
//! is taken, make a group a membership names, ignore a second declaration
//! of a name) is refused, naming both lines' names ([`Accounts::resolve`]).
//!
//! [`Accounts::databases`] writes the four files byte for byte as
//! `systemd-sysusers --root` writes them into an empty tree (held to it by
//! the oracle tests of `atomos_engine::base`): the declared groups in the
//! order of their declarations, then the users' own groups in the order of
//! the users, members in the order of their names, every password field
//! locked, and the date of the last change the day of `SOURCE_DATE_EPOCH`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// The home of a user that declares none, as `systemd-sysusers` gives it.
const HOME: &str = "/";

/// The shell of a user other than root that declares none: the account
/// cannot log in. systemd's `NOLOGIN`, which its build takes from the
/// switch `nologin-path` (`meson_options.txt:62@v263`) or finds on the
/// builder's path (`meson.build:791-800@v263`); the line's systemd recipe
/// sets it to this path (roadmap M24.19, its note of 2026-12-24).
const NO_LOGIN: &str = "/usr/sbin/nologin";

/// The shell of root where it declares none: `systemd-sysusers` gives its
/// build's `default-user-shell` (`meson_options.txt:103@v263`, `/bin/bash`
/// unless set) where the tree holds it and `/bin/sh` otherwise
/// (`src/basic/user-util.c:182-196@v263`, `pick_shell` in
/// `src/sysusers/sysusers.c:472-481@v263`); the base line's `/bin/sh` is
/// dash, it holds no other shell for root (decision 0300 point 4), and the
/// line's systemd recipe sets `default-user-shell` to it (roadmap M24.19,
/// its note of 2026-12-24).
const ROOT_SHELL: &str = "/bin/sh";

/// One declaration of a sysusers.d(5) file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Declaration {
    /// `u`: a user, and its own group where it names none.
    User(User),
    /// `g`: a group.
    Group {
        /// Its name.
        name: String,
        /// Its id.
        gid: u32,
    },
    /// `m`: a user a member of a group.
    Member {
        /// The user's name.
        user: String,
        /// The group's name.
        group: String,
    },
}

/// A `u` line: a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// Its name.
    pub name: String,
    /// Its id.
    pub uid: u32,
    /// Its primary group.
    pub group: Primary,
    /// Its description, the GECOS field.
    pub gecos: Option<String>,
    /// Its home directory.
    pub home: Option<String>,
    /// Its shell.
    pub shell: Option<String>,
    /// Whether it is locked (`u!`): its account expired, so that no
    /// authentication but the system's own reaches it.
    pub locked: bool,
}

/// A user's primary group, as its id field says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Primary {
    /// `UID` alone: the group of the user's own name, made with the user's
    /// id where none is declared.
    Own,
    /// `UID:GID`: the group of that id.
    Id(u32),
    /// `UID:GROUP`: the group of that name.
    Named(String),
}

atomos_error::error! {
    /// Why a line is no declaration this reader takes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A quote left open, or a backslash at the end of the line.
        #[error("a quote is not closed, or the line ends in a backslash")]
        Unterminated,
        /// No type, or one sysusers.d(5) does not have.
        #[error("{0:?} is no type of sysusers.d(5): u, u!, g, m or r")]
        Type(String),
        /// A range: ids drawn from it depend on what a tree holds.
        #[error(
            "a range (r) is not taken: an id drawn from it depends on what the tree already holds, \
             and the base's accounts are fixed"
        )]
        Range,
        /// A field the type needs is missing.
        #[error("the {0} field is missing")]
        Missing(&'static str),
        /// More fields than the type takes.
        #[error("{0} fields are more than the type takes")]
        Trailing(usize),
        /// A field the type does not take is set.
        #[error("the {0} field is set, which this type does not take")]
        Unexpected(&'static str),
        /// A name systemd refuses.
        #[error(
            "{0:?} is no account name: a letter or underscore, then letters, digits, underscores \
             and hyphens, at most 31 in all, not digits alone"
        )]
        Name(String),
        /// An id left to be allocated or taken from a path.
        #[error(
            "{0:?} is no fixed id: an id allocated by sysusers (-) or taken from a path's owner \
             depends on the tree, and a file's owner in an image is a number"
        )]
        Unfixed(String),
        /// An id that is no number of 32 bits, or one Linux reserves.
        #[error(
            "{0:?} is no id: a decimal number of 32 bits, not 65535 or 4294967295, which Linux \
             reserves"
        )]
        Id(String),
        /// A specifier, whose expansion is the machine's.
        #[error("{0:?} holds a specifier (%): what it expands to is the machine's, not the image's")]
        Specifier(String),
        /// A description no GECOS field holds.
        #[error("{0:?} is no description: it holds a colon or a control character")]
        Gecos(String),
        /// A home or shell that is no absolute, normal path.
        #[error("{0:?} is no {1}: an absolute path without a colon, an empty or a dot component")]
        Path(String, &'static str),
    }
}

atomos_error::error! {
    /// A line that is no declaration, by its number.
    #[error("its line {line} is no declaration")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Refused {
        /// The line's number, counted from one.
        pub line: usize,
        /// Why.
        #[source]
        pub error: Error,
    }
}

/// Every declaration of a sysusers.d(5) file, in the order of its lines; an
/// empty line and a comment (`#` first) declare nothing.
///
/// # Errors
///
/// [`Refused`], the first line that is no declaration this reader takes.
pub fn read(text: &str) -> Result<Vec<Declaration>, Refused> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            let line = line.trim_start_matches([' ', '\t']);
            !line.is_empty() && !line.starts_with('#')
        })
        .map(|(index, line)| {
            declaration(line).map_err(|error| Refused {
                line: index + 1,
                error,
            })
        })
        .collect()
}

/// The fields of a line, as `systemd-sysusers` splits them
/// (`extract_first_word` with `EXTRACT_UNQUOTE`): at blanks, a quoted
/// stretch kept whole, a backslash taking the next character as it is.
fn fields(line: &str) -> Result<Vec<String>, Error> {
    let mut fields = Vec::new();
    let mut characters = line.chars();
    let mut field: Option<String> = None;
    let mut quote: Option<char> = None;
    while let Some(character) = characters.next() {
        match (quote, character) {
            (_, '\\') => {
                let next = characters.next().ok_or(Error::Unterminated)?;
                field.get_or_insert_with(String::new).push(next);
            }
            (Some(open), _) if character == open => quote = None,
            (None, '"' | '\'') => {
                quote = Some(character);
                field.get_or_insert_with(String::new);
            }
            (None, ' ' | '\t') => fields.extend(field.take()),
            // Inside a quote, and outside one but for a blank.
            _ => field.get_or_insert_with(String::new).push(character),
        }
    }
    if quote.is_some() {
        return Err(Error::Unterminated);
    }
    fields.extend(field);
    Ok(fields)
}

/// A field as given: `None` where it is missing or `-`.
fn given(field: Option<&String>) -> Option<&str> {
    field.map(String::as_str).filter(|field| *field != "-")
}

/// One line, read.
fn declaration(line: &str) -> Result<Declaration, Error> {
    let fields = fields(line)?;
    if let Some(field) = fields.iter().find(|field| field.contains('%')) {
        return Err(Error::Specifier(field.clone()));
    }
    let kind = fields.first().map_or("", String::as_str);
    match kind {
        "u" | "u!" | "g" | "m" => {}
        "r" => return Err(Error::Range),
        other => return Err(Error::Type(other.to_owned())),
    }
    if fields.len() > 6 {
        return Err(Error::Trailing(fields.len()));
    }
    let name = name(given(fields.get(1)).ok_or(Error::Missing("name"))?)?;
    let id = fields
        .get(2)
        .map(String::as_str)
        .ok_or(Error::Missing("id"))?;
    let gecos = given(fields.get(3));
    let home = given(fields.get(4));
    let shell = given(fields.get(5));
    if matches!(kind, "g" | "m") {
        // As systemd-sysusers: "Lines of type 'g' don't take a GECOS field".
        for (field, what) in [(gecos, "GECOS"), (home, "home"), (shell, "shell")] {
            if field.is_some() {
                return Err(Error::Unexpected(what));
            }
        }
    }
    match kind {
        "g" => Ok(Declaration::Group {
            name,
            gid: fixed(id)?,
        }),
        "m" => Ok(Declaration::Member {
            user: name,
            group: self::name(id)?,
        }),
        _ => {
            let (uid, group) = match id.split_once(':') {
                None => (fixed(id)?, Primary::Own),
                Some((uid, group)) if group.bytes().all(|byte| byte.is_ascii_digit()) => {
                    (fixed(uid)?, Primary::Id(fixed(group)?))
                }
                Some((uid, group)) => (fixed(uid)?, Primary::Named(self::name(group)?)),
            };
            if let Some(gecos) = gecos {
                described(gecos)?;
            }
            Ok(Declaration::User(User {
                name,
                uid,
                group,
                gecos: gecos.map(str::to_owned),
                home: home.map(|home| path(home, "home")).transpose()?,
                shell: shell.map(|shell| path(shell, "shell")).transpose()?,
                locked: kind == "u!",
            }))
        }
    }
}

/// A name systemd's `valid_user_group_name` takes in its strict form, the
/// rule `systemd-sysusers` declares accounts by.
fn name(name: &str) -> Result<String, Error> {
    if crate::name::Rule::Systemd.admits(name) {
        Ok(name.to_owned())
    } else {
        Err(Error::Name(name.to_owned()))
    }
}

/// A fixed id: decimal digits, not one Linux reserves.
fn fixed(id: &str) -> Result<u32, Error> {
    if id.starts_with('/') || id == "-" || id.is_empty() {
        return Err(Error::Unfixed(id.to_owned()));
    }
    crate::id(id)
        .filter(|fixed| admitted_id(*fixed).is_ok())
        .ok_or_else(|| Error::Id(id.to_owned()))
}

/// A description a GECOS field holds: no colon, no control character.
fn described(gecos: &str) -> Result<(), Error> {
    if gecos
        .chars()
        .any(|character| character == ':' || character.is_control())
    {
        Err(Error::Gecos(gecos.to_owned()))
    } else {
        Ok(())
    }
}

/// Whether `name` is one a declaration may give an account or a group:
/// systemd's `valid_user_group_name` in its strict form, as [`read`] takes
/// a name field.
///
/// # Errors
///
/// [`Error::Name`] for one systemd refuses.
pub fn admitted_name(name: &str) -> Result<(), Error> {
    self::name(name).map(drop)
}

/// Whether `id` is one a declaration may fix: any of 32 bits but the two
/// Linux reserves, 65535 and 4294967295 (`(uid_t) -1`).
///
/// # Errors
///
/// [`Error::Id`] for those two.
pub fn admitted_id(id: u32) -> Result<(), Error> {
    if id == 65_535 || id == u32::MAX {
        Err(Error::Id(id.to_string()))
    } else {
        Ok(())
    }
}

impl Declaration {
    /// Whether the declaration is one [`read`] could have given: each name
    /// systemd's, each id fixed and none Linux reserves, a description no
    /// GECOS field refuses, a home and a shell absolute and normal -- what
    /// holds a declaration made other than by reading a line.
    ///
    /// # Errors
    ///
    /// The [`Error`] [`read`] would refuse its line with.
    pub fn admitted(&self) -> Result<(), Error> {
        match self {
            Self::Group { name, gid } => {
                admitted_name(name)?;
                admitted_id(*gid)
            }
            Self::Member { user, group } => {
                admitted_name(user)?;
                admitted_name(group)
            }
            Self::User(user) => {
                admitted_name(&user.name)?;
                admitted_id(user.uid)?;
                match &user.group {
                    Primary::Own => {}
                    Primary::Id(gid) => admitted_id(*gid)?,
                    Primary::Named(group) => admitted_name(group)?,
                }
                if let Some(gecos) = &user.gecos {
                    described(gecos)?;
                }
                for (field, what) in [(&user.home, "home"), (&user.shell, "shell")] {
                    if let Some(field) = field {
                        path(field, what)?;
                    }
                }
                Ok(())
            }
        }
    }
}

/// An absolute, normal path, as a home or a shell.
fn path(path: &str, what: &'static str) -> Result<String, Error> {
    let normal = path.starts_with('/')
        && !path.contains(':')
        && !path.chars().any(char::is_control)
        && (path == "/"
            || path[1..]
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != ".."));
    if normal {
        Ok(path.to_owned())
    } else {
        Err(Error::Path(path.to_owned(), what))
    }
}

atomos_error::error! {
    /// Why declarations do not make one set of accounts.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unresolved {
        /// A name declared twice, differently.
        #[error("{0} is declared twice, differently: one declaration of a name, or the same again")]
        Twice(String),
        /// An id two accounts of one kind are given.
        #[error("{0} and {1} are given one id, {2}")]
        Shared(String, String, u32),
        /// A user's group that no declaration makes.
        #[error("the group {1} of {0} is declared nowhere")]
        NoGroup(String, String),
        /// A membership of a user no declaration makes.
        #[error("{0}, a member of {1}, is declared nowhere")]
        NoUser(String, String),
        /// A declaration no line of sysusers.d(5) holds.
        #[error("a declaration is none a line of sysusers.d(5) holds")]
        Refused(#[source] Error),
    }
}

/// A user, resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Resolved {
    user: User,
    gid: u32,
    /// The declaration that makes it, by its place among them.
    by: usize,
}

/// A group, resolved: its name, its gid, and the declaration that makes
/// it, by its place among them.
type Group = (String, u32, usize);

/// One account or group the declarations make ([`Accounts::users`],
/// [`Accounts::groups`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Made<'a> {
    /// Its name.
    pub name: &'a str,
    /// Its uid or gid.
    pub id: u32,
    /// The declaration that makes it, by its place among those resolved:
    /// a `g` line, or the `u` line of the user whose own group it is --
    /// the first, where a second is the same again.
    pub by: usize,
}

/// Declarations resolved into one set of accounts: every user with its
/// group's id, every group with its members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accounts {
    /// The groups, in the order `systemd-sysusers` makes them.
    groups: Vec<Group>,
    /// The users, in their declarations' order.
    users: Vec<Resolved>,
    /// Each group's members, by the group's name.
    members: BTreeMap<String, BTreeSet<String>>,
}

/// The four databases, as their files' texts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Databases {
    /// `/etc/passwd`.
    pub passwd: String,
    /// `/etc/group`.
    pub group: String,
    /// `/etc/shadow`.
    pub shadow: String,
    /// `/etc/gshadow`.
    pub gshadow: String,
}

impl Databases {
    /// Each file's path, its mode as `systemd-sysusers` leaves it -- the
    /// two shadow files readable by root alone -- and its text.
    #[must_use]
    pub fn files(&self) -> [(&'static str, u32, &str); 4] {
        [
            ("/etc/passwd", 0o644, &self.passwd),
            ("/etc/group", 0o644, &self.group),
            ("/etc/shadow", 0o000, &self.shadow),
            ("/etc/gshadow", 0o000, &self.gshadow),
        ]
    }
}

impl Accounts {
    /// The accounts `declarations` make, in their order: what the files of
    /// `/usr/lib/sysusers.d/` declare, read in the order of their names.
    ///
    /// # Errors
    ///
    /// [`Unresolved`]: a declaration [`read`] would not give, a name
    /// declared twice differently, an id two users or two groups are given,
    /// a group or a member no declaration makes.
    pub fn resolve(declarations: &[Declaration]) -> Result<Self, Unresolved> {
        let mut seen: Vec<&Declaration> = Vec::new();
        let mut groups: Vec<Group> = Vec::new();
        let mut users: Vec<(&User, usize)> = Vec::new();
        let mut memberships: Vec<(&str, &str)> = Vec::new();
        for (by, declaration) in declarations.iter().enumerate() {
            if seen.contains(&declaration) {
                continue;
            }
            declaration.admitted().map_err(Unresolved::Refused)?;
            seen.push(declaration);
            match declaration {
                Declaration::Group { name, gid } => {
                    if groups.iter().any(|(other, _, _)| other == name) {
                        return Err(Unresolved::Twice(name.clone()));
                    }
                    claim(&groups, name, *gid)?;
                    groups.push((name.clone(), *gid, by));
                }
                Declaration::User(user) => {
                    if users.iter().any(|(other, _)| other.name == user.name) {
                        return Err(Unresolved::Twice(user.name.clone()));
                    }
                    users.push((user, by));
                }
                Declaration::Member { user, group } => memberships.push((user, group)),
            }
        }
        let declared_groups = groups.clone();
        let mut resolved: Vec<Resolved> = Vec::new();
        for (user, by) in users {
            if let Some(other) = resolved.iter().find(|other| other.user.uid == user.uid) {
                return Err(Unresolved::Shared(
                    other.user.name.clone(),
                    user.name.clone(),
                    user.uid,
                ));
            }
            let named = |name: &str| groups.iter().find(|(group, _, _)| group == name);
            let gid = match &user.group {
                Primary::Own => {
                    if let Some((_, gid, _)) = named(&user.name) {
                        *gid
                    } else {
                        claim(&groups, &user.name, user.uid)?;
                        groups.push((user.name.clone(), user.uid, by));
                        user.uid
                    }
                }
                Primary::Id(gid) => groups
                    .iter()
                    .find(|(_, id, _)| id == gid)
                    .map(|(_, id, _)| *id)
                    .ok_or_else(|| Unresolved::NoGroup(user.name.clone(), gid.to_string()))?,
                // As systemd-sysusers, which looks a group's name up among
                // the `g` lines alone: another user's own group is none.
                Primary::Named(group) => declared_groups
                    .iter()
                    .find(|(name, _, _)| name == group)
                    .map(|(_, gid, _)| *gid)
                    .ok_or_else(|| Unresolved::NoGroup(user.name.clone(), group.clone()))?,
            };
            resolved.push(Resolved {
                user: user.clone(),
                gid,
                by,
            });
        }
        let mut members: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (user, group) in memberships {
            if !resolved.iter().any(|other| other.user.name == user) {
                return Err(Unresolved::NoUser(user.to_owned(), group.to_owned()));
            }
            if !groups.iter().any(|(name, _, _)| name == group) {
                return Err(Unresolved::NoGroup(user.to_owned(), group.to_owned()));
            }
            members
                .entry(group.to_owned())
                .or_default()
                .insert(user.to_owned());
        }
        // `groups` holds the order `systemd-sysusers` writes by
        // construction: the declared groups, pushed first in the order of
        // their declarations, then the users' own groups, pushed in the
        // order of the users.
        Ok(Self {
            groups,
            users: resolved,
            members,
        })
    }

    /// The uid of the user `name`.
    #[must_use]
    pub fn uid(&self, name: &str) -> Option<u32> {
        self.users
            .iter()
            .find(|resolved| resolved.user.name == name)
            .map(|resolved| resolved.user.uid)
    }

    /// The gid of the group `name`.
    #[must_use]
    pub fn gid(&self, name: &str) -> Option<u32> {
        self.groups
            .iter()
            .find(|(group, _, _)| group == name)
            .map(|(_, gid, _)| *gid)
    }

    /// Every user, in its declarations' order: its name, its uid, and the
    /// declaration that makes it.
    pub fn users(&self) -> impl Iterator<Item = Made<'_>> {
        self.users.iter().map(|resolved| Made {
            name: &resolved.user.name,
            id: resolved.user.uid,
            by: resolved.by,
        })
    }

    /// Every group, in the order `systemd-sysusers` makes them: its name,
    /// its gid, and the declaration that makes it -- a user's own group
    /// the user's.
    pub fn groups(&self) -> impl Iterator<Item = Made<'_>> {
        self.groups.iter().map(|(name, id, by)| Made {
            name,
            id: *id,
            by: *by,
        })
    }

    /// The four databases, as `systemd-sysusers --root` writes them into a
    /// tree that has none, with `SOURCE_DATE_EPOCH` set to `epoch`: the
    /// shadow files' date of the last change is its day.
    #[must_use]
    pub fn databases(&self, epoch: u64) -> Databases {
        let day = epoch / 86_400;
        let mut databases = Databases {
            passwd: String::new(),
            group: String::new(),
            shadow: String::new(),
            gshadow: String::new(),
        };
        for (name, gid, _) in &self.groups {
            let members = self.members.get(name).map_or_else(String::new, |members| {
                members
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            });
            let _ = writeln!(databases.group, "{name}:x:{gid}:{members}");
            let _ = writeln!(databases.gshadow, "{name}:!*::{members}");
        }
        for Resolved { user, gid, .. } in &self.users {
            let shell =
                user.shell
                    .as_deref()
                    .unwrap_or(if user.uid == 0 { ROOT_SHELL } else { NO_LOGIN });
            let _ = writeln!(
                databases.passwd,
                "{}:x:{}:{gid}:{}:{}:{shell}",
                user.name,
                user.uid,
                user.gecos.as_deref().unwrap_or_default(),
                user.home.as_deref().unwrap_or(HOME),
            );
            // Root's password is not yet given (systemd's `!unprovisioned`,
            // chosen by the name, as its shell is by the id); every other
            // account has none.
            let password = if user.name == "root" {
                "!unprovisioned"
            } else {
                "!*"
            };
            let expired = if user.locked { "1" } else { "" };
            let _ = writeln!(
                databases.shadow,
                "{}:{password}:{day}:::::{expired}:",
                user.name
            );
        }
        databases
    }
}

/// Whether `gid` is free for the group `name` among `groups`.
fn claim(groups: &[Group], name: &str, gid: u32) -> Result<(), Unresolved> {
    match groups.iter().find(|(_, id, _)| *id == gid) {
        Some((other, _, _)) => Err(Unresolved::Shared(other.clone(), name.to_owned(), gid)),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Accounts, Databases, Declaration, Error, Primary, Refused, Unresolved, User, admitted_id,
        admitted_name, fields, read,
    };

    fn accounts(text: &str) -> Result<Accounts, Unresolved> {
        Accounts::resolve(&read(text).expect("declarations"))
    }

    fn error(line: &str) -> Error {
        read(line).expect_err(line).error
    }

    /// Requirement: a line is split as `systemd-sysusers` splits it (M24.3:
    /// the image's databases equal what it writes). Technique: equivalence
    /// partitioning over blanks, both quotes and the backslash. Oracle:
    /// systemd's `extract_first_word` with `EXTRACT_UNQUOTE`.
    #[test]
    fn a_line_is_split_at_blanks_with_quotes_kept_whole_and_backslashes_taken() {
        let split = |line: &str| fields(line).expect(line);
        assert_eq!(split("u  a\t1"), ["u", "a", "1"]);
        assert_eq!(
            split("u a 1 \"Super User\" /root"),
            ["u", "a", "1", "Super User", "/root"]
        );
        assert_eq!(split("u a 1 'x y'z"), ["u", "a", "1", "x yz"]);
        assert_eq!(split(r#"u a 1 "a \"b\" c""#), ["u", "a", "1", r#"a "b" c"#]);
        assert_eq!(split(r"u a 1 x\ y"), ["u", "a", "1", "x y"]);
        assert_eq!(split("u a 1 \"\""), ["u", "a", "1", ""]);
        assert_eq!(fields("u a \"1"), Err(Error::Unterminated));
        assert_eq!(fields("u a 1\\"), Err(Error::Unterminated));
    }

    /// Requirement: the declarations the base takes are read into their
    /// fields, comments and empty lines declare nothing. Technique:
    /// equivalence partitioning by type. Oracle: sysusers.d(5).
    #[test]
    fn each_type_is_read_into_its_fields() {
        let text = "# the superuser\n\ng root 0 - -\nu root 0:0 \"Super User\" /root\n\
                    u! nobody 65534:nogroup - - /usr/sbin/nologin\nu svc 120:7\nm svc root\n";
        let read = read(text).expect("declarations");
        assert_eq!(
            read,
            [
                Declaration::Group {
                    name: "root".to_owned(),
                    gid: 0
                },
                Declaration::User(User {
                    name: "root".to_owned(),
                    uid: 0,
                    group: Primary::Id(0),
                    gecos: Some("Super User".to_owned()),
                    home: Some("/root".to_owned()),
                    shell: None,
                    locked: false,
                }),
                Declaration::User(User {
                    name: "nobody".to_owned(),
                    uid: 65_534,
                    group: Primary::Named("nogroup".to_owned()),
                    gecos: None,
                    home: None,
                    shell: Some("/usr/sbin/nologin".to_owned()),
                    locked: true,
                }),
                Declaration::User(User {
                    name: "svc".to_owned(),
                    uid: 120,
                    group: Primary::Id(7),
                    gecos: None,
                    home: None,
                    shell: None,
                    locked: false,
                }),
                Declaration::Member {
                    user: "svc".to_owned(),
                    group: "root".to_owned()
                },
            ]
        );
    }

    /// Requirement: what depends on the tree or the machine is refused,
    /// and so is what systemd refuses (closed shapes, decision 0282).
    /// Technique: one case per refusal, at the boundaries of names and ids.
    /// Oracle: sysusers.d(5) and systemd's `valid_user_group_name`,
    /// `uid_is_valid`.
    #[test]
    fn what_is_no_fixed_declaration_is_refused_with_its_reason() {
        assert_eq!(error("x a 1"), Error::Type("x".to_owned()));
        assert_eq!(error("\u{b}u a 1"), Error::Type("\u{b}u".to_owned()));
        assert_eq!(read(" \t# indented\n").map(|read| read.len()), Ok(0));
        assert_eq!(error("r - 500-900"), Error::Range);
        assert_eq!(error("u"), Error::Missing("name"));
        assert_eq!(error("g a"), Error::Missing("id"));
        assert_eq!(error("u a -"), Error::Unfixed("-".to_owned()));
        assert_eq!(
            error("u a /usr/bin/x"),
            Error::Unfixed("/usr/bin/x".to_owned())
        );
        assert_eq!(error("u a :5"), Error::Unfixed(String::new()));
        assert_eq!(error("u a 65535"), Error::Id("65535".to_owned()));
        assert_eq!(error("g a 4294967295"), Error::Id("4294967295".to_owned()));
        assert_eq!(error("g a 4294967296"), Error::Id("4294967296".to_owned()));
        assert_eq!(error("g a +4"), Error::Id("+4".to_owned()));
        assert_eq!(read("g a 4294967294").map(|read| read.len()), Ok(1));
        assert_eq!(error("g a 1 x"), Error::Unexpected("GECOS"));
        assert_eq!(error("m a b - /x"), Error::Unexpected("home"));
        assert_eq!(error("g a 1 - - /bin/sh"), Error::Unexpected("shell"));
        assert_eq!(read("g a 1 - - -").map(|read| read.len()), Ok(1));
        assert_eq!(error("u a 1 - - - x"), Error::Trailing(7));
        assert_eq!(error("u %u 1"), Error::Specifier("%u".to_owned()));
        assert_eq!(error("u 1a 1"), Error::Name("1a".to_owned()));
        assert_eq!(error("u a.b 1"), Error::Name("a.b".to_owned()));
        assert_eq!(error("m a 1x"), Error::Name("1x".to_owned()));
        assert_eq!(error("u a 1:b.c"), Error::Name("b.c".to_owned()));
        // systemd's strict rule (`crate::name::Rule::Systemd`): Debian's
        // `_apt` and `nobody` are names, 32 bytes are one too many.
        assert!(read("u _apt 42").is_ok());
        assert!(read("u nobody 65534").is_ok());
        let longest = "a".repeat(31);
        assert!(read(&format!("g {longest} 1")).is_ok());
        assert_eq!(
            error(&format!("g a{longest} 1")),
            Error::Name(format!("a{longest}"))
        );
        assert_eq!(error("u a 1 a:b"), Error::Gecos("a:b".to_owned()));
        assert_eq!(error("u a 1 \"a\tb\""), Error::Gecos("a\tb".to_owned()));
        assert_eq!(
            error("u a 1 - home"),
            Error::Path("home".to_owned(), "home")
        );
        assert_eq!(
            error("u a 1 - /a//b"),
            Error::Path("/a//b".to_owned(), "home")
        );
        assert_eq!(
            error("u a 1 - /a/../b"),
            Error::Path("/a/../b".to_owned(), "home")
        );
        assert_eq!(error("u a 1 - / sh"), Error::Path("sh".to_owned(), "shell"));
        assert_eq!(
            error("u a 1 - / /bin:x"),
            Error::Path("/bin:x".to_owned(), "shell")
        );
        let refused = read("g a 1\n\nu b -\n").expect_err("the third line");
        assert_eq!(
            refused,
            Refused {
                line: 3,
                error: Error::Unfixed("-".to_owned())
            }
        );
        assert_eq!(refused.to_string(), "its line 3 is no declaration");
    }

    /// Requirement: every refusal says what is wrong in words (the
    /// configuration principles: an error names the rule). Technique: one
    /// case per refusal. Oracle: the refusal's own sense.
    #[test]
    fn every_refusal_says_its_rule() {
        for (error, says) in [
            (Error::Unterminated, "quote is not closed"),
            (
                Error::Type("x".to_owned()),
                "\"x\" is no type of sysusers.d(5)",
            ),
            (Error::Range, "a range (r) is not taken"),
            (Error::Missing("id"), "the id field is missing"),
            (Error::Trailing(7), "7 fields are more"),
            (Error::Unexpected("home"), "the home field is set"),
            (Error::Name("1".to_owned()), "\"1\" is no account name"),
            (Error::Unfixed("-".to_owned()), "\"-\" is no fixed id"),
            (Error::Id("65535".to_owned()), "\"65535\" is no id"),
            (Error::Specifier("%u".to_owned()), "holds a specifier"),
            (Error::Gecos("a:b".to_owned()), "is no description"),
            (Error::Path("x".to_owned(), "shell"), "\"x\" is no shell"),
        ] {
            assert!(error.to_string().contains(says), "{says}");
        }
        for (unresolved, says) in [
            (Unresolved::Twice("a".to_owned()), "a is declared twice"),
            (
                Unresolved::NoGroup("a".to_owned(), "g".to_owned()),
                "the group g of a is declared nowhere",
            ),
            (
                Unresolved::NoUser("a".to_owned(), "g".to_owned()),
                "a, a member of g, is declared nowhere",
            ),
        ] {
            assert!(unresolved.to_string().contains(says), "{says}");
        }
    }

    /// Requirement: declarations resolve into one set of accounts or are
    /// refused where `systemd-sysusers` would allocate, merge or make what
    /// was not declared. Technique: one case per conflict. Oracle:
    /// sysusers.d(5) and the base's rule of fixed ids (M24.3).
    #[test]
    fn declarations_that_do_not_make_one_set_of_fixed_accounts_are_refused() {
        assert_eq!(
            accounts("g a 1\ng a 2\n"),
            Err(Unresolved::Twice("a".to_owned()))
        );
        assert_eq!(
            accounts("u a 1\nu a 2\n"),
            Err(Unresolved::Twice("a".to_owned()))
        );
        assert_eq!(
            accounts("g a 1\ng b 1\n"),
            Err(Unresolved::Shared("a".to_owned(), "b".to_owned(), 1))
        );
        assert_eq!(
            accounts("u a 1\nu b 1\n"),
            Err(Unresolved::Shared("a".to_owned(), "b".to_owned(), 1))
        );
        assert_eq!(
            accounts("g b 1\nu a 1\n"),
            Err(Unresolved::Shared("b".to_owned(), "a".to_owned(), 1))
        );
        assert_eq!(
            accounts("u a 1:7\n"),
            Err(Unresolved::NoGroup("a".to_owned(), "7".to_owned()))
        );
        assert_eq!(
            accounts("u a 1:b\n"),
            Err(Unresolved::NoGroup("a".to_owned(), "b".to_owned()))
        );
        assert_eq!(
            accounts("g g 1\nm a g\n"),
            Err(Unresolved::NoUser("a".to_owned(), "g".to_owned()))
        );
        assert_eq!(
            accounts("u a 1\nm a g\n"),
            Err(Unresolved::NoGroup("a".to_owned(), "g".to_owned()))
        );
        assert_eq!(
            accounts("u a 1\nu b 2:a\n"),
            Err(Unresolved::NoGroup("b".to_owned(), "a".to_owned()))
        );
        let same = accounts("g a 1\nu a 1\ng a 1\nu a 1\n").expect("the same twice");
        assert_eq!(same, accounts("g a 1\nu a 1\n").expect("once"));
        assert_eq!(
            Unresolved::Shared("a".to_owned(), "b".to_owned(), 1).to_string(),
            "a and b are given one id, 1"
        );
    }

    /// Requirement: each account and group resolved names the declaration
    /// that makes it, so that what a base fixes is said by its one
    /// resolution, not worked out a second time (the review of
    /// recipeaccounts, finding 2). Technique: a worked example over each
    /// way a name is made -- a `g` line, a `u` line, a user's own group
    /// where no `g` line names it, a `g` line that does, a declaration
    /// given again the same. Oracle: sysusers.d(5), the lines' places.
    #[test]
    fn each_name_resolved_names_the_declaration_that_makes_it() {
        let accounts = accounts(
            "u ada 1000\n\
             g wheel 10\n\
             u bob 1001\n\
             g ada 1000\n\
             g wheel 10\n\
             u carl 1002:wheel\n",
        )
        .expect("one set");
        let made = |made: super::Made<'_>| (made.name.to_owned(), made.id, made.by);
        assert_eq!(
            accounts.users().map(made).collect::<Vec<_>>(),
            [
                ("ada".to_owned(), 1000, 0),
                ("bob".to_owned(), 1001, 2),
                ("carl".to_owned(), 1002, 5),
            ]
        );
        assert_eq!(
            accounts.groups().map(made).collect::<Vec<_>>(),
            [
                ("wheel".to_owned(), 10, 1),
                ("ada".to_owned(), 1000, 3),
                ("bob".to_owned(), 1001, 2),
            ]
        );
    }

    /// Verifies: REQ-RESOURCE-59. Technique: boundary, partition. Oracle:
    /// specification.
    ///
    /// What a declaration made other than by reading a line -- as the
    /// accounts' composer makes a contribution's -- may name and fix, as
    /// [`read`] takes it: a name of systemd's strict form, at most 31 bytes;
    /// an id but 65535 and 4294967295.
    #[test]
    fn a_declaration_made_is_held_to_what_a_line_may_say() {
        assert_eq!(admitted_name(&"a".repeat(31)), Ok(()));
        assert_eq!(
            admitted_name(&"a".repeat(32)),
            Err(Error::Name("a".repeat(32)))
        );
        for refused in ["1a", "a@b", "a.b", "", "-a"] {
            assert_eq!(admitted_name(refused), Err(Error::Name(refused.to_owned())));
        }
        for (id, admitted) in [(0, true), (65_534, true), (65_535, false), (65_536, true)] {
            assert_eq!(admitted_id(id).is_ok(), admitted, "{id}");
        }
        assert_eq!(
            admitted_id(u32::MAX),
            Err(Error::Id("4294967295".to_owned()))
        );
    }

    /// Verifies: REQ-RESOURCE-59. Technique: partition. Oracle:
    /// specification.
    ///
    /// Each field of each kind of declaration made other than by reading a
    /// line, refused where [`read`] would refuse it, by itself and by
    /// [`Accounts::resolve`].
    #[test]
    fn each_field_of_a_declaration_made_is_held_to_its_rule() {
        let user = |change: &dyn Fn(&mut User)| {
            let mut user = User {
                name: "a".to_owned(),
                uid: 7,
                group: Primary::Own,
                gecos: Some("A".to_owned()),
                home: Some("/home/a".to_owned()),
                shell: Some("/bin/sh".to_owned()),
                locked: false,
            };
            change(&mut user);
            Declaration::User(user)
        };
        assert_eq!(user(&|_| ()).admitted(), Ok(()));
        for (declaration, error) in [
            (
                user(&|user| user.name = "a@b".to_owned()),
                Error::Name("a@b".to_owned()),
            ),
            (
                user(&|user| user.uid = 65_535),
                Error::Id("65535".to_owned()),
            ),
            (
                user(&|user| user.group = Primary::Id(u32::MAX)),
                Error::Id("4294967295".to_owned()),
            ),
            (
                user(&|user| user.group = Primary::Named("1".to_owned())),
                Error::Name("1".to_owned()),
            ),
            (
                user(&|user| user.gecos = Some("a:b".to_owned())),
                Error::Gecos("a:b".to_owned()),
            ),
            (
                user(&|user| user.home = Some("home".to_owned())),
                Error::Path("home".to_owned(), "home"),
            ),
            (
                user(&|user| user.shell = Some("/bin/../sh".to_owned())),
                Error::Path("/bin/../sh".to_owned(), "shell"),
            ),
            (
                Declaration::Group {
                    name: "a b".to_owned(),
                    gid: 7,
                },
                Error::Name("a b".to_owned()),
            ),
            (
                Declaration::Group {
                    name: "g".to_owned(),
                    gid: u32::MAX,
                },
                Error::Id("4294967295".to_owned()),
            ),
            (
                Declaration::Member {
                    user: "1".to_owned(),
                    group: "g".to_owned(),
                },
                Error::Name("1".to_owned()),
            ),
            (
                Declaration::Member {
                    user: "a".to_owned(),
                    group: "1".to_owned(),
                },
                Error::Name("1".to_owned()),
            ),
        ] {
            assert_eq!(
                declaration.admitted(),
                Err(error.clone()),
                "{declaration:?}"
            );
            assert_eq!(
                Accounts::resolve(&[declaration]),
                Err(Unresolved::Refused(error))
            );
        }
        for admitted in [
            user(&|user| user.group = Primary::Id(7)),
            user(&|user| user.group = Primary::Named("g".to_owned())),
            user(&|user| {
                user.gecos = None;
                user.home = None;
                user.shell = None;
            }),
        ] {
            assert_eq!(admitted.admitted(), Ok(()), "{admitted:?}");
        }
        assert_eq!(
            Unresolved::Refused(Error::Name("1".to_owned())).to_string(),
            "a declaration is none a line of sysusers.d(5) holds"
        );
    }

    /// Requirement: the four databases are written as `systemd-sysusers
    /// --root` writes them into an empty tree. Technique: a worked example
    /// covering each rule of order and default. Oracle: the files
    /// systemd-sysusers 257 wrote from these lines on a build VM
    /// (2026-12-24; the oracle test of `atomos_engine::base` holds it anew).
    #[test]
    fn the_databases_are_written_in_sysusers_order_with_its_defaults() {
        let accounts = accounts(
            "u root 0 \"Super User\" /root\ng nobody 65534\nu nobody 65534:65534 \"Kernel Overflow User\"\n\
             g zz 7\nu zz 70\ng tty 5\nu! messagebus 101 \"System Message Bus\"\n\
             u svc 120:tty \"A \\\"quoted\\\" one\" /var/lib/svc /usr/bin/false\nu plain 130 - - -\n\
             g grp 300\nm svc grp\nm messagebus grp\nm root grp\nm plain grp\n",
        )
        .expect("accounts");
        let Databases {
            passwd,
            group,
            shadow,
            gshadow,
        } = accounts.databases(1_766_000_000);
        assert_eq!(
            passwd,
            "root:x:0:0:Super User:/root:/bin/sh\n\
             nobody:x:65534:65534:Kernel Overflow User:/:/usr/sbin/nologin\n\
             zz:x:70:7::/:/usr/sbin/nologin\n\
             messagebus:x:101:101:System Message Bus:/:/usr/sbin/nologin\n\
             svc:x:120:5:A \"quoted\" one:/var/lib/svc:/usr/bin/false\n\
             plain:x:130:130::/:/usr/sbin/nologin\n"
        );
        assert_eq!(
            group,
            "nobody:x:65534:\nzz:x:7:\ntty:x:5:\ngrp:x:300:messagebus,plain,root,svc\n\
             root:x:0:\nmessagebus:x:101:\nplain:x:130:\n"
        );
        assert_eq!(
            shadow,
            "root:!unprovisioned:20439::::::\nnobody:!*:20439::::::\nzz:!*:20439::::::\n\
             messagebus:!*:20439:::::1:\nsvc:!*:20439::::::\nplain:!*:20439::::::\n"
        );
        assert_eq!(
            gshadow,
            "nobody:!*::\nzz:!*::\ntty:!*::\ngrp:!*::messagebus,plain,root,svc\nroot:!*::\n\
             messagebus:!*::\nplain:!*::\n"
        );
        // Each user's primary group is its passwd line's above.
        assert_eq!(
            accounts
                .users()
                .map(|made| (made.name, made.id))
                .collect::<Vec<_>>(),
            [
                ("root", 0),
                ("nobody", 65_534),
                ("zz", 70),
                ("messagebus", 101),
                ("svc", 120),
                ("plain", 130)
            ]
        );
        assert_eq!(
            accounts
                .groups()
                .map(|made| (made.name, made.id))
                .collect::<Vec<_>>(),
            [
                ("nobody", 65_534),
                ("zz", 7),
                ("tty", 5),
                ("grp", 300),
                ("root", 0),
                ("messagebus", 101),
                ("plain", 130)
            ]
        );
        assert_eq!(accounts.uid("svc"), Some(120));
        assert_eq!(accounts.uid("tty"), None);
        assert_eq!(accounts.gid("tty"), Some(5));
        assert_eq!(accounts.gid("svc"), None);
        let databases = accounts.databases(0);
        assert_eq!(
            databases.files().map(|(path, mode, _)| (path, mode)),
            [
                ("/etc/passwd", 0o644),
                ("/etc/group", 0o644),
                ("/etc/shadow", 0),
                ("/etc/gshadow", 0)
            ]
        );
        assert!(databases.shadow.starts_with("root:!unprovisioned:0:"));
        let renamed = Accounts::resolve(&read("u root 5\nu admin 0\n").expect("declarations"))
            .expect("accounts")
            .databases(0);
        assert_eq!(
            renamed.shadow,
            "root:!unprovisioned:0::::::\nadmin:!*:0::::::\n"
        );
        assert!(renamed.passwd.ends_with("admin:x:0:0::/:/bin/sh\n"));
    }

    mod properties {
        use proptest::prelude::*;

        use super::super::{Accounts, Declaration, Primary, User};
        use crate::Database;

        fn declarations() -> impl Strategy<Value = Vec<Declaration>> {
            proptest::collection::btree_map("[a-z_][a-z0-9_-]{0,8}", 0..60_000_u32, 1..12).prop_map(
                |named| {
                    named
                        .into_iter()
                        .enumerate()
                        .map(|(index, (name, id))| {
                            let id = id + u32::try_from(index).unwrap_or(0) * 60_000;
                            if index % 3 == 0 {
                                Declaration::Group { name, gid: id }
                            } else {
                                Declaration::User(User {
                                    name,
                                    uid: id,
                                    group: Primary::Own,
                                    gecos: Some("A, B".to_owned()),
                                    home: None,
                                    shell: None,
                                    locked: index % 2 == 0,
                                })
                            }
                        })
                        .collect()
                },
            )
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Requirement: every database written is one the account
            /// databases' reader takes whole (decision 0290). Technique:
            /// property over random fixed declarations. Oracle:
            /// `Database::check`, and each user's ids read back equal to
            /// what `Accounts::uid` and `Accounts::gid` say.
            #[test]
            fn every_database_written_is_read_back_whole(declarations in declarations()) {
                let accounts = Accounts::resolve(&declarations).expect("distinct ids");
                let databases = accounts.databases(1_766_000_000);
                prop_assert!(Database::Passwd.check(&databases.passwd).is_ok());
                prop_assert!(Database::Group.check(&databases.group).is_ok());
                for identity in Database::Passwd.identities(&databases.passwd) {
                    prop_assert_eq!(accounts.uid(identity.name), Some(identity.id));
                }
                for identity in Database::Group.identities(&databases.group) {
                    prop_assert_eq!(accounts.gid(identity.name), Some(identity.id));
                }
                prop_assert_eq!(databases.shadow.lines().count(), databases.passwd.lines().count());
                prop_assert_eq!(databases.gshadow.lines().count(), databases.group.lines().count());
            }
        }
    }
}
