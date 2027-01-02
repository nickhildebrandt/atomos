// SPDX-License-Identifier: Apache-2.0

//! Who may sign in on a machine (D-20261229-2201-2, D-20261229-2325): one
//! judgement, [`may_sign_in`], asked at every way in of the machine's one
//! table ([`Table`]) -- the build's compilation of the project's roles
//! that name the machine -- and of the person's memberships there.
//!
//! **Signing in is a permission of a role** (Q-356, [decision 0388]): a
//! role names the images, sites and machines its people may sign in on,
//! and who holds it is a group's membership, the one relation an access
//! review reads -- the groups the project's file gives the role where no
//! plane runs Identity, and Identity's assignment where one does. The
//! answer, in this order:
//!
//! 1. **An administrator signs in where root is theirs**, whatever the
//!    roles say, and nowhere else by being one: the rights the credential
//!    they present holds on the machine, judged by the one function that
//!    decides root, [`may_become_root`].
//! 2. **Where roles name the machine**, a person who is a member of a group
//!    holding one of them signs in, and nobody else.
//! 3. **Where none does**, every person of the project signs in on an
//!    image with a person's session, and its administrators alone on one
//!    without (D-20261229-2201-2).
//!
//! Whom the device is assigned to plays no part (D-20261229-2306-5: rights
//! are given in the services, never by devices; D-20261229-2242-2: the
//! assignment gives no right of any kind): neither the table nor the
//! person holds a holder, so no answer can turn on one. A laptop for one
//! person is a role that names it.
//!
//! The answer is its one ground ([`Ground`]): what admitted the person, or
//! what refuses them -- the roles that name the machine, each with its
//! file, its line and the groups that would admit. It is the crate's one
//! verdict ([`Ground::verdict`]) and one access record ([`Ground::record`])
//! alike.
//!
//! **The table** is a file of settings ([`atomos_setting_lines`], decision
//! 0367) the build writes into the image ([`IN_IMAGE`]) and every way in
//! reads, by [`Table::written`] and [`Table::read`]:
//!
//! ```text
//! # Written by atomos: who may sign in on this machine.
//! session person
//! role developers atomos.project.yaml:41 developers
//! role reception atomos.project.yaml:46 front-desk night-shift
//! ```
//!
//! `session` says whether the image opens a person's session (`person`) or
//! none (`none`); each `role` line a role that names the machine: its name,
//! where the project's file writes it, and the groups that hold it there,
//! none where Identity assigns it.
//!
//! [decision 0388]: ../../../docs/decisions/0388-atomos-identity-s-directory-model.md

use std::fmt;

use atomos_setting_lines::{Lines, Writer};
use atomos_vault::administrator::rights::{Held, may_become_root};

use crate::record::{Record, Source};
use crate::verdict::{Grade, Verdict};

/// Where the image carries its table.
pub const IN_IMAGE: &str = "/etc/atomos/sign-in";

/// The comment the table begins with.
const HEADER: &str = "Written by atomos: who may sign in on this machine.";

/// The setting that says the image's session.
const SESSION: &str = "session";

/// The setting of a role that names the machine.
const ROLE: &str = "role";

/// What the access record names as the verb of every judgement.
pub const VERB: &str = "sign in";

/// Whether the image opens a session for a person at its screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Session {
    /// It does: the atomos Desktop.
    Person,
    /// It opens none: whatever serves others, a kiosk, a machine with no
    /// screen of its own.
    None,
}

impl Session {
    /// Both, in the order the table's words list them.
    pub const ALL: [Self; 2] = [Self::Person, Self::None];

    /// The word the table writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::None => "none",
        }
    }
}

/// Where a file writes something: its path, a colon and its line.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Written {
    /// The file, as the project names it.
    pub file: String,
    /// Its line, from one.
    pub line: u64,
}

impl fmt::Display for Written {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.file, self.line)
    }
}

/// A role that names the machine.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Role {
    /// Its name in the project.
    pub name: String,
    /// Where the project's file writes it.
    pub at: Written,
    /// The groups that hold it on the machine: the project file's, where no
    /// plane runs Identity; none where Identity assigns it.
    pub groups: Vec<String>,
}

impl Role {
    /// The groups that hold it, in words.
    fn held_by(&self) -> String {
        match self.groups.as_slice() {
            [] => "no group holds it here".to_owned(),
            [group] => format!("held by the group {group}"),
            groups => format!("held by the groups {}", groups.join(", ")),
        }
    }
}

/// A machine's table: whether its image opens a person's session, and the
/// project's roles that name it, in the order the project writes them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Table {
    /// Whether the image opens a person's session.
    pub session: Session,
    /// The roles that name the machine.
    pub roles: Vec<Role>,
}

/// Why a table cannot be written as [`Table::read`] would read it back.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unwritable {
    /// A name, a file or a group that is empty or holds a space, or a file
    /// that holds a colon, which its line would not read apart from.
    #[error("the role {role:?} has a name, a file or a group that is no word of the table")]
    Word {
        /// The role.
        role: String,
    },
    /// A line of nought, which no file has.
    #[error("the role {role:?} is written at line 0, which no file has")]
    Line {
        /// The role.
        role: String,
    },
    /// A role written twice, which the reader refuses.
    #[error("the role {role:?} is written twice")]
    Repeated {
        /// The role.
        role: String,
    },
    /// What the form of the settings refuses.
    #[error("the table is no file of settings")]
    Lines(#[source] atomos_setting_lines::Unwritable),
}

/// Why a table does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// It is no file of settings, or says a setting wrong, twice or not at
    /// all.
    #[error("the table is no file of its settings")]
    Lines(#[source] atomos_setting_lines::Error),
    /// A `session` that is neither word.
    #[error("line {line} says a session that is neither person nor none")]
    Session {
        /// Its number, from one.
        line: usize,
    },
    /// A `role` that is no name, place and groups.
    #[error(
        "line {line} is no role: its name, its file and line apart by a colon, and its groups, \
         each apart by one space"
    )]
    Role {
        /// Its number, from one.
        line: usize,
    },
    /// A role said again.
    #[error("line {line} says the role {name:?} again")]
    Repeated {
        /// Its number, from one.
        line: usize,
        /// The role.
        name: String,
    },
}

impl Table {
    /// The table as the image carries it: its header, the session, then a
    /// line for each role.
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a role that would not read back as written.
    pub fn written(&self) -> Result<String, Unwritable> {
        let mut writer = Writer::default();
        writer
            .comment(HEADER)
            .and_then(|writer| writer.setting(SESSION, self.session.word()))
            .map_err(Unwritable::Lines)?;
        for (index, role) in self.roles.iter().enumerate() {
            if self
                .roles
                .iter()
                .take(index)
                .any(|before| before.name == role.name)
            {
                return Err(Unwritable::Repeated {
                    role: role.name.clone(),
                });
            }
            let word = |word: &String| !word.is_empty() && !word.contains(char::is_whitespace);
            let words = word(&role.name) && word(&role.at.file) && role.groups.iter().all(word);
            if !words || role.at.file.contains(':') {
                return Err(Unwritable::Word {
                    role: role.name.clone(),
                });
            }
            if role.at.line == 0 {
                return Err(Unwritable::Line {
                    role: role.name.clone(),
                });
            }
            let mut value = format!("{} {}", role.name, role.at);
            for group in &role.groups {
                value.push(' ');
                value.push_str(group);
            }
            writer.setting(ROLE, &value).map_err(Unwritable::Lines)?;
        }
        Ok(writer.finish())
    }

    /// The table `text` says.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] at the first thing that does not read: the form of
    /// the settings, the session, or a role.
    pub fn read(text: &[u8]) -> Result<Self, Unreadable> {
        let mut lines: Lines<'_> = atomos_setting_lines::read(text).map_err(Unreadable::Lines)?;
        let said = lines.one(SESSION).map_err(Unreadable::Lines)?;
        let session = Session::ALL
            .into_iter()
            .find(|session| session.word() == said.value)
            .ok_or(Unreadable::Session { line: said.line })?;
        let mut roles: Vec<Role> = Vec::new();
        for setting in lines.each(ROLE) {
            let role = role(setting.value).ok_or(Unreadable::Role { line: setting.line })?;
            if roles.iter().any(|known| known.name == role.name) {
                return Err(Unreadable::Repeated {
                    line: setting.line,
                    name: role.name,
                });
            }
            roles.push(role);
        }
        lines.end().map_err(Unreadable::Lines)?;
        Ok(Self { session, roles })
    }
}

/// The role a `role` line's value says: its words apart by one space each,
/// the second a file and a line apart by its one colon -- each word as the
/// writer writes one, so that what reads is written back the same.
fn role(value: &str) -> Option<Role> {
    let mut words = value.split(' ');
    let name = words.next()?;
    let (file, digits) = words.next()?.split_once(':')?;
    let groups: Vec<String> = words.map(str::to_owned).collect();
    // The line as the writer writes it: decimal digits alone, no sign and
    // no leading nought, and never nought itself.
    let line: u64 = digits.parse().ok().filter(|line| *line > 0)?;
    let canonical = line.to_string() == digits;
    let word = |word: &str| !word.is_empty() && !word.contains(char::is_whitespace);
    let words = word(name) && word(file) && groups.iter().all(|group| word(group));
    (canonical && words).then(|| Role {
        name: name.to_owned(),
        at: Written {
            file: file.to_owned(),
            line,
        },
        groups,
    })
}

/// A person who would sign in, as the way in knows them: their account,
/// and the groups they are a member of on the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Person<'a> {
    /// Their account.
    pub account: &'a str,
    /// The groups they are a member of.
    pub memberships: &'a [String],
}

/// What an answer rests on: one ground, which admits or refuses. A way in
/// asks it what it admits, its verdict and its record, never its kind, so
/// that where the machine holds memberships from Identity the judgement
/// gains their ground beside the project file's, and no way in changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ground<'t> {
    /// Admits: an administrator whose credential makes root theirs here.
    Administrator,
    /// Admits: a role that names the machine, held by a group the person
    /// is a member of.
    Role {
        /// The role.
        role: &'t Role,
        /// The group.
        group: &'t str,
    },
    /// Admits: no role names the machine, and its image opens a person's
    /// session -- every person of the project signs in.
    EveryPerson,
    /// Refuses: roles name the machine, and the person is a member of no
    /// group that holds one.
    NoRole {
        /// Every role that names the machine.
        roles: &'t [Role],
    },
    /// Refuses: no role names the machine, and its image opens no
    /// person's session -- its administrators alone sign in.
    AdministratorsAlone,
}

impl Ground<'_> {
    /// Whether it admits the person.
    #[must_use]
    pub const fn admits(&self) -> bool {
        match self {
            Self::Administrator | Self::Role { .. } | Self::EveryPerson => true,
            Self::NoRole { .. } | Self::AdministratorsAlone => false,
        }
    }

    /// Where it comes from, as the access record classes it: the project's
    /// roles and administrators, or the rule where nothing names the
    /// machine.
    #[must_use]
    pub const fn source(&self) -> Source {
        match self {
            Self::Administrator | Self::Role { .. } | Self::NoRole { .. } => Source::Project,
            Self::EveryPerson | Self::AdministratorsAlone => Source::Default,
        }
    }

    /// The crate's one verdict of it: allowed or refused, said whole as
    /// its reason.
    #[must_use]
    pub fn verdict<F>(&self) -> Verdict<F> {
        if self.admits() {
            Verdict::allow(self.to_string())
        } else {
            Verdict::refuse(self.to_string())
        }
    }

    /// The access record of the judgement of `account`'s sign-in by the
    /// way in `way` -- the screen, SSH: no question was put, so nobody was
    /// asked to be present.
    #[must_use]
    pub fn record(&self, account: &str, way: &str) -> Record {
        Record {
            subject: account.to_owned(),
            object: way.to_owned(),
            verb: VERB.to_owned(),
            verdict: if self.admits() {
                Grade::Allow
            } else {
                Grade::Refuse
            },
            source: self.source(),
            present: false,
        }
    }
}

impl fmt::Display for Ground<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Administrator => {
                formatter.write_str("an administrator to whom root on this machine is given")
            }
            Self::Role { role, group } => write!(
                formatter,
                "the role {} ({}) lets the group {group} sign in here",
                role.name, role.at
            ),
            Self::EveryPerson => formatter.write_str(
                "no role names this machine, whose image opens a person's session, so every person \
                 of the project signs in",
            ),
            Self::NoRole { roles } => {
                formatter.write_str("the roles that let people sign in here are ")?;
                for (index, role) in roles.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str("; ")?;
                    }
                    write!(formatter, "{} ({}, {})", role.name, role.at, role.held_by())?;
                }
                formatter.write_str(", and the person is a member of none of their groups")
            }
            Self::AdministratorsAlone => formatter.write_str(
                "no role names this machine, whose image opens no person's session, so its \
                 administrators alone sign in",
            ),
        }
    }
}

/// Whether `person` may sign in on the machine whose table is `machine`,
/// where the credential they present there holds `held` -- nothing, where
/// they present none: the one judgement of every way in, and its one
/// ground.
#[must_use]
pub fn may_sign_in<'t>(machine: &'t Table, person: &Person<'_>, held: &Held) -> Ground<'t> {
    if may_become_root(held) {
        return Ground::Administrator;
    }
    if machine.roles.is_empty() {
        return match machine.session {
            Session::Person => Ground::EveryPerson,
            Session::None => Ground::AdministratorsAlone,
        };
    }
    machine
        .roles
        .iter()
        .find_map(|role| {
            role.groups
                .iter()
                .find(|group| person.memberships.contains(group))
                .map(|group| Ground::Role { role, group })
        })
        .unwrap_or(Ground::NoRole {
            roles: &machine.roles,
        })
}
