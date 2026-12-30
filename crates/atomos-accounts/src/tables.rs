// SPDX-License-Identifier: MIT OR Apache-2.0

//! The four account databases of a tree as one value: the one reader of
//! an image's accounts and groups, and the one writer that adds to them
//! (decision 0290; roadmap M3.207).
//!
//! An image's accounts are four files -- passwd(5), group(5), shadow(5)
//! and gshadow(5) -- and they are one fact: an account in `/etc/passwd`
//! and not in `/etc/shadow` is one no tool agrees about. So they are read
//! together and added to together, never one file at a time.
//!
//! **Read whole, strictly.** Every line of `/etc/passwd` and `/etc/group`
//! but an empty one is an entry ([`crate::Database::check`]), and every
//! line of `/etc/gshadow` but an empty one has gshadow(5)'s four fields:
//! an account looked for past a line the reader cannot read would be
//! added a second time. `/etc/shadow` is carried as it is and never read
//! for anything: no question of a build is answered by a password field.
//!
//! **Added to, never rewritten.** What a tree's databases hold stays as it
//! is, byte for byte, line for line -- Debian's base, the accounts a
//! package's maintainer script made --, and what is added comes after it:
//! a group ([`Tables::with_group`]), an account ([`Tables::with_user`]),
//! and a member joined to a group in both of its halves, group(5)'s and
//! gshadow(5)'s ([`Tables::joined`]). Nothing is added with a password:
//! shadow(5)'s and gshadow(5)'s password field is `!`, which no hash can
//! produce, and every ageing field is empty -- an account with no password
//! has nothing to age.

use std::fmt;

use crate::{Database, Malformed, group, passwd};

/// Where the accounts are: passwd(5).
pub const PASSWD: &str = "/etc/passwd";

/// Where the groups are: group(5).
pub const GROUP: &str = "/etc/group";

/// Where the accounts' passwords would be: shadow(5).
pub const SHADOW: &str = "/etc/shadow";

/// Where the groups' passwords would be: gshadow(5).
pub const GSHADOW: &str = "/etc/gshadow";

/// The four files, in the order they are read and written.
pub const FILES: [&str; 4] = [PASSWD, GROUP, SHADOW, GSHADOW];

/// What a locked password field holds: a single `!`, which no hash can
/// produce, so that every tool that reads the file calls the account
/// locked.
const LOCKED: &str = "!";

/// Why a tree's databases do not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// A line of `/etc/passwd` or `/etc/group` that is no entry.
    #[error("{file}")]
    Entry {
        /// The file.
        file: &'static str,
        /// The line, and why it is none.
        #[source]
        source: Malformed,
    },
    /// A line of `/etc/gshadow` without gshadow(5)'s four fields.
    #[error(
        "{GSHADOW}: its line {line} has {fields} fields, and an entry of gshadow(5) has four \
         separated by colons"
    )]
    Shadow {
        /// The line's number, counted from one.
        line: usize,
        /// How many fields it has.
        fields: usize,
    },
    /// A database that is no file -- a directory, a link -- where a tree
    /// holds one: never read as no database at all.
    #[error("{file} is no file, and an account database is one")]
    NoFile {
        /// The database.
        file: &'static str,
    },
    /// A database that is no text.
    #[error("{file} is no text, and an account database is one")]
    Text {
        /// The database.
        file: &'static str,
    },
}

/// Why an entry cannot be added.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unwritten {
    /// A field that holds a colon or a line break: the databases end a
    /// field at the one and an entry at the other.
    #[error("{name}: the {field} {value:?} holds a colon or a line break, which ends a field")]
    Field {
        /// The account or group.
        name: String,
        /// Which field.
        field: &'static str,
        /// What it holds.
        value: String,
    },
    /// A line of the name in a database already: the line added would
    /// stand behind it, and every tool reads the first.
    #[error("{file} has a line of {name} already, which a line added would stand behind")]
    Held {
        /// The database.
        file: &'static str,
        /// The account or group.
        name: String,
    },
    /// A group to join that the databases do not hold.
    #[error("{member} joins {group}, and there is no such group")]
    Group {
        /// The group.
        group: String,
        /// The account that joins it.
        member: String,
    },
}

/// A tree's four account databases, read ([`Tables::read`]).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Tables {
    /// `/etc/passwd`.
    passwd: String,
    /// `/etc/group`.
    group: String,
    /// `/etc/shadow`, carried as it is.
    shadow: String,
    /// `/etc/gshadow`.
    gshadow: String,
}

/// The names and the counts of entries, never a password field (§5d rule
/// 48): a base's shadow(5) may hold a hash.
impl fmt::Debug for Tables {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tables")
            .field(
                "users",
                &self.users().map(|entry| entry.name).collect::<Vec<_>>(),
            )
            .field(
                "groups",
                &self.groups().map(|entry| entry.name).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl Tables {
    /// The four databases of a tree, from their files' texts -- an empty
    /// text for a file the tree has not got.
    ///
    /// # Errors
    ///
    /// [`Unread`] for a line of `/etc/passwd` or `/etc/group` that is no
    /// entry, or one of `/etc/gshadow` without its four fields.
    pub fn read(passwd: &str, group: &str, shadow: &str, gshadow: &str) -> Result<Self, Unread> {
        for (file, text, database) in [
            (PASSWD, passwd, Database::Passwd),
            (GROUP, group, Database::Group),
        ] {
            database
                .check(text)
                .map_err(|source| Unread::Entry { file, source })?;
        }
        if let Some((index, fields)) = gshadow
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.is_empty())
            .map(|(index, line)| (index, line.split(':').count()))
            .find(|(_, fields)| *fields != 4)
        {
            return Err(Unread::Shadow {
                line: index + 1,
                fields,
            });
        }
        Ok(Self {
            passwd: passwd.to_owned(),
            group: group.to_owned(),
            shadow: shadow.to_owned(),
            gshadow: gshadow.to_owned(),
        })
    }

    /// Every account, in the order of `/etc/passwd`'s lines.
    pub fn users(&self) -> impl Iterator<Item = passwd::Entry<'_>> {
        passwd::entries(&self.passwd)
    }

    /// Every group, in the order of `/etc/group`'s lines.
    pub fn groups(&self) -> impl Iterator<Item = group::Entry<'_>> {
        group::entries(&self.group)
    }

    /// The account `name`: the first of its name, as the C library's
    /// `files` source answers.
    #[must_use]
    pub fn user(&self, name: &str) -> Option<passwd::Entry<'_>> {
        self.users().find(|entry| entry.name == name)
    }

    /// The group `name`: the first of its name.
    #[must_use]
    pub fn group(&self, name: &str) -> Option<group::Entry<'_>> {
        self.groups().find(|entry| entry.name == name)
    }

    /// The first group whose id is `gid`: an account's own group by the id
    /// its entry names.
    #[must_use]
    pub fn group_of(&self, gid: u32) -> Option<group::Entry<'_>> {
        self.groups().find(|entry| entry.gid == gid)
    }

    /// Each file's path and its text, in [`FILES`]' order.
    #[must_use]
    pub fn files(&self) -> [(&'static str, &str); 4] {
        [
            (PASSWD, &self.passwd),
            (GROUP, &self.group),
            (SHADOW, &self.shadow),
            (GSHADOW, &self.gshadow),
        ]
    }

    /// The same, with the group `name` of `gid` after every line there is:
    /// its line of group(5) with no member, and its line of gshadow(5),
    /// locked.
    ///
    /// # Errors
    ///
    /// [`Unwritten::Field`] for a name that holds a colon or a line break;
    /// [`Unwritten::Held`] where group(5) or gshadow(5) has a line of the
    /// name already.
    pub fn with_group(mut self, name: &str, gid: u32) -> Result<Self, Unwritten> {
        written(name, "name", name)?;
        unheld(&[(GROUP, &self.group), (GSHADOW, &self.gshadow)], name)?;
        let line = group::Entry {
            name,
            password: "x",
            gid,
            member_list: "",
        };
        appended(&mut self.group, &line.to_string());
        appended(&mut self.gshadow, &format!("{name}:{LOCKED}::"));
        Ok(self)
    }

    /// The same, with the account `entry` after every line there is: its
    /// line of passwd(5) as `entry` writes it -- its password field `x`,
    /// whatever `entry` says, as shadow(5) holds it -- and its line of
    /// shadow(5), locked, every ageing field empty. Its group is
    /// [`Tables::with_group`]'s to add.
    ///
    /// # Errors
    ///
    /// [`Unwritten::Field`] for a field that holds a colon or a line break;
    /// [`Unwritten::Held`] where passwd(5) or shadow(5) has a line of the
    /// name already.
    pub fn with_user(mut self, entry: &passwd::Entry<'_>) -> Result<Self, Unwritten> {
        for (field, value) in [
            ("name", entry.name),
            ("comment", entry.gecos),
            ("home", entry.home),
            ("shell", entry.shell),
        ] {
            written(entry.name, field, value)?;
        }
        unheld(
            &[(PASSWD, &self.passwd), (SHADOW, &self.shadow)],
            entry.name,
        )?;
        let line = passwd::Entry {
            password: "x",
            ..*entry
        };
        appended(&mut self.passwd, &line.to_string());
        appended(&mut self.shadow, &format!("{}:{LOCKED}:::::::", entry.name));
        Ok(self)
    }

    /// The same, with `member` joined to the group `name` in both of its
    /// halves: after the members of its line of group(5), as `usermod -aG`
    /// writes them ([`group::joined`]), and of its line of gshadow(5),
    /// where it has one -- so that `grpck` holds the two to one answer.
    /// Every other line stays as it is.
    ///
    /// # Errors
    ///
    /// [`Unwritten::Group`] where there is no group `name`;
    /// [`Unwritten::Field`] for a member that holds a colon or a line
    /// break.
    pub fn joined(mut self, name: &str, member: &str) -> Result<Self, Unwritten> {
        written(member, "name", member)?;
        if self.group(name).is_none() {
            return Err(Unwritten::Group {
                group: name.to_owned(),
                member: member.to_owned(),
            });
        }
        self.group = rewritten(&self.group, |line| {
            let entry = group::read(line).ok().filter(|entry| entry.name == name)?;
            let member_list = group::joined(entry.member_list, member);
            Some(
                group::Entry {
                    member_list: &member_list,
                    ..entry
                }
                .to_string(),
            )
        });
        // A line of gshadow(5) is no line of group(5) -- its third field
        // is the group's administrators, no id -- and its members are the
        // last of its four fields.
        self.gshadow = rewritten(&self.gshadow, |line| {
            let fields: Vec<&str> = line.split(':').collect();
            let [group, password, administrators, members] = fields[..] else {
                return None;
            };
            (group == name).then(|| {
                format!(
                    "{group}:{password}:{administrators}:{}",
                    group::joined(members, member)
                )
            })
        });
        Ok(self)
    }
}

/// Refused where a database of `databases` has a line of `name` already:
/// a name's line is its first, so a second would stand behind it.
fn unheld(databases: &[(&'static str, &String)], name: &str) -> Result<(), Unwritten> {
    match databases.iter().find(|(_, text)| {
        text.lines()
            .any(|line| line.split(':').next() == Some(name))
    }) {
        Some(&(file, _)) => Err(Unwritten::Held {
            file,
            name: name.to_owned(),
        }),
        None => Ok(()),
    }
}

/// Refused where `value`, a field of `name`'s, would end a field or an
/// entry.
fn written(name: &str, field: &'static str, value: &str) -> Result<(), Unwritten> {
    if value.contains([':', '\n']) {
        return Err(Unwritten::Field {
            name: name.to_owned(),
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

/// `line` after what `text` holds, on a line of its own: a text that does
/// not end in a line break gets one first.
fn appended(text: &mut String, line: &str) {
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(line);
    text.push('\n');
}

/// `text` with every line `edit` answers written as it answers, and every
/// other line as it was; every line ends in a line break.
fn rewritten(text: &str, edit: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    for line in text.lines() {
        match edit(line) {
            Some(edited) => out.push_str(&edited),
            None => out.push_str(line),
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{GROUP, GSHADOW, PASSWD, SHADOW, Tables, Unread, Unwritten};
    use crate::{Error, Malformed, group, passwd};

    /// Debian's base as base-passwd and a package's maintainer script
    /// leave it, shortened: what the tables are added to.
    const PASSWD_TEXT: &str = "root:x:0:0:root:/root:/bin/bash\n\
                               messagebus:x:100:101::/nonexistent:/usr/sbin/nologin\n";
    const GROUP_TEXT: &str = "root:x:0:\nvideo:x:44:\nmessagebus:x:101:\n";
    const SHADOW_TEXT: &str = "root:*:20000:0:99999:7:::\nmessagebus:!:20000::::::\n";
    const GSHADOW_TEXT: &str = "root:*::\nvideo:*::\nmessagebus:!::\n";

    fn base() -> Tables {
        Tables::read(PASSWD_TEXT, GROUP_TEXT, SHADOW_TEXT, GSHADOW_TEXT).expect("it reads")
    }

    fn text(tables: &Tables, path: &str) -> String {
        tables
            .files()
            .into_iter()
            .find(|(file, _)| *file == path)
            .map(|(_, text)| text.to_owned())
            .expect("one of the four")
    }

    fn entry<'a>(name: &'a str, uid: u32, home: &'a str, shell: &'a str) -> passwd::Entry<'a> {
        passwd::Entry {
            name,
            password: "secret",
            uid,
            gid: uid,
            gecos: name,
            home,
            shell,
        }
    }

    /// Verifies: REQ-RESOURCE-86. Technique: scenario. Oracle: passwd(5),
    /// group(5): the accounts and groups are those of the lines, the first
    /// of a name the one asked.
    #[test]
    fn the_accounts_and_groups_are_read_by_name_and_id() {
        let tables = base();
        assert_eq!(tables.user("messagebus").map(|entry| entry.uid), Some(100));
        assert_eq!(tables.user("nobody"), None);
        assert_eq!(tables.group("video").map(|entry| entry.gid), Some(44));
        assert_eq!(
            tables.group_of(101).map(|entry| entry.name),
            Some("messagebus")
        );
        assert_eq!(tables.group_of(7), None);
        assert_eq!(
            tables.users().map(|entry| entry.name).collect::<Vec<_>>(),
            ["root", "messagebus"]
        );
        assert_eq!(
            tables.groups().map(|entry| entry.name).collect::<Vec<_>>(),
            ["root", "video", "messagebus"]
        );
    }

    /// Verifies: REQ-RESOURCE-86. Technique: partition by file. Oracle:
    /// passwd(5), group(5), gshadow(5): a line that is no entry is refused
    /// naming the file and the line.
    #[test]
    fn a_line_that_is_no_entry_is_refused_naming_its_file_and_line() {
        assert_eq!(
            Tables::read("root:x:0:0:root:/root\n", "", "", ""),
            Err(Unread::Entry {
                file: PASSWD,
                source: Malformed {
                    line: 1,
                    source: Error::Passwd(passwd::Error::Fields(6)),
                },
            })
        );
        assert_eq!(
            Tables::read("", "root:x:0:\nvideo:x:forty-four:\n", "", ""),
            Err(Unread::Entry {
                file: GROUP,
                source: Malformed {
                    line: 2,
                    source: Error::Group(group::Error::Gid("forty-four".to_owned())),
                },
            })
        );
        assert_eq!(
            Tables::read("", "", "", "root:*::\n\nvideo:*:\n"),
            Err(Unread::Shadow { line: 3, fields: 3 })
        );
        // shadow(5) is carried, never read: a line of any form stays.
        assert!(Tables::read("", "", "anything at all\n", "").is_ok());
        assert_eq!(Tables::read("", "", "", ""), Ok(Tables::default()));
    }

    /// Verifies: REQ-RESOURCE-86. Technique: scenario. Oracle: passwd(5),
    /// shadow(5), group(5), gshadow(5): what is there stays byte for byte,
    /// and what is added is locked, `!` with no ageing.
    #[test]
    fn a_group_and_an_account_are_added_after_what_is_there_locked() {
        let tables = base()
            .with_group("atomos-time", 412)
            .and_then(|tables| {
                tables.with_user(&entry(
                    "atomos-time",
                    412,
                    "/nonexistent",
                    "/usr/sbin/nologin",
                ))
            })
            .expect("added");
        assert_eq!(
            text(&tables, PASSWD),
            format!(
                "{PASSWD_TEXT}atomos-time:x:412:412:atomos-time:/nonexistent:/usr/sbin/nologin\n"
            )
        );
        assert_eq!(
            text(&tables, GROUP),
            format!("{GROUP_TEXT}atomos-time:x:412:\n")
        );
        assert_eq!(
            text(&tables, SHADOW),
            format!("{SHADOW_TEXT}atomos-time:!:::::::\n")
        );
        assert_eq!(
            text(&tables, GSHADOW),
            format!("{GSHADOW_TEXT}atomos-time:!::\n")
        );
    }

    /// Verifies: REQ-RESOURCE-86. Technique: boundary (a file without its
    /// last line break, an empty file). Oracle: one entry a line.
    #[test]
    fn a_file_that_does_not_end_in_a_line_break_still_gets_its_line() {
        let tables = Tables::read("root:x:0:0:root:/root:/bin/bash", "", "", "")
            .expect("read")
            .with_group("ada", 1000)
            .and_then(|tables| tables.with_user(&entry("ada", 1000, "/home/ada", "/bin/bash")))
            .expect("added");
        assert_eq!(
            text(&tables, PASSWD),
            "root:x:0:0:root:/root:/bin/bash\nada:x:1000:1000:ada:/home/ada:/bin/bash\n"
        );
        assert_eq!(text(&tables, GROUP), "ada:x:1000:\n");
    }

    /// Verifies: REQ-RESOURCE-86. Technique: state transition (no member,
    /// one, two). Oracle: group(5), gshadow(5), `usermod -aG`: a second
    /// member after the first, both halves alike.
    #[test]
    fn a_member_joins_both_halves_of_a_group_after_its_members() {
        let tables = base()
            .joined("video", "ada")
            .and_then(|tables| tables.joined("video", "grace"))
            .expect("joined");
        assert_eq!(
            text(&tables, GROUP),
            "root:x:0:\nvideo:x:44:ada,grace\nmessagebus:x:101:\n"
        );
        assert_eq!(
            text(&tables, GSHADOW),
            "root:*::\nvideo:*::ada,grace\nmessagebus:!::\n"
        );
        assert_eq!(
            base().joined("audio", "ada"),
            Err(Unwritten::Group {
                group: "audio".to_owned(),
                member: "ada".to_owned(),
            })
        );
    }

    /// Verifies: REQ-RESOURCE-86. Technique: partition by field. Oracle:
    /// passwd(5): a colon ends a field, a line break an entry.
    #[test]
    fn a_field_that_would_end_a_field_or_an_entry_is_refused() {
        let commented = passwd::Entry {
            gecos: "Ada: the first",
            ..entry("ada", 1000, "/home/ada", "/bin/bash")
        };
        for (field, written) in [
            ("comment", commented),
            ("home", entry("ada", 1000, "/home/a:da", "/bin/bash")),
            ("shell", entry("ada", 1000, "/home/ada", "/bin/ba\nsh")),
        ] {
            assert!(
                matches!(
                    base().with_user(&written),
                    Err(Unwritten::Field { field: refused, .. }) if refused == field
                ),
                "{field}"
            );
        }
        assert!(matches!(
            base().with_group("a:b", 5),
            Err(Unwritten::Field { field: "name", .. })
        ));
        assert!(matches!(
            base().joined("video", "a\nb"),
            Err(Unwritten::Field { field: "name", .. })
        ));
    }

    /// Verifies: REQ-RESOURCE-86. Technique: partition -- a name each
    /// database holds a line of, the shadow halves alone among them.
    /// Oracle: passwd(5), shadow(5): a name's first line is the one every
    /// tool reads, so a line added behind another of its name is refused,
    /// naming the database -- never a password the line behind it would
    /// not give.
    #[test]
    fn a_name_a_database_has_a_line_of_is_refused_a_second() {
        // A leftover shadow line, its account gone, with a hash in it.
        let leftover = Tables::read(
            PASSWD_TEXT,
            GROUP_TEXT,
            &format!("{SHADOW_TEXT}ada:$y$hash:20000::::::\n"),
            &format!("{GSHADOW_TEXT}scanners:!::\n"),
        )
        .expect("it reads");
        let held = |result: Result<Tables, Unwritten>| match result {
            Err(Unwritten::Held { file, name }) => (file, name),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            held(
                leftover
                    .clone()
                    .with_user(&entry("ada", 1000, "/home/ada", "/bin/bash"))
            ),
            (SHADOW, "ada".to_owned())
        );
        assert_eq!(
            held(base().with_user(&entry("messagebus", 1000, "/", "/bin/sh"))),
            (PASSWD, "messagebus".to_owned())
        );
        assert_eq!(
            held(leftover.clone().with_group("scanners", 612)),
            (GSHADOW, "scanners".to_owned())
        );
        assert_eq!(
            held(base().with_group("video", 612)),
            (GROUP, "video".to_owned())
        );
        assert_eq!(
            Unwritten::Held {
                file: SHADOW,
                name: "ada".to_owned()
            }
            .to_string(),
            "/etc/shadow has a line of ada already, which a line added would stand behind"
        );
        // A name another's line merely begins with is no line of it.
        assert!(base().with_group("vid", 612).is_ok());
    }

    /// Verifies: REQ-RESOURCE-86. Technique: example. Oracle: §5d rule 48,
    /// no password field in a `Debug`.
    #[test]
    fn the_debug_of_the_tables_names_entries_and_never_a_password() {
        let shown = format!("{:?}", base());
        assert_eq!(
            shown,
            r#"Tables { users: ["root", "messagebus"], groups: ["root", "video", "messagebus"], .. }"#
        );
    }
}
