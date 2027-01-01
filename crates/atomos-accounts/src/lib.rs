// SPDX-License-Identifier: MIT OR Apache-2.0

//! The one reader of the account databases' lines (decision 0290, §5d
//! rule 28).
//!
//! A Linux system names its users in `/etc/passwd` and its groups in
//! `/etc/group`, the C library's `files` source of the `passwd` and `group`
//! databases (nsswitch.conf(5)): a line an entry, its fields separated by
//! colons -- seven of passwd(5)'s ([`passwd`]), four of group(5)'s
//! ([`group`]). Both begin alike, the entry's name, its password field and
//! its own id, which is what a caller that asks either database by name or
//! by id reads ([`Database`]).
//!
//! Each line is read whole and strictly: the number of fields the format
//! has, and an id as decimal digits that fit 32 bits -- the formats define
//! each id as a number, and a sign or a blank is none. A line that is not
//! one -- a comment, a line half written while an editor saves the file,
//! the C library's `compat` entries (`+`, `+@netgroup::::::`), whose ids
//! are empty -- is refused with what is wrong with it. What a caller keeps of the entries
//! -- a person's range of ids, the shells that refuse a login, the names an
//! account may have -- is the caller's own choice, never the reader's. The
//! published rules a caller chooses among are written here once, each
//! asked by name at its call: the names an account may have ([`name`]) and
//! whose account is a person's ([`person`]).
//!
//! The crate reads text and nothing else: no file is opened, so the build
//! reading an image's tree, the modules writing it, the configuration's
//! check against base-passwd and the tests of a tree read the same lines by
//! the same code. It says what a line says; who has an account on a running
//! machine is asked of systemd's user database, `atomos-user-database`
//! (decision 0317).
//!
//! A tree's four databases are read together, and added to together, by
//! one reader and writer ([`tables`]): the build reads an image's accounts
//! through it, and the accounts' composer adds to them through it.
//!
//! What a system declares its accounts in, sysusers.d(5), is read here too
//! ([`sysusers`]), with the four databases its declarations make: the
//! base an image is laid from carries them as `systemd-sysusers` would
//! write them (roadmap M24.3).
//!
//! So are the subordinate ids a user is given, subuid(5) and subgid(5),
//! and the source `/etc/nsswitch.conf` names for them, as shadow's
//! `newuidmap` reads them ([`subid`]); and the questions and answers by
//! which SSSD serves a directory's accounts and their ranges ([`sssd`]),
//! as bytes, the socket the caller's.

#![forbid(unsafe_code)]

pub mod group;
pub mod name;
pub mod passwd;
pub mod person;
pub mod sssd;
pub mod subid;
pub mod sysusers;
pub mod tables;

/// An entry's name and its own id: a user's uid in passwd(5), a group's
/// gid in group(5) -- the first and the third field of either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity<'line> {
    /// The entry's name.
    pub name: &'line str,
    /// The entry's own id.
    pub id: u32,
}

/// One of the two account databases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Database {
    /// The users, passwd(5).
    Passwd,
    /// The groups, group(5).
    Group,
}

/// What makes a line no entry of its database.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The line is no entry of passwd(5).
    #[error("it is no entry of passwd(5)")]
    Passwd(#[source] passwd::Error),
    /// The line is no entry of group(5).
    #[error("it is no entry of group(5)")]
    Group(#[source] group::Error),
}

/// A database's text that holds a line that is no entry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("its line {line} is no entry")]
pub struct Malformed {
    /// The line's number, counted from one.
    pub line: usize,
    /// Why it is none.
    #[source]
    pub source: Error,
}

impl Database {
    /// The file the C library's `files` source reads the database from.
    #[must_use]
    pub fn path(self) -> &'static str {
        match self {
            Self::Passwd => tables::PASSWD,
            Self::Group => tables::GROUP,
        }
    }

    /// A line of the database, read for its entry's identity.
    ///
    /// # Errors
    ///
    /// When the line is no entry of the database ([`passwd::read`],
    /// [`group::read`]).
    pub fn read(self, line: &str) -> Result<Identity<'_>, Error> {
        match self {
            Self::Passwd => passwd::read(line)
                .map(|entry| Identity {
                    name: entry.name,
                    id: entry.uid,
                })
                .map_err(Error::Passwd),
            Self::Group => group::read(line)
                .map(|entry| Identity {
                    name: entry.name,
                    id: entry.gid,
                })
                .map_err(Error::Group),
        }
    }

    /// Every entry's identity in `text`, the database's whole text, in the
    /// order of its lines; a line that is no entry is passed over.
    pub fn identities(self, text: &str) -> impl Iterator<Item = Identity<'_>> {
        text.lines().filter_map(move |line| self.read(line).ok())
    }

    /// Whether every line of `text` but an empty one is an entry: what a
    /// writer asks of a file before it adds to it, so that no entry it
    /// looks for hides in a line it cannot read.
    ///
    /// # Errors
    ///
    /// The first line that is none, by its number, and why.
    pub fn check(self, text: &str) -> Result<(), Malformed> {
        text.lines()
            .enumerate()
            .filter(|(_, line)| !line.is_empty())
            .try_for_each(|(index, line)| {
                self.read(line).map(drop).map_err(|source| Malformed {
                    line: index + 1,
                    source,
                })
            })
    }
}

/// An id as the databases write it: decimal digits, at least one, whose
/// value fits 32 bits.
fn id(written: &str) -> Option<u32> {
    if written.is_empty() || !written.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    written.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::{Database, Error, Identity, Malformed, group, id, passwd};

    #[test]
    fn an_id_is_decimal_digits_that_fit_thirty_two_bits() {
        assert_eq!(id("0"), Some(0));
        assert_eq!(id("007"), Some(7));
        assert_eq!(id("4294967295"), Some(u32::MAX));
        assert_eq!(id("4294967296"), None);
        assert_eq!(id(""), None);
        assert_eq!(id("+5"), None);
        assert_eq!(id("-1"), None);
        assert_eq!(id(" 5"), None);
    }

    #[test]
    fn each_database_gives_the_name_and_the_own_id_of_its_entries() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n# a comment\n+::::::\nada:x:1000:100:Ada:/home/ada:/bin/bash\n";
        assert_eq!(
            Database::Passwd.identities(passwd).collect::<Vec<_>>(),
            [
                Identity {
                    name: "root",
                    id: 0
                },
                Identity {
                    name: "ada",
                    id: 1000
                }
            ]
        );
        let group = "root:x:0:\nusers:x:100:ada,bob\nbroken:x::\n";
        assert_eq!(
            Database::Group.identities(group).collect::<Vec<_>>(),
            [
                Identity {
                    name: "root",
                    id: 0
                },
                Identity {
                    name: "users",
                    id: 100
                }
            ]
        );
    }

    #[test]
    fn each_database_is_read_from_its_file_under_etc() {
        assert_eq!(Database::Passwd.path(), "/etc/passwd");
        assert_eq!(Database::Group.path(), "/etc/group");
    }

    #[test]
    fn a_line_of_one_database_is_no_entry_of_the_other() {
        assert_eq!(
            Database::Group.read("root:x:0:0:root:/root:/bin/bash"),
            Err(Error::Group(group::Error::Fields(7)))
        );
        assert_eq!(
            Database::Passwd.read("users:x:100:ada"),
            Err(Error::Passwd(passwd::Error::Fields(4)))
        );
        assert_eq!(
            Error::Passwd(passwd::Error::Fields(4)).to_string(),
            "it is no entry of passwd(5)"
        );
        assert_eq!(
            Error::Group(group::Error::Fields(7)).to_string(),
            "it is no entry of group(5)"
        );
    }

    #[test]
    fn a_text_is_checked_whole_and_its_first_line_that_is_no_entry_named() {
        assert_eq!(Database::Passwd.check(""), Ok(()));
        assert_eq!(
            Database::Passwd
                .check("root:x:0:0:root:/root:/bin/sh\n\nada:x:1000:1000::/home/ada:/bin/sh\n"),
            Ok(())
        );
        let malformed = Database::Passwd
            .check("root:x:0:0:root:/root:/bin/sh\n\nada:x:1000\n+::::::\n")
            .expect_err("a line cut short");
        assert_eq!(
            malformed,
            Malformed {
                line: 3,
                source: Error::Passwd(passwd::Error::Fields(3))
            }
        );
        assert_eq!(malformed.to_string(), "its line 3 is no entry");
        assert_eq!(
            Database::Group.check("root:x:0:\n# a comment\n"),
            Err(Malformed {
                line: 2,
                source: Error::Group(group::Error::Fields(1))
            })
        );
    }
}
