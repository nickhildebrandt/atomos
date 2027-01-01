// SPDX-License-Identifier: MIT OR Apache-2.0

//! A line of group(5): four fields separated by colons -- the group's
//! name, its password field (`x` where gshadow(5) holds the password), its
//! group id, and its members, a comma-separated list of account names.

use std::fmt;

atomos_error::error! {
    /// What makes a line no entry of group(5).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The line breaks: an entry is one line.
        #[error("an entry of group(5) is one line, and this one holds a line break")]
        LineBreak,
        /// Not four fields.
        #[error("an entry of group(5) has four fields separated by colons, and this one has {0}")]
        Fields(usize),
        /// The group id is no decimal number of 32 bits.
        #[error("the group id {0:?} is no decimal number of 32 bits")]
        Gid(String),
    }
}

/// An entry of group(5), its fields borrowed from the line. Its `Debug`
/// leaves the password field out (§5d rule 48): `x` on a system with
/// gshadow(5), it is a password's hash on one without.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Entry<'line> {
    /// The group's name.
    pub name: &'line str,
    /// The password field: `x` where gshadow(5) holds the password.
    pub password: &'line str,
    /// The group id.
    pub gid: u32,
    /// The members as the line writes them: account names separated by
    /// commas, empty where the group has none ([`Entry::members`]).
    pub member_list: &'line str,
}

impl<'line> Entry<'line> {
    /// The group's members, each account's name once as the list writes
    /// it; an empty list, or an empty name between two commas, is no
    /// member.
    pub fn members(&self) -> impl Iterator<Item = &'line str> + use<'line> {
        members(self.member_list)
    }
}

/// The members a member list names -- group(5)'s fourth field, and
/// gshadow(5)'s, written alike -- each account's name once as the list
/// writes it; an empty list, or an empty name between two commas, is no
/// member.
pub fn members(member_list: &str) -> impl Iterator<Item = &str> {
    member_list.split(',').filter(|member| !member.is_empty())
}

/// The member list `member_list` with `account` after its members, as
/// `usermod -aG` writes it: by [`members`]'s rule, so that the two halves
/// of a group, group(5)'s and gshadow(5)'s, are joined to one answer.
#[must_use]
pub fn joined(member_list: &str, account: &str) -> String {
    members(member_list)
        .chain([account])
        .collect::<Vec<_>>()
        .join(",")
}

impl fmt::Debug for Entry<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Entry")
            .field("name", &self.name)
            .field("gid", &self.gid)
            .field("member_list", &self.member_list)
            .finish_non_exhaustive()
    }
}

/// The line, as group(5) writes it.
impl fmt::Display for Entry<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{}:{}:{}",
            self.name, self.password, self.gid, self.member_list
        )
    }
}

/// A line of group(5), read.
///
/// # Errors
///
/// When the line holds a line break, has another number of fields than
/// four, or its id is no decimal number of 32 bits.
pub fn read(line: &str) -> Result<Entry<'_>, Error> {
    if line.contains('\n') {
        return Err(Error::LineBreak);
    }
    let fields: Vec<&str> = line.split(':').collect();
    let [name, password, gid, member_list] = fields[..] else {
        return Err(Error::Fields(fields.len()));
    };
    Ok(Entry {
        name,
        password,
        gid: crate::id(gid).ok_or_else(|| Error::Gid(gid.to_owned()))?,
        member_list,
    })
}

/// Every entry of `text`, group(5)'s whole text, in the order of its
/// lines; a line that is no entry is passed over.
pub fn entries(text: &str) -> impl Iterator<Item = Entry<'_>> {
    text.lines().filter_map(|line| read(line).ok())
}

#[cfg(test)]
mod tests {
    use super::{Entry, Error, entries, joined, read};

    const USERS: Entry<'static> = Entry {
        name: "users",
        password: "x",
        gid: 100,
        member_list: "ada,bob",
    };

    #[test]
    fn a_line_gives_its_four_fields() {
        assert_eq!(read("users:x:100:ada,bob"), Ok(USERS));
    }

    #[test]
    fn an_entry_is_written_as_the_line_it_was_read_from() {
        assert_eq!(USERS.to_string(), "users:x:100:ada,bob");
    }

    #[test]
    fn an_entry_s_debug_leaves_its_password_field_out() {
        let hashed = Entry {
            password: "$y$j9T$salt$hash",
            ..USERS
        };
        assert_eq!(
            format!("{hashed:?}"),
            r#"Entry { name: "users", gid: 100, member_list: "ada,bob", .. }"#
        );
    }

    #[test]
    fn the_members_are_the_names_of_the_list_and_an_empty_list_is_none() {
        assert_eq!(USERS.members().collect::<Vec<_>>(), ["ada", "bob"]);
        let members = |member_list| {
            Entry {
                member_list,
                ..USERS
            }
            .members()
            .collect::<Vec<_>>()
        };
        assert_eq!(members(""), Vec::<&str>::new());
        assert_eq!(members("ada,,bob,"), ["ada", "bob"]);
    }

    #[test]
    fn a_line_of_another_number_of_fields_is_refused_with_its_count() {
        assert_eq!(read(""), Err(Error::Fields(1)));
        assert_eq!(read("users:x:100"), Err(Error::Fields(3)));
        assert_eq!(
            read("ada:x:1000:1000:Ada:/home/ada:/bin/bash"),
            Err(Error::Fields(7))
        );
        assert_eq!(
            Error::Fields(3).to_string(),
            "an entry of group(5) has four fields separated by colons, and this one has 3"
        );
    }

    #[test]
    fn an_id_that_is_no_decimal_number_is_refused_and_named() {
        assert_eq!(read("+:::"), Err(Error::Gid(String::new())));
        assert_eq!(read("users:x:1e2:"), Err(Error::Gid(String::from("1e2"))));
        assert_eq!(
            Error::Gid(String::from("1e2")).to_string(),
            "the group id \"1e2\" is no decimal number of 32 bits"
        );
    }

    #[test]
    fn a_line_that_breaks_is_refused() {
        assert_eq!(read("users:x:100:\nroot:x:0:"), Err(Error::LineBreak));
        assert_eq!(
            Error::LineBreak.to_string(),
            "an entry of group(5) is one line, and this one holds a line break"
        );
    }

    #[test]
    fn the_entries_of_a_text_are_its_lines_that_are_entries_in_order() {
        let text = "root:x:0:\n# none\nusers:x:100:ada,bob\nbroken:x:100\n";
        let read: Vec<Entry<'_>> = entries(text).collect();
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].name, "root");
        assert_eq!(read[1], USERS);
    }

    #[test]
    fn an_account_joins_a_member_list_after_its_members_by_their_one_rule() {
        assert_eq!(joined("", "ada"), "ada");
        assert_eq!(joined("bob", "ada"), "bob,ada");
        assert_eq!(joined("a,,b", "ada"), "a,b,ada");
        assert_eq!(joined(",bob,", "ada"), "bob,ada");
    }
}
