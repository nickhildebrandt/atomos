// SPDX-License-Identifier: MIT OR Apache-2.0

//! A line of passwd(5): seven fields separated by colons -- the account's
//! name, its password field (`x` where shadow(5) holds the password), its
//! user id, the id of its own group, its GECOS field, its home directory
//! and its login shell.

use std::fmt;

atomos_error::error! {
    /// What makes a line no entry of passwd(5).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The line breaks: an entry is one line.
        #[error("an entry of passwd(5) is one line, and this one holds a line break")]
        LineBreak,
        /// Not seven fields.
        #[error("an entry of passwd(5) has seven fields separated by colons, and this one has {0}")]
        Fields(usize),
        /// The user id is no decimal number of 32 bits.
        #[error("the user id {0:?} is no decimal number of 32 bits")]
        Uid(String),
        /// The group id is no decimal number of 32 bits.
        #[error("the group id {0:?} is no decimal number of 32 bits")]
        Gid(String),
    }
}

/// An entry of passwd(5), its fields borrowed from the line. Its `Debug`
/// leaves the password field out (§5d rule 48): `x` on a system with
/// shadow(5), it is a password's hash on one without.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Entry<'line> {
    /// The account's name.
    pub name: &'line str,
    /// The password field: `x` where shadow(5) holds the password.
    pub password: &'line str,
    /// The user id.
    pub uid: u32,
    /// The id of the account's own group.
    pub gid: u32,
    /// The GECOS field: the person's full name first, then further
    /// comma-separated fields.
    pub gecos: &'line str,
    /// The home directory.
    pub home: &'line str,
    /// The login shell.
    pub shell: &'line str,
}

impl<'line> Entry<'line> {
    /// The person's full name: the GECOS field's first comma-separated
    /// field, trimmed, where it says one -- what `finger`, `chfn` and
    /// GNOME's account dialogs read as the real name.
    #[must_use]
    pub fn full_name(&self) -> Option<&'line str> {
        let first = self.gecos.split(',').next().unwrap_or_default().trim();
        (!first.is_empty()).then_some(first)
    }
}

impl fmt::Debug for Entry<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Entry")
            .field("name", &self.name)
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("gecos", &self.gecos)
            .field("home", &self.home)
            .field("shell", &self.shell)
            .finish_non_exhaustive()
    }
}

/// The line, as passwd(5) writes it.
impl fmt::Display for Entry<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{}:{}:{}:{}:{}:{}",
            self.name, self.password, self.uid, self.gid, self.gecos, self.home, self.shell
        )
    }
}

/// A line of passwd(5), read.
///
/// # Errors
///
/// When the line holds a line break, has another number of fields than
/// seven, or an id is no decimal number of 32 bits.
pub fn read(line: &str) -> Result<Entry<'_>, Error> {
    if line.contains('\n') {
        return Err(Error::LineBreak);
    }
    let fields: Vec<&str> = line.split(':').collect();
    let [name, password, uid, gid, gecos, home, shell] = fields[..] else {
        return Err(Error::Fields(fields.len()));
    };
    Ok(Entry {
        name,
        password,
        uid: crate::id(uid).ok_or_else(|| Error::Uid(uid.to_owned()))?,
        gid: crate::id(gid).ok_or_else(|| Error::Gid(gid.to_owned()))?,
        gecos,
        home,
        shell,
    })
}

/// Every entry of `text`, passwd(5)'s whole text, in the order of its
/// lines; a line that is no entry is passed over.
pub fn entries(text: &str) -> impl Iterator<Item = Entry<'_>> {
    text.lines().filter_map(|line| read(line).ok())
}

#[cfg(test)]
mod tests {
    use super::{Entry, Error, entries, read};

    const ADA: Entry<'static> = Entry {
        name: "ada",
        password: "x",
        uid: 1000,
        gid: 1000,
        gecos: "Ada Lovelace,,,",
        home: "/home/ada",
        shell: "/bin/bash",
    };

    #[test]
    fn an_entry_s_debug_leaves_its_password_field_out() {
        let hashed = Entry {
            password: "$y$j9T$salt$hash",
            ..ADA
        };
        assert_eq!(
            format!("{hashed:?}"),
            r#"Entry { name: "ada", uid: 1000, gid: 1000, gecos: "Ada Lovelace,,,", home: "/home/ada", shell: "/bin/bash", .. }"#
        );
    }

    #[test]
    fn a_line_gives_its_seven_fields() {
        assert_eq!(
            read("ada:x:1000:1000:Ada Lovelace,,,:/home/ada:/bin/bash"),
            Ok(ADA)
        );
    }

    #[test]
    fn an_entry_is_written_as_the_line_it_was_read_from() {
        assert_eq!(
            ADA.to_string(),
            "ada:x:1000:1000:Ada Lovelace,,,:/home/ada:/bin/bash"
        );
    }

    #[test]
    fn the_full_name_is_the_first_gecos_field_trimmed() {
        assert_eq!(ADA.full_name(), Some("Ada Lovelace"));
        let named = |gecos| Entry { gecos, ..ADA }.full_name();
        assert_eq!(named(" Ada "), Some("Ada"));
        assert_eq!(named(""), None);
        assert_eq!(named(",room 7,,"), None);
        assert_eq!(named("  ,Ada"), None);
    }

    #[test]
    fn a_line_of_another_number_of_fields_is_refused_with_its_count() {
        assert_eq!(read(""), Err(Error::Fields(1)));
        assert_eq!(read("+"), Err(Error::Fields(1)));
        assert_eq!(read("ada:x:1000:1000:Ada:/home/ada"), Err(Error::Fields(6)));
        assert_eq!(
            read("ada:x:1000:1000:Ada:/home/ada:/bin/bash:"),
            Err(Error::Fields(8))
        );
        assert_eq!(
            Error::Fields(6).to_string(),
            "an entry of passwd(5) has seven fields separated by colons, and this one has 6"
        );
    }

    #[test]
    fn an_id_that_is_no_decimal_number_is_refused_and_named() {
        assert_eq!(read("+::::::"), Err(Error::Uid(String::new())));
        assert_eq!(
            read("ada:x:+5:1000:::"),
            Err(Error::Uid(String::from("+5")))
        );
        assert_eq!(
            read("ada:x:5:4294967296:::"),
            Err(Error::Gid(String::from("4294967296")))
        );
        assert_eq!(
            Error::Uid(String::from("+5")).to_string(),
            "the user id \"+5\" is no decimal number of 32 bits"
        );
        assert_eq!(
            Error::Gid(String::new()).to_string(),
            "the group id \"\" is no decimal number of 32 bits"
        );
    }

    #[test]
    fn a_line_that_breaks_is_refused() {
        assert_eq!(
            read("ada:x:1000:1000:Ada:/home/ada:/bin/bash\nroot"),
            Err(Error::LineBreak)
        );
        assert_eq!(
            Error::LineBreak.to_string(),
            "an entry of passwd(5) is one line, and this one holds a line break"
        );
    }

    #[test]
    fn the_entries_of_a_text_are_its_lines_that_are_entries_in_order() {
        let text = "root:x:0:0:root:/root:/bin/bash\n\n# none\n+::::::\nada:x:1000:1000:Ada Lovelace,,,:/home/ada:/bin/bash\n";
        let read: Vec<Entry<'_>> = entries(text).collect();
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].name, "root");
        assert_eq!(read[1], ADA);
    }
}
