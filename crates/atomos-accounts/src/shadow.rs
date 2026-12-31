// SPDX-License-Identifier: Apache-2.0

//! A line of shadow(5): nine fields separated by colons -- the account's
//! name, its password field (a hash `crypt(3)` wrote, or a field that
//! begins with `!` or `*`, which no hash does: locked), the day of its last
//! change, the days before a change is allowed and after which one is
//! required, the days of warning before that, the days of grace after it,
//! the day the account expires, and a field reserved. Every field but the
//! name may be empty, and the days are the caller's to read: kept here as
//! written.

use std::fmt;

/// What makes a line no entry of shadow(5).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The line breaks: an entry is one line.
    #[error("an entry of shadow(5) is one line, and this one holds a line break")]
    LineBreak,
    /// Not nine fields.
    #[error("an entry of shadow(5) has nine fields separated by colons, and this one has {0}")]
    Fields(usize),
}

/// An entry of shadow(5), its fields borrowed from the line. Its `Debug`
/// leaves the password field out (§5d rule 48): it is a password's hash
/// where the account has one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Entry<'line> {
    /// The account's name.
    pub name: &'line str,
    /// The password field: a hash, or a locked field that begins with `!`
    /// or `*`, or empty -- which lets a login with no password in.
    pub password: &'line str,
    /// The day of the password's last change, counted from 1970-01-01.
    pub last_change: &'line str,
    /// The days after a change before the next is allowed.
    pub minimum: &'line str,
    /// The days after a change before the next is required.
    pub maximum: &'line str,
    /// The days of warning before a change is required.
    pub warning: &'line str,
    /// The days of grace after a change was required.
    pub inactivity: &'line str,
    /// The day the account expires, counted from 1970-01-01.
    pub expiration: &'line str,
    /// The field reserved for future use.
    pub reserved: &'line str,
}

impl Entry<'_> {
    /// Whether no password opens the account: its password field begins
    /// with `!` or `*`, which no hash `crypt(3)` writes.
    #[must_use]
    pub fn locked(&self) -> bool {
        self.password.starts_with(['!', '*'])
    }
}

impl fmt::Debug for Entry<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Entry")
            .field("name", &self.name)
            .field("locked", &self.locked())
            .field("last_change", &self.last_change)
            .field("minimum", &self.minimum)
            .field("maximum", &self.maximum)
            .field("warning", &self.warning)
            .field("inactivity", &self.inactivity)
            .field("expiration", &self.expiration)
            .field("reserved", &self.reserved)
            .finish_non_exhaustive()
    }
}

/// The line, as shadow(5) writes it.
impl fmt::Display for Entry<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.name,
            self.password,
            self.last_change,
            self.minimum,
            self.maximum,
            self.warning,
            self.inactivity,
            self.expiration,
            self.reserved
        )
    }
}

/// A line of shadow(5), read.
///
/// # Errors
///
/// When the line holds a line break, or has another number of fields than
/// nine.
pub fn read(line: &str) -> Result<Entry<'_>, Error> {
    if line.contains('\n') {
        return Err(Error::LineBreak);
    }
    let fields: Vec<&str> = line.split(':').collect();
    let [
        name,
        password,
        last_change,
        minimum,
        maximum,
        warning,
        inactivity,
        expiration,
        reserved,
    ] = fields[..]
    else {
        return Err(Error::Fields(fields.len()));
    };
    Ok(Entry {
        name,
        password,
        last_change,
        minimum,
        maximum,
        warning,
        inactivity,
        expiration,
        reserved,
    })
}

/// Every entry of `text`, shadow(5)'s whole text, in the order of its
/// lines; a line that is no entry is passed over.
pub fn entries(text: &str) -> impl Iterator<Item = Entry<'_>> {
    text.lines().filter_map(|line| read(line).ok())
}

#[cfg(test)]
mod tests {
    use super::{Entry, Error, entries, read};

    /// Debian's entry of an account `adduser` made, locked.
    const ADA: Entry<'static> = Entry {
        name: "ada",
        password: "!",
        last_change: "20000",
        minimum: "0",
        maximum: "99999",
        warning: "7",
        inactivity: "",
        expiration: "",
        reserved: "",
    };

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
    ///
    /// An entry's `Debug` says whether it is locked and never the password
    /// field, which holds a hash where the account has a password.
    #[test]
    fn an_entry_s_debug_leaves_its_password_field_out() {
        let hashed = Entry {
            password: "$y$j9T$salt$hash",
            ..ADA
        };
        let said = format!("{hashed:?}");
        assert!(!said.contains("$y$"), "{said}");
        assert_eq!(
            said,
            r#"Entry { name: "ada", locked: false, last_change: "20000", minimum: "0", maximum: "99999", warning: "7", inactivity: "", expiration: "", reserved: "", .. }"#
        );
    }

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
    ///
    /// Debian's line of a locked account and atomos's own read to their nine
    /// fields, and written back as they were read.
    #[test]
    fn a_line_gives_its_nine_fields_and_is_written_as_it_was_read() {
        assert_eq!(read("ada:!:20000:0:99999:7:::"), Ok(ADA));
        assert_eq!(ADA.to_string(), "ada:!:20000:0:99999:7:::");
        let atomos = read("ada:!:::::::").expect("an entry");
        assert_eq!(
            (atomos.name, atomos.password, atomos.last_change),
            ("ada", "!", "")
        );
        assert_eq!(atomos.to_string(), "ada:!:::::::");
    }

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification
    /// (shadow(5), crypt(3)).
    ///
    /// Locked where the field begins with `!` or `*`: Debian's `*`, the `!`
    /// before a hash `passwd -l` writes; not a hash, and not an empty field.
    #[test]
    fn an_entry_is_locked_where_its_field_begins_with_a_mark_no_hash_has() {
        let with = |password| Entry { password, ..ADA }.locked();
        assert!(with("!"));
        assert!(with("*"));
        assert!(with("!$y$j9T$salt$hash"));
        assert!(!with("$y$j9T$salt$hash"));
        assert!(!with(""));
    }

    /// Verifies: REQ-SEC-3. Technique: boundary. Oracle: specification.
    ///
    /// Eight fields and ten are refused with their count, as is the empty
    /// line, one field; a line break anywhere is refused.
    #[test]
    fn a_line_of_another_number_of_fields_or_that_breaks_is_refused() {
        assert_eq!(read(""), Err(Error::Fields(1)));
        assert_eq!(read("ada:!:20000:0:99999:7::"), Err(Error::Fields(8)));
        assert_eq!(read("ada:!:20000:0:99999:7::::"), Err(Error::Fields(10)));
        assert_eq!(read("ada:!:::::::\nroot"), Err(Error::LineBreak));
        assert_eq!(
            Error::Fields(8).to_string(),
            "an entry of shadow(5) has nine fields separated by colons, and this one has 8"
        );
        assert_eq!(
            Error::LineBreak.to_string(),
            "an entry of shadow(5) is one line, and this one holds a line break"
        );
    }

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
    ///
    /// The entries of a text are its lines that are entries, in order.
    #[test]
    fn the_entries_of_a_text_are_its_lines_that_are_entries_in_order() {
        let text = "root:*:20000:0:99999:7:::\n\n# none\nada2:x\nada:!:20000:0:99999:7:::\n";
        let read: Vec<Entry<'_>> = entries(text).collect();
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].name, "root");
        assert_eq!(read[1], ADA);
    }
}
