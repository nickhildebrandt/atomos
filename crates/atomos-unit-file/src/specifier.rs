// SPDX-License-Identifier: Apache-2.0

//! A word's specifiers (systemd.unit(5), "Specifiers") resolved, a step of
//! its own: the file keeps a value as written ([`crate::Assignment`]), a
//! command line's words are split and decoded ([`crate::command::word`]),
//! and only then is each `%` resolved, by the table of what reads the word
//! -- a unit's ([`Unit::specifier`], `unit_full_printf`), or another of
//! systemd's formats' own. One walk serves every table ([`specified`]).
//!
//! What only the machine decides -- a specifier the unit's name or the
//! system's directories do not determine -- is never guessed: it stands as
//! [`UNKNOWN`] in the word.
//!
//! ```
//! use atomos_unit_file::specifier::{UNKNOWN, Unit, specified};
//!
//! let unit = Unit {
//!     name: Some("a@b.service".to_owned()),
//!     system: true,
//! };
//! let table = |letter| unit.specifier(letter);
//! assert_eq!(specified("--instance=%i", table), Ok("--instance=b".to_owned()));
//! assert_eq!(specified("%H", table), Ok(UNKNOWN.to_string()));
//! assert!(specified("%z", table).is_err());
//! ```

/// What a word holds where only the machine fills it in: a variable, a
/// specifier the unit does not determine. systemd refuses a NUL byte in a
/// word, so it stands for nothing a file says.
pub const UNKNOWN: char = '\0';

/// The specifiers systemd knows of a unit (systemd.unit(5) "Specifiers"),
/// `%%` aside, which the walk itself reads ([`specified`]).
const SPECIFIERS: &str = "aAbBCdDEfgGhHiIjJlLmMnNopPqsStTuUvVwWyY";

atomos_error::error! {
    /// A specifier systemd does not know: the word that holds it.
    #[error("{word:?} holds a specifier systemd does not know")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unknown {
        /// The word, as written.
        pub word: String,
    }
}

/// The unit a word is of, as its specifiers need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// Its name, `name.service` or `name@instance.service`: none where it
    /// is not known -- a drop-in over every unit of a type (`service.d`),
    /// a line read without its file --, so that each specifier of the name
    /// is one only the machine fills in.
    pub name: Option<String>,
    /// Whether the system's service manager runs it, which fixes the
    /// directories its specifiers name (`%t`, `%S`, `%C`, `%L`, `%E`,
    /// `%h`); a person's manager's are the machine's to fill in.
    pub system: bool,
}

impl Unit {
    /// The unit's table of specifiers (`unit_full_printf`): what `%letter`
    /// stands for where the unit's name and the system's directories
    /// determine it, [`UNKNOWN`] for each other specifier systemd knows of a
    /// unit, which only the machine resolves; none for a letter systemd
    /// does not know.
    #[must_use]
    pub fn specifier(&self, letter: char) -> Option<String> {
        SPECIFIERS.contains(letter).then(|| {
            self.determined(letter)
                .unwrap_or_else(|| UNKNOWN.to_string())
        })
    }

    /// What the specifier `%letter` stands for, where the unit determines
    /// it.
    fn determined(&self, letter: char) -> Option<String> {
        let name = self.name.as_deref();
        let stem = name.map(|name| name.rsplit_once('.').map_or(name, |(stem, _)| stem));
        let prefix = stem.map(|stem| stem.split_once('@').map_or(stem, |(prefix, _)| prefix));
        let directory = |path: &str| self.system.then(|| path.to_owned());
        match letter {
            'n' => name.map(str::to_owned),
            'N' => stem.map(str::to_owned),
            'p' => prefix.map(str::to_owned),
            'j' => prefix.map(|prefix| prefix.rsplit('-').next().unwrap_or(prefix).to_owned()),
            'i' => stem
                .and_then(|stem| stem.split_once('@'))
                .map(|(_, instance)| instance.to_owned())
                .filter(|instance| !instance.is_empty()),
            't' => directory("/run"),
            'S' => directory("/var/lib"),
            'C' => directory("/var/cache"),
            'L' => directory("/var/log"),
            'E' => directory("/etc"),
            'h' => directory("/root"),
            'T' => Some("/tmp".to_owned()),
            'V' => Some("/var/tmp".to_owned()),
            _ => None,
        }
    }
}

/// `word` with its specifiers resolved by `table`, as systemd's one walk of
/// them, `specifier_printf` (src/shared/specifier.c), resolves them: `%%`
/// is a `%`, and `%` and a letter or digit the table holds is what the
/// table says it stands for; a `%` before any other character is kept with
/// it, and a `%` that ends the word is kept as it is. `table` is what a
/// specifier stands for, `None` where the table does not hold it: a unit's
/// ([`Unit::specifier`]) or another of systemd's formats' own, a
/// `tmpfiles.d` line's among them.
///
/// # Errors
///
/// A `%` before a letter or a digit the table does not hold (`EBADSLT`).
pub fn specified(word: &str, table: impl Fn(char) -> Option<String>) -> Result<String, Unknown> {
    let mut resolved = String::new();
    let mut characters = word.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            resolved.push(character);
            continue;
        }
        match characters.next() {
            // `%%` is a `%`, and a stray `%` at the end stays one ("If
            // string ended with a stray %, also end with %").
            None | Some('%') => resolved.push('%'),
            Some(letter) => match table(letter) {
                Some(value) => resolved.push_str(&value),
                None if letter.is_ascii_alphanumeric() => {
                    return Err(Unknown {
                        word: word.to_owned(),
                    });
                }
                // Anything else is no specifier, kept with its `%`.
                None => {
                    resolved.push('%');
                    resolved.push(letter);
                }
            },
        }
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    //! The walk over a table's specifiers, and a unit's table: each
    //! specifier its name and the system's directories determine, and each
    //! only the machine does.

    use super::{UNKNOWN, Unit, Unknown, specified};

    /// Verifies: REQ-IMAGE-7. Technique: partition -- `%%`, a specifier
    /// the table holds, one it holds as empty, a character it does not, and
    /// a `%` that ends the word. Oracle: specification (systemd.unit(5)
    /// "Specifiers").
    #[test]
    fn a_word_s_specifiers_are_resolved_by_its_table_or_refused() {
        let table = |letter: char| match letter {
            'a' => Some("A".to_owned()),
            'e' => Some(String::new()),
            _ => None,
        };
        assert_eq!(specified("x%a%%a", table), Ok("xA%a".to_owned()));
        assert_eq!(specified("[%e]", table), Ok("[]".to_owned()));
        assert_eq!(specified("%%%%", table), Ok("%%".to_owned()));
        assert_eq!(specified("plain", table), Ok("plain".to_owned()));
        // A `%` before what is neither a letter nor a digit, and one that
        // ends the word, are kept, as `specifier_printf` keeps them.
        assert_eq!(specified("%-", table), Ok("%-".to_owned()));
        assert_eq!(specified("x%", table), Ok("x%".to_owned()));
        for word in ["%b", "x%Z", "%7"] {
            assert_eq!(
                specified(word, table),
                Err(Unknown {
                    word: word.to_owned()
                }),
                "{word}"
            );
        }
        assert_eq!(
            specified("%z", table).map_err(|unknown| unknown.to_string()),
            Err("\"%z\" holds a specifier systemd does not know".to_owned())
        );
    }

    /// Verifies: REQ-IMAGE-7. Technique: partition -- an instance, a
    /// template, a unit whose name is not known, and a person's unit; each
    /// specifier of the name and of the directories, and one systemd knows
    /// that only the machine resolves. Oracle: specification (systemd.unit(5)
    /// "Specifiers").
    #[test]
    fn a_unit_s_table_holds_what_its_name_and_its_manager_determine() {
        let unit = |name: Option<&str>, system: bool| Unit {
            name: name.map(str::to_owned),
            system,
        };
        let instance = unit(Some("a-b@c.service"), true);
        let unknown = Some(UNKNOWN.to_string());
        for (letter, value) in [
            ('n', "a-b@c.service"),
            ('N', "a-b@c"),
            ('p', "a-b"),
            ('j', "b"),
            ('i', "c"),
            ('t', "/run"),
            ('S', "/var/lib"),
            ('C', "/var/cache"),
            ('L', "/var/log"),
            ('E', "/etc"),
            ('h', "/root"),
            ('T', "/tmp"),
            ('V', "/var/tmp"),
        ] {
            assert_eq!(
                instance.specifier(letter),
                Some(value.to_owned()),
                "%{letter}"
            );
        }
        assert_eq!(instance.specifier('H'), unknown);
        assert_eq!(instance.specifier('z'), None);
        assert_eq!(instance.specifier('%'), None);
        assert_eq!(unit(Some("a-b@.service"), true).specifier('i'), unknown);
        let unnamed = unit(None, true);
        for letter in ['n', 'N', 'p', 'j', 'i'] {
            assert_eq!(unnamed.specifier(letter), unknown, "%{letter}");
        }
        let person = unit(Some("a.service"), false);
        for letter in ['t', 'S', 'C', 'L', 'E', 'h'] {
            assert_eq!(person.specifier(letter), unknown, "%{letter}");
        }
        assert_eq!(person.specifier('T'), Some("/tmp".to_owned()));
    }
}
