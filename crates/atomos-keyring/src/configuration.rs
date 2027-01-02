// SPDX-License-Identifier: Apache-2.0

//! What an image tells the keyring beyond its vault and the tables of its
//! credentials, in a file of its own, [`FILE`]: which periods it keeps
//! (Q-266, [`crate::periods`]). Written with [`Configuration::written`] and
//! read with [`Configuration::read`] -- one format, both sides (CONTRIBUTING
//! §7, "generated configuration is validated by the tool that reads it").
//!
//! ```yaml
//! # Written by atomos: the periods atomos-keyring keeps (Q-266).
//! periods: short
//! ```
//!
//! An image as built carries none, and its keyring keeps what it ships: a
//! file that would only say so is not written (the configuration
//! principles: minimal). The test fitting writes one into the image of a
//! machine under test living the long run, saying `short`
//! (`atomos_test_image::fitting::TestFitting::short_certificate_periods`):
//! one build, the difference made by configuration alone (decision 0318).
//! Not an environment
//! variable, which systemd would hand every unit and nothing would say.
//!
//! A file that says nothing -- empty, or a comment alone -- keeps the
//! shipped periods, as no file does; a key it does not know, a word it does
//! not, or a key said twice is refused, and the start stops and says why.

use std::path::Path;

use serde::Deserialize;

use crate::periods::Periods;

/// Where the file is: beside the tables of credentials, root's to write.
pub const FILE: &str = "/etc/atomos/keyring.yaml";

/// What the keyring is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    /// The periods it keeps: as an image ships them where it says none.
    #[serde(default)]
    pub periods: Periods,
}

atomos_error::error! {
    /// Why the file is not the keyring's.
    #[derive(Debug)]
    pub enum Error {
        /// It is there and cannot be read.
        #[error("{0} cannot be read")]
        Unreadable(String, #[source] std::io::Error),
        /// The text is not atomos's YAML, or a value not what its field takes.
        #[error("{0} is not what the keyring reads")]
        Unread(String, #[source] Box<atomos_yaml::Error>),
    }
}

impl Configuration {
    /// The configuration `text` says, read from `file`.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`]: the text is not atomos's YAML of this type -- a
    /// key it does not know, or periods by a word it does not.
    pub fn read(text: &str, file: &Path) -> Result<Self, Error> {
        atomos_yaml::read(text)
            .map_err(|why| Error::Unread(file.display().to_string(), Box::new(why)))
    }

    /// The configuration at `file`: as an image ships it where there is
    /// none.
    ///
    /// # Errors
    ///
    /// [`Error`]: the file is there and cannot be read, or is not the
    /// keyring's.
    pub fn at(file: &Path) -> Result<Self, Error> {
        match std::fs::read_to_string(file) {
            Ok(text) => Self::read(&text, file),
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(why) => Err(Error::Unreadable(file.display().to_string(), why)),
        }
    }

    /// The file as the test fitting writes it, which [`Configuration::read`]
    /// reads back as this value.
    #[must_use]
    pub fn written(&self) -> String {
        format!(
            "# Written by atomos: the periods atomos-keyring keeps (Q-266).\n\
             periods: {}\n",
            self.periods.word()
        )
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Configuration, Error};
    use crate::periods::Periods;

    /// Where a test says its text was read from: the keyring's own place.
    const READ_FROM: &str = super::FILE;

    #[test]
    fn the_file_says_the_periods_by_their_word_and_shipped_where_it_says_none() {
        // Q-266: the keyring keeps the long run's periods only where its
        // configuration says `short`. Technique: partition of the
        // `periods` key -- absent, each word, a word it does not know, said
        // twice -- and the empty file. Oracle: the format's definition above.
        let read = |text: &str| Configuration::read(text, Path::new(READ_FROM));
        assert_eq!(
            read("periods: short\n").expect("short").periods,
            Periods::Short
        );
        assert_eq!(
            read("periods: shipped\n").expect("shipped").periods,
            Periods::Shipped
        );
        // A file that says nothing -- an empty table, no text at all, a
        // comment alone -- keeps the shipped periods, as no file does: the
        // machine halts on a file that says something else, never on one
        // that says nothing.
        for nothing in ["{}\n", "", "# nothing\n"] {
            assert_eq!(
                read(nothing).expect("nothing said").periods,
                Periods::Shipped,
                "{nothing:?}"
            );
        }
        // Refused: a word it does not know, and a key said twice -- which
        // would otherwise keep whichever came last: a file that says
        // something says the keyring's table, or the start stops and says
        // why.
        for refused in [
            "periods: shortly\n",
            "periods: Short\n",
            "periods: 1\n",
            "periods: short\nperiods: shipped\n",
        ] {
            let Err(Error::Unread(file, _)) = read(refused) else {
                panic!("{refused:?} was taken");
            };
            assert_eq!(file, READ_FROM);
        }
    }

    #[test]
    fn a_key_the_keyring_does_not_know_is_refused() {
        // Technique: a single key beside the known one. Oracle: the
        // configuration principles -- a key nothing reads is no key.
        assert!(matches!(
            Configuration::read("periods: short\nlasts: 60\n", Path::new(READ_FROM)),
            Err(Error::Unread(..))
        ));
    }

    #[test]
    fn what_is_written_is_read_back_as_itself() {
        // Technique: every value of the type, through the writer and the
        // reader. Oracle: the identity.
        for periods in Periods::ALL {
            let configuration = Configuration { periods };
            assert_eq!(
                Configuration::read(&configuration.written(), Path::new(READ_FROM))
                    .expect("its own writing"),
                configuration
            );
        }
    }

    #[test]
    fn a_machine_without_the_file_keeps_the_shipped_periods_and_a_file_it_cannot_read_is_said() {
        // Technique: state of the place -- no file, a file, a directory in
        // its place. Oracle: the error's own place and kind.
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("keyring.yaml");
        assert_eq!(
            Configuration::at(&file).expect("none"),
            Configuration::default()
        );
        let short = Configuration {
            periods: Periods::Short,
        };
        std::fs::write(&file, short.written()).expect("written");
        assert_eq!(
            Configuration::at(&file).expect("short").periods,
            Periods::Short
        );
        let Err(Error::Unreadable(place, why)) = Configuration::at(directory.path()) else {
            panic!("a directory was read as the file");
        };
        assert_eq!(place, directory.path().display().to_string());
        assert_eq!(why.kind(), std::io::ErrorKind::IsADirectory);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Totality (§7: a reader answers or refuses), over texts near the
        /// format -- keys and words it knows and does not, repeated -- and
        /// over any text: a value read is the value its own writing reads
        /// back as.
        #[test]
        fn any_text_is_read_or_refused_and_what_is_read_is_written_back_the_same(
            near in "(#[ -~]{0,12}\n|(periods|[a-z]{1,8}): ?(short|shipped|[a-z0-9{}\\[\\]]{0,8})\n){0,4}",
            far in any::<String>()
        ) {
            for text in [near, far] {
                if let Ok(configuration) = Configuration::read(&text, Path::new(READ_FROM)) {
                    prop_assert_eq!(
                        Configuration::read(&configuration.written(), Path::new(READ_FROM)).ok(),
                        Some(configuration)
                    );
                }
            }
        }
    }
}
