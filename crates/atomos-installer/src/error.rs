// SPDX-License-Identifier: Apache-2.0

//! Why an installation, or a disk's writing, stopped: one sentence for the
//! person who has to act on it -- what was refused or what failed, where,
//! and whether anything has been written yet -- and the system's own error
//! beneath it, where there is one (§6).
//!
//! Every front end of the installer says these the same way and does
//! nothing else with them: `atomos install` and `atomos installer write`
//! print them whole, atomos Setup's install program writes them to its
//! journal and its console. So the sentence is the error's message and
//! the system's error its `source()`, never both (§6: "an error says its
//! cause once"), and nothing a caller would branch on hides in the text.

atomos_error::error! {
    /// Why an installation, or a disk's writing, stopped.
    #[derive(Debug)]
    pub enum Error {
        /// What was refused or failed, as a person reads it, and what the
        /// system, or a reader of atomos's own, said beneath it.
        #[error("{why}")]
        Said {
            /// The sentence.
            why: String,
            /// What was said beneath it.
            #[source]
            source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
        },
        /// A device that is not read and written past the page cache, as the
        /// one way of opening one says ([`atomos_init::direct`]).
        #[error(transparent)]
        Direct(#[from] atomos_init::direct::Error),
        /// What a front end's own step refused or failed at
        /// ([`crate::installation::FrontEnd`]), as it says it.
        #[error(transparent)]
        FrontEnd(Box<dyn std::error::Error + Send + Sync + 'static>),
    }
}

impl Error {
    /// A refusal or failure said by `why` alone: nothing beneath it.
    pub(crate) fn new(why: impl Into<String>) -> Self {
        Self::Said {
            why: why.into(),
            source: None,
        }
    }

    /// A refusal or failure said by `why`, `source` the error beneath it.
    pub(crate) fn because(
        why: impl Into<String>,
        source: impl Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    ) -> Self {
        Self::Said {
            why: why.into(),
            source: Some(source.into()),
        }
    }
}

impl From<std::io::Error> for Error {
    /// A failure of the system's said as the system said it, nothing above
    /// it: where no more than that is known.
    fn from(error: std::io::Error) -> Self {
        Self::new(error.to_string())
    }
}

/// A result, or nothing, said as [`Error`] where it failed: the sentence
/// given, the error beneath it kept as its source.
pub(crate) trait Said<T> {
    /// `why` above what went wrong.
    fn said(self, why: impl Into<String>) -> Result<T, Error>;

    /// `why()` above what went wrong, the sentence made only then.
    fn said_with(self, why: impl FnOnce() -> String) -> Result<T, Error>;
}

impl<T, E> Said<T> for std::result::Result<T, E>
where
    E: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
{
    fn said(self, why: impl Into<String>) -> Result<T, Error> {
        self.map_err(|source| Error::because(why, source))
    }

    fn said_with(self, why: impl FnOnce() -> String) -> Result<T, Error> {
        self.map_err(|source| Error::because(why(), source))
    }
}

impl<T> Said<T> for Option<T> {
    fn said(self, why: impl Into<String>) -> Result<T, Error> {
        self.ok_or_else(|| Error::new(why))
    }

    fn said_with(self, why: impl FnOnce() -> String) -> Result<T, Error> {
        self.ok_or_else(|| Error::new(why()))
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Said as _};

    #[test]
    fn an_error_says_its_sentence_once_and_keeps_what_the_system_said_beneath_it() {
        // Requirement: §6, an error says its cause once -- the sentence as
        // its message, the system's error as its source. Technique: one
        // example of each constructor. Oracle: atomos_error::said, which
        // says an error and every cause beneath it.
        let refused = Error::new("the disk is in use, and nothing has been written");
        assert_eq!(
            atomos_error::said(&refused),
            "the disk is in use, and nothing has been written"
        );
        let failed: Result<(), Error> =
            Err(std::io::Error::from_raw_os_error(28)).said("writing /dev/sdx");
        let said = atomos_error::said(&failed.expect_err("failed"));
        assert!(said.starts_with("writing /dev/sdx: "), "{said}");
        assert_eq!(said.matches("writing /dev/sdx").count(), 1, "{said}");
        let none = None::<u8>.said_with(|| "no such disk".to_owned());
        assert_eq!(none.expect_err("none").to_string(), "no such disk");
        let unnamed = None::<u8>.said("no disk by that serial");
        assert_eq!(
            unnamed.expect_err("none").to_string(),
            "no disk by that serial"
        );
        let io = Error::from(std::io::Error::from_raw_os_error(5));
        assert!(std::error::Error::source(&io).is_none());
    }
}
