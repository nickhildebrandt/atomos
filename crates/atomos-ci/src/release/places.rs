// SPDX-License-Identifier: Apache-2.0

//! The neutral paths a release's build writes in place of the machine's
//! ([`PLACES`], `crates/atomos-ci/data/release-paths`): the file read as
//! its rule says, and refused where it refuses it.
//! [`programs`](super::programs) remaps the machine's paths to them.
//!
//! [`PLACES`]: super::programs::PLACES

/// The neutral paths a release names the machine's by, as
/// [`PLACES`](super::programs::PLACES) writes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The checkout's.
    pub checkout: String,
    /// Cargo's home's.
    pub cargo_home: String,
    /// rustup's home's.
    pub rustup_home: String,
}

/// What makes [`PLACES`](super::programs::PLACES) unreadable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misplaced {
    /// A line that is not a place and its path.
    #[error("\"{0}\" is no place and its absolute path of lower-case letters")]
    Unplaced(String),
    /// A place this does not read.
    #[error("{0} is no place this reads")]
    Unknown(String),
    /// A place said twice.
    #[error("\"{0}\" says a place a second time")]
    Twice(String),
    /// A place not said.
    #[error("the checkout, cargo-home and rustup-home are each to be named")]
    Unnamed,
}

/// [`PLACES`](super::programs::PLACES)'s text read: each line but the
/// blank and those of a `#` a place and its path, split at one space, the
/// path absolute and of lower-case letters and slashes, each place once.
///
/// # Errors
///
/// [`Misplaced`], at the first line that is.
pub fn read_places(text: &str) -> Result<Places, Misplaced> {
    let (mut checkout, mut cargo_home, mut rustup_home) = (None, None, None);
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((place, path)) = line.split_once(' ').filter(|(_, path)| neutral(path)) else {
            return Err(Misplaced::Unplaced(line.to_owned()));
        };
        let slot = match place {
            "checkout" => &mut checkout,
            "cargo-home" => &mut cargo_home,
            "rustup-home" => &mut rustup_home,
            other => return Err(Misplaced::Unknown(other.to_owned())),
        };
        if slot.replace(path.to_owned()).is_some() {
            return Err(Misplaced::Twice(line.to_owned()));
        }
    }
    match (checkout, cargo_home, rustup_home) {
        (Some(checkout), Some(cargo_home), Some(rustup_home)) => Ok(Places {
            checkout,
            cargo_home,
            rustup_home,
        }),
        _ => Err(Misplaced::Unnamed),
    }
}

/// Whether `path` is a neutral path: absolute, of lower-case letters and
/// slashes.
fn neutral(path: &str) -> bool {
    path.starts_with('/')
        && path
            .chars()
            .all(|character| character == '/' || character.is_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::{Misplaced, Places, read_places};
    use crate::release::programs::PLACES;

    /// The neutral paths, as the checkout this crate is in holds them
    /// ([`PLACES`]).
    const NEUTRAL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data/release-paths");

    /// Requirement: the neutral paths are read as the file's rule says, and
    /// refused where it refuses them. Technique: the repository's file, and
    /// each kind of malformed line. Oracle: the file's own rule.
    #[test]
    fn the_neutral_paths_are_read_and_a_malformed_line_refused() {
        assert!(NEUTRAL.ends_with(PLACES), "the file named twice alike");
        let text = std::fs::read_to_string(NEUTRAL).expect("the file");
        assert_eq!(
            read_places(&text),
            Ok(Places {
                checkout: "/atomos".to_owned(),
                cargo_home: "/cargo".to_owned(),
                rustup_home: "/rustup".to_owned(),
            })
        );
        let whole = "checkout /a\ncargo-home /c\nrustup-home /r\n";
        for (text, refused) in [
            (
                format!("{whole}checkout\n"),
                Misplaced::Unplaced("checkout".to_owned()),
            ),
            (
                format!("checkout a\n{whole}"),
                Misplaced::Unplaced("checkout a".to_owned()),
            ),
            (
                format!("checkout /A\n{whole}"),
                Misplaced::Unplaced("checkout /A".to_owned()),
            ),
            (
                format!("{whole}home /h\n"),
                Misplaced::Unknown("home".to_owned()),
            ),
            (
                format!("{whole}cargo-home /d\n"),
                Misplaced::Twice("cargo-home /d".to_owned()),
            ),
            (
                "# none\n\ncheckout /a\ncargo-home /c\n".to_owned(),
                Misplaced::Unnamed,
            ),
        ] {
            assert_eq!(read_places(&text), Err(refused), "{text}");
        }
    }
}
