// SPDX-License-Identifier: Apache-2.0

//! A suite's `Release` file, as Debian's repository format writes it: one
//! paragraph, the text an `InRelease` file signs.
//!
//! Read here once its signature holds -- the engine's verifier checks it
//! (decision 0024) and hands over the text it signed: its `Date` and
//! `Valid-Until`, which the caller holds to its clock, and its `SHA256`
//! field, a line for each file of the suite -- the hash, the size and the
//! path under the suite -- by which every index is held to what the
//! archive signed. A line of that field that is not those three is
//! refused, never passed over: a signed file read in part is a file read
//! otherwise than signed.

use crate::paragraph::{self, Paragraph};

atomos_error::error! {
    /// Why a text is not a release file.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is not a control file's paragraphs.
        #[error("not a control file's paragraphs")]
        Paragraph(#[source] paragraph::Error),
        /// Not one paragraph: none, or more.
        #[error("{0} paragraphs, where a release file is one")]
        Paragraphs(usize),
        /// A field of one line that is more.
        #[error("its {0} is more than one line")]
        NotSimple(&'static str),
        /// A line of `SHA256` that is not a hash, a size and a path, or a
        /// first line with something on it.
        #[error("{0:?} is not a line of SHA256: a hash of 64 hexadecimal digits, a size and a path")]
        Listed(String),
    }
}

/// A file the release lists: its SHA-256, its size and its path under the
/// suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listed<'a> {
    /// Its SHA-256, in hexadecimal as the release writes it.
    pub sha256: &'a str,
    /// Its size, in bytes.
    pub size: u64,
    /// Its path under the suite: `main/binary-amd64/Packages.xz`.
    pub path: &'a str,
}

/// A release file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release<'a> {
    /// When the archive made it, as it writes the moment; none where it
    /// says none.
    pub date: Option<&'a str>,
    /// Until when it is good, the same way.
    pub valid_until: Option<&'a str>,
    /// What its `SHA256` lists, in its order.
    pub sha256: Vec<Listed<'a>>,
    /// Its paragraph, every field of it.
    pub paragraph: Paragraph<'a>,
}

impl<'a> Release<'a> {
    /// What it lists at `path`, where it lists it.
    #[must_use]
    pub fn listed(&self, path: &str) -> Option<Listed<'a>> {
        self.sha256
            .iter()
            .copied()
            .find(|listed| listed.path == path)
    }
}

/// The release file `text`.
///
/// # Errors
///
/// [`Error`], for a text that is not one paragraph, a date of more than
/// one line, or a line of `SHA256` that does not read.
pub fn read(text: &str) -> Result<Release<'_>, Error> {
    let mut all = paragraph::read(text).map_err(Error::Paragraph)?;
    if all.len() != 1 {
        return Err(Error::Paragraphs(all.len()));
    }
    let paragraph = all.remove(0);
    let simple = |field: &'static str| {
        paragraph
            .get(field)
            .map(|value| value.simple().ok_or(Error::NotSimple(field)))
            .transpose()
    };
    let (date, valid_until) = (simple("Date")?, simple("Valid-Until")?);
    let sha256 = match paragraph.get("SHA256") {
        Some(value) if !value.first().is_empty() => {
            return Err(Error::Listed(value.first().to_owned()));
        }
        Some(value) => value.lines().map(listed).collect::<Result<_, _>>()?,
        None => Vec::new(),
    };
    Ok(Release {
        date,
        valid_until,
        sha256,
        paragraph,
    })
}

/// One line of `SHA256`: a hash, a size and a path.
fn listed(line: &str) -> Result<Listed<'_>, Error> {
    let refused = || Error::Listed(line.to_owned());
    let words: Vec<&str> = line
        .split([' ', '\t'])
        .filter(|word| !word.is_empty())
        .collect();
    let [sha256, size, path] = words.as_slice() else {
        return Err(refused());
    };
    if !crate::digest::is_sha256(sha256) {
        return Err(refused());
    }
    let size = size.parse().map_err(|_| refused())?;
    Ok(Listed { sha256, size, path })
}

#[cfg(test)]
mod tests {
    use super::{Error, Listed, read};

    // Technique: the release file's fields as equivalence classes, each
    // line of `SHA256` at the boundaries of its three words; oracle:
    // Debian's repository format.

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn a_release_reads_as_its_dates_and_the_files_it_lists() {
        let text = format!(
            "Origin: Debian\nDate: Sat, 13 Dec 2026 09:00:00 UTC\n\
             Valid-Until: Sat, 20 Dec 2026 09:00:00 UTC\nMD5Sum:\n 00 1 x\n\
             SHA256:\n {SHA}  1234 main/binary-amd64/Packages\n {SHA} 99\tmain/binary-amd64/Packages.xz\n"
        );
        let release = read(&text).expect("it reads");
        assert_eq!(release.date, Some("Sat, 13 Dec 2026 09:00:00 UTC"));
        assert_eq!(release.valid_until, Some("Sat, 20 Dec 2026 09:00:00 UTC"));
        assert_eq!(
            release.listed("main/binary-amd64/Packages.xz"),
            Some(Listed {
                sha256: SHA,
                size: 99,
                path: "main/binary-amd64/Packages.xz"
            })
        );
        assert_eq!(release.sha256.len(), 2);
        assert_eq!(release.listed("contrib/binary-amd64/Packages"), None);
        assert_eq!(
            release.paragraph.get("Origin").map(|value| value.first()),
            Some("Debian")
        );
    }

    #[test]
    fn a_release_that_says_nothing_lists_nothing() {
        let release = read("Origin: Debian\n").expect("it reads");
        assert_eq!((release.date, release.valid_until), (None, None));
        assert_eq!(release.sha256, Vec::new());
    }

    #[test]
    fn a_release_that_does_not_read_whole_is_refused() {
        let line = |text: &str| Error::Listed(text.to_owned());
        for (text, refused) in [
            (String::new(), Error::Paragraphs(0)),
            ("A: 1\n\nB: 2\n".to_owned(), Error::Paragraphs(2)),
            ("Date: a\n b\n".to_owned(), Error::NotSimple("Date")),
            (
                "Valid-Until: a\n b\n".to_owned(),
                Error::NotSimple("Valid-Until"),
            ),
            ("SHA256: x\n".to_owned(), line("x")),
            (format!("SHA256:\n {SHA} 1\n"), line(&format!("{SHA} 1"))),
            (
                format!("SHA256:\n {SHA} 1 a b\n"),
                line(&format!("{SHA} 1 a b")),
            ),
            (
                format!("SHA256:\n {SHA} big a\n"),
                line(&format!("{SHA} big a")),
            ),
            ("SHA256:\n 12 1 a\n".to_owned(), line("12 1 a")),
            (
                format!("SHA256:\n {} 1 a\n", "z".repeat(64)),
                line(&format!("{} 1 a", "z".repeat(64))),
            ),
        ] {
            assert_eq!(read(&text), Err(refused), "{text:?}");
        }
        assert!(matches!(read("nothing\n"), Err(Error::Paragraph(_))));
    }
}
