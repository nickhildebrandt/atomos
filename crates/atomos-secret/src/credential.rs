// SPDX-License-Identifier: Apache-2.0

//! The one reader of a credential: a secret systemd hands a service as a
//! file in the directory `$CREDENTIALS_DIRECTORY` names (systemd.exec(5),
//! "Credentials"), read straight into a [`SecretBox`](crate::SecretBox).
//!
//! systemd lays each credential on a filesystem of the unit's own in
//! memory, readable by the unit alone, and bounds it at [`LONGEST`] bytes.
//! The reader asks the file how long it is and reads it into a buffer of
//! that size and one byte more, which never grows: a buffer that grows is
//! moved, and the old place is freed unwiped. A file longer than it said, or
//! longer than systemd lets a credential be, is refused rather than read
//! further. What is read is copied into a box of its exact length, and the
//! buffer wiped.
//!
//! Every service of atomos's reads its credentials here: a secret is never
//! a plain `String` on its way in.

use std::io;
use std::path::{Path, PathBuf};

use crate::{Bytes, SecretString};

/// The variable systemd names the credentials directory in.
pub const DIRECTORY: &str = "CREDENTIALS_DIRECTORY";

/// The longest credential systemd hands a unit: 1 MiB, its
/// `CREDENTIAL_SIZE_MAX`.
pub const LONGEST: usize = 1024 * 1024;

/// Why a credential could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The service was started with no credentials directory: its unit
    /// loads none, or it was started by hand.
    #[error("no credentials directory was handed over (${DIRECTORY} is not set)")]
    Ungiven,
    /// The directory holds no credential of the name.
    #[error("the credential `{name}` was not handed over")]
    Absent {
        /// The credential's name.
        name: String,
    },
    /// The name is no file's name in one directory: empty, `.`, `..`, or
    /// holding a `/` or a NUL.
    #[error("`{name}` is no credential's name")]
    Unnamed {
        /// The name as it was asked for.
        name: String,
    },
    /// It is there and could not be read.
    #[error("the credential `{name}` could not be read")]
    Unread {
        /// The credential's name.
        name: String,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// It is longer than systemd lets a credential be, or grew while it
    /// was read.
    #[error("the credential `{name}` is longer than {LONGEST} bytes, or grew while it was read")]
    Oversized {
        /// The credential's name.
        name: String,
    },
    /// It is no regular file -- a directory, a FIFO, a device -- which
    /// systemd never hands over, and which an open might wait on for ever.
    #[error("the credential `{name}` is no regular file")]
    Irregular {
        /// The credential's name.
        name: String,
    },
    /// A credential read as text is not UTF-8.
    #[error("the credential `{name}` is no text")]
    Untext {
        /// The credential's name.
        name: String,
    },
}

/// What a unit is handed in place of a credential whose file is not made
/// yet: the default its manager hands where the file does not read
/// (`SetCredential=` beside the `LoadCredential=` from the file,
/// systemd.exec(5)), which the unit writer writes from this one constant
/// (`atomos_config::schema::update::NOT_MADE_YET`). A sentence, which no
/// certificate and no key equals: no PEM armour, which begins with
/// `-----`, and no DER, whose first byte is a SEQUENCE's, `0x30`; of
/// letters and spaces alone, which a unit's line holds as they are.
pub const NOT_MADE_YET: &str = "the file this credential is loaded from is not made yet";

/// A credential as it was read: what its file holds, or the sentence that
/// says the file is not made yet ([`NOT_MADE_YET`]) -- judged before any
/// parser sees its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handed<T> {
    /// What the file holds.
    Made(T),
    /// The file is not made yet.
    NotMadeYet,
}

impl<T> Handed<T> {
    /// `read`, judged by its bytes, which `bytes` shows: not made yet
    /// where they are [`NOT_MADE_YET`]'s, whole.
    pub fn judged(read: T, bytes: impl FnOnce(&T) -> &[u8]) -> Self {
        if bytes(&read) == NOT_MADE_YET.as_bytes() {
            Self::NotMadeYet
        } else {
            Self::Made(read)
        }
    }

    /// Whether its file is made.
    pub const fn is_made(&self) -> bool {
        matches!(self, Self::Made(_))
    }
}

/// The credentials directory systemd handed this process, where it handed
/// one: what [`bytes`] and [`text`] are given in a service's program.
#[must_use]
pub fn directory() -> Option<PathBuf> {
    std::env::var_os(DIRECTORY).map(PathBuf::from)
}

/// The credential `name` in `directory`, read whole into [`Bytes`]: a key or
/// a certificate's private half, as systemd handed it.
///
/// # Errors
///
/// [`Error`], why it could not be read.
pub fn bytes(directory: Option<&Path>, name: &str) -> Result<Bytes, Error> {
    read_whole(directory, name, |read| Ok(crate::bytes(read)))
}

/// The credential `name` in `directory`, read as text into a
/// [`SecretString`]: a password, a passphrase, a token. One line's end at
/// its end -- `\n`, or `\r\n` -- is the end of the line a file was written
/// as, never part of the secret, and is not kept.
///
/// # Errors
///
/// [`Error`], why it could not be read; [`Error::Untext`] where it is not
/// UTF-8.
pub fn text(directory: Option<&Path>, name: &str) -> Result<SecretString, Error> {
    read_whole(directory, name, |read| {
        let text = std::str::from_utf8(read).map_err(|_| Error::Untext {
            name: name.to_owned(),
        })?;
        let line = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text);
        Ok(SecretString::from(line))
    })
}

/// The credential `name` in `directory`, read whole into a buffer that
/// never grows ([`crate::whole`]), and handed to `kept`, which copies what
/// it keeps into a box of its own.
fn read_whole<T>(
    directory: Option<&Path>,
    name: &str,
    kept: impl FnOnce(&[u8]) -> Result<T, Error>,
) -> Result<T, Error> {
    let directory = directory.ok_or(Error::Ungiven)?;
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(Error::Unnamed {
            name: name.to_owned(),
        });
    }
    let unread = |source: io::Error| match source.kind() {
        io::ErrorKind::NotFound => Error::Absent {
            name: name.to_owned(),
        },
        io::ErrorKind::FileTooLarge => Error::Oversized {
            name: name.to_owned(),
        },
        _ => Error::Unread {
            name: name.to_owned(),
            source,
        },
    };
    let path = directory.join(name);
    // Looked at before it is opened: a FIFO's open waits for a writer.
    if !std::fs::metadata(&path).map_err(unread)?.is_file() {
        return Err(Error::Irregular {
            name: name.to_owned(),
        });
    }
    let mut file = std::fs::File::open(path).map_err(unread)?;
    // As long as the file says it is: a file longer than it said is
    // refused, as one longer than systemd lets a credential be.
    let said = usize::try_from(file.metadata().map_err(unread)?.len()).unwrap_or(usize::MAX);
    if said > LONGEST {
        return Err(unread(io::ErrorKind::FileTooLarge.into()));
    }
    let read = crate::whole(&mut file, said).map_err(unread)?;
    kept(read.expose_secret())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::{Error, Handed, LONGEST, NOT_MADE_YET, bytes, directory, text};

    #[test]
    fn the_sentence_a_file_not_made_yet_is_handed_as_is_no_certificate_and_no_key() {
        // Technique: specification-based, the two forms a certificate and
        // a key are written in, and the boundary of a file that holds the
        // sentence and one byte more. Oracle: RFC 7468 section 2 -- PEM
        // text begins with "-----BEGIN " -- and X.690 section 8.9 -- DER of
        // a certificate or a key is a SEQUENCE, its first byte 0x30 -- and
        // of letters and spaces alone, which a unit's line holds as they
        // are.
        assert!(!NOT_MADE_YET.starts_with("-----"));
        assert_ne!(NOT_MADE_YET.as_bytes().first(), Some(&0x30));
        assert!(
            NOT_MADE_YET
                .bytes()
                .all(|byte| byte.is_ascii_alphabetic() || byte == b' '),
            "{NOT_MADE_YET}"
        );
        let judged = |bytes: &[u8]| Handed::judged(bytes.to_vec(), Vec::as_slice);
        assert_eq!(judged(NOT_MADE_YET.as_bytes()), Handed::NotMadeYet);
        assert!(!judged(NOT_MADE_YET.as_bytes()).is_made());
        let longer = format!("{NOT_MADE_YET}\n");
        assert_eq!(
            judged(longer.as_bytes()),
            Handed::Made(longer.as_bytes().to_vec())
        );
        assert!(judged(b"-----BEGIN CERTIFICATE-----").is_made());
        assert!(judged(b"").is_made());
    }

    /// A credentials directory holding `files`, as systemd lays one out.
    fn laid(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        for (name, contents) in files {
            std::fs::write(directory.path().join(name), contents).expect("written");
        }
        directory
    }

    /// systemd.exec(5): a credential is the file of its name, its bytes as
    /// they were handed over. The oracle is the bytes written.
    #[test]
    fn a_credential_is_read_as_the_bytes_it_was_handed_over_as() {
        let directory = laid(&[
            ("key.pem", b"-----BEGIN PRIVATE KEY-----\nAAAA\n"),
            ("empty", b""),
        ]);
        let read = bytes(Some(directory.path()), "key.pem").expect("read");
        assert_eq!(read.expose_secret(), b"-----BEGIN PRIVATE KEY-----\nAAAA\n");
        let empty = bytes(Some(directory.path()), "empty").expect("read");
        assert_eq!(empty.expose_secret(), b"");
    }

    /// A line's end is the file's, never the secret's: one `\n` or `\r\n`
    /// at the end goes, anything else stays (equivalence classes of the
    /// endings a file is written with).
    #[test]
    fn a_text_loses_one_line_s_end_and_nothing_else() {
        let directory = laid(&[
            ("plain", b"hunter2"),
            ("unix", b"hunter2\n"),
            ("dos", b"hunter2\r\n"),
            ("two", b"hunter2\n\n"),
            ("carriage", b"hunter2\r"),
            ("inner", b"hun\nter2\n"),
        ]);
        let read = |name: &str| {
            text(Some(directory.path()), name)
                .expect("read")
                .expose_secret()
                .to_owned()
        };
        assert_eq!(read("plain"), "hunter2");
        assert_eq!(read("unix"), "hunter2");
        assert_eq!(read("dos"), "hunter2");
        assert_eq!(read("two"), "hunter2\n");
        assert_eq!(read("carriage"), "hunter2\r");
        assert_eq!(read("inner"), "hun\nter2");
    }

    /// Every way a credential is not there, or not one, is its own error,
    /// naming the credential and never its contents.
    #[test]
    fn a_credential_not_handed_over_is_said_by_its_name() {
        let directory = laid(&[("binary", &[0xff, 0xfe, b's', b'e', b'c'])]);
        let at = Some(directory.path());
        assert!(matches!(bytes(None, "key"), Err(Error::Ungiven)));
        assert!(matches!(text(None, "key"), Err(Error::Ungiven)));
        let absent = bytes(at, "missing").expect_err("absent");
        assert!(matches!(&absent, Error::Absent { name } if name == "missing"));
        assert_eq!(
            absent.to_string(),
            "the credential `missing` was not handed over"
        );
        for name in ["", ".", "..", "../key", "a/b", "nul\0"] {
            let unnamed = bytes(at, name).expect_err("no name");
            assert!(
                matches!(&unnamed, Error::Unnamed { name: said } if said == name),
                "{name:?}"
            );
        }
        std::fs::create_dir(directory.path().join("folder")).expect("a directory");
        let irregular = bytes(at, "folder").expect_err("no file");
        assert!(matches!(&irregular, Error::Irregular { name } if name == "folder"));
        assert_eq!(
            irregular.to_string(),
            "the credential `folder` is no regular file"
        );
        let untext = text(at, "binary").expect_err("no text");
        assert!(matches!(&untext, Error::Untext { name } if name == "binary"));
        assert!(
            !untext.to_string().contains("sec"),
            "the error says the credential's contents"
        );
        assert_eq!(
            Error::Ungiven.to_string(),
            "no credentials directory was handed over ($CREDENTIALS_DIRECTORY is not set)"
        );
    }

    /// A name the system cannot follow -- a link to itself -- cannot be
    /// read: the error is the system's, kept as its source (§5d rule 39).
    #[test]
    fn a_credential_that_cannot_be_read_says_why_beneath() {
        let directory = laid(&[]);
        std::os::unix::fs::symlink("a-loop", directory.path().join("a-loop")).expect("made");
        let unread = bytes(Some(directory.path()), "a-loop").expect_err("unread");
        let Error::Unread { name, source } = &unread else {
            panic!("another error than Unread");
        };
        assert_eq!(name, "a-loop");
        // ELOOP, the system's word for a link it gave up following.
        assert_eq!(source.raw_os_error(), Some(40));
        assert_eq!(
            unread.to_string(),
            "the credential `a-loop` could not be read"
        );
    }

    /// The bound: a credential of exactly `LONGEST` bytes is read, one byte
    /// more is refused (boundary values of systemd's `CREDENTIAL_SIZE_MAX`).
    #[test]
    fn a_credential_is_read_up_to_systemd_s_bound_and_refused_past_it() {
        let longest = LONGEST;
        let directory = laid(&[]);
        std::fs::write(directory.path().join("longest"), vec![b'a'; longest]).expect("written");
        std::fs::write(directory.path().join("past"), vec![b'a'; longest + 1]).expect("written");
        let read = bytes(Some(directory.path()), "longest").expect("read");
        assert_eq!(read.expose_secret().len(), longest);
        let past = bytes(Some(directory.path()), "past").expect_err("refused");
        assert!(matches!(&past, Error::Oversized { name } if name == "past"));
        assert_eq!(
            past.to_string(),
            "the credential `past` is longer than 1048576 bytes, or grew while it was read"
        );
    }

    /// A file that says it is empty and is not -- a file of the kernel's,
    /// which says nought and holds a line -- holds more than its buffer:
    /// refused, never grown.
    #[test]
    fn a_file_longer_than_it_says_is_refused_rather_than_grown() {
        let kernel = Path::new("/proc/self");
        assert_eq!(
            std::fs::metadata(kernel.join("stat")).expect("there").len(),
            0,
            "the kernel says its file is empty"
        );
        let refused = bytes(Some(kernel), "stat").expect_err("refused");
        assert!(matches!(&refused, Error::Oversized { name } if name == "stat"));
    }

    #[test]
    fn the_directory_is_the_one_systemd_names() {
        // The test binary is started without credentials unless a unit
        // hands it some: what the environment says is the answer.
        assert_eq!(
            directory(),
            std::env::var_os("CREDENTIALS_DIRECTORY").map(std::path::PathBuf::from)
        );
        assert_eq!(super::DIRECTORY, "CREDENTIALS_DIRECTORY");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Any bytes handed over come back the same (a property test; the
        /// oracle is the bytes written).
        #[test]
        fn any_credential_comes_back_as_it_was_handed_over(
            contents in proptest::collection::vec(any::<u8>(), 0..4096),
        ) {
            let directory = laid(&[("any", &contents)]);
            let read = bytes(Some(Path::new(directory.path())), "any").expect("read");
            prop_assert_eq!(read.expose_secret(), contents.as_slice());
        }
    }
}
