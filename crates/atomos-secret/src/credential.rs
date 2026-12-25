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

/// What systemd gives a service for a credential it starts without where
/// the credential's source gives nothing -- the keyring with no vault open,
/// a file not there -- the default its unit sets (`SetCredential=`):
/// words, true of either, not a key or a certificate. Not nothing:
/// systemd 257 ignores a `SetCredential=` with no value ("Invalid syntax"),
/// and then fails the unit's start for the credential it cannot load.
pub const NOT_GIVEN: &str = "not given: its source gave nothing at this start";

/// Whether `read`, a credential read whole, is one its source gave: not
/// [`NOT_GIVEN`], whole -- judged before any parser sees its bytes, by
/// [`given_bytes`] and by a reader of a credential's file by its path.
#[must_use]
pub fn is_given(read: &[u8]) -> bool {
    read != NOT_GIVEN.as_bytes()
}

/// The credential `name` in `directory`, read as [`bytes`] reads it -- or
/// none where it is [`NOT_GIVEN`]: its source gave nothing at this start,
/// and the service starts without it.
///
/// # Errors
///
/// [`Error`], why it could not be read.
pub fn given_bytes(directory: Option<&Path>, name: &str) -> Result<Option<Bytes>, Error> {
    read_whole(directory, name, |read| {
        Ok(is_given(read).then(|| crate::bytes(read)))
    })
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

    use super::{Error, LONGEST, NOT_GIVEN, bytes, directory, given_bytes, is_given, text};

    #[test]
    fn the_default_is_no_certificate_and_no_key_and_is_judged_whole() {
        // Technique: specification-based, the two forms a certificate and
        // a key are written in, and the boundary of a credential that holds
        // the default and one byte more. Oracle: RFC 7468 section 2 -- PEM
        // text begins with "-----BEGIN " -- and X.690 section 8.9 -- DER of
        // a certificate or a key is a SEQUENCE, its first byte 0x30.
        assert!(!NOT_GIVEN.starts_with("-----"));
        assert_ne!(NOT_GIVEN.as_bytes().first(), Some(&0x30));
        assert!(!is_given(NOT_GIVEN.as_bytes()));
        assert!(is_given(format!("{NOT_GIVEN}\n").as_bytes()));
        assert!(is_given(b"-----BEGIN CERTIFICATE-----"));
        assert!(is_given(b""));
    }

    /// A credentials directory holding `files`, as systemd lays one out.
    fn laid(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        for (name, contents) in files {
            std::fs::write(directory.path().join(name), contents).expect("written");
        }
        directory
    }

    /// Verifies: REQ-VAULT-47. Technique: partition. Oracle: specification.
    ///
    /// systemd.exec(5): a credential is the file of its name, its bytes as
    /// they were handed over.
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

    /// systemd.exec(5), `SetCredential=`: the default a unit sets for a
    /// credential it starts without is what it is handed where the source
    /// gave nothing. Equivalence classes: the default, which is none; a
    /// credential, which is its bytes -- the default with a line's end
    /// among them, which is no default; and one not there, which is its
    /// error. The oracle is the bytes written.
    #[test]
    fn a_credential_given_its_default_is_none_and_any_other_its_bytes() {
        let directory = laid(&[
            ("default", NOT_GIVEN.as_bytes()),
            ("key.pem", b"-----BEGIN PRIVATE KEY-----\n"),
            ("ended", format!("{NOT_GIVEN}\n").as_bytes()),
        ]);
        let at = Some(directory.path());
        assert!(given_bytes(at, "default").expect("read").is_none());
        let read = given_bytes(at, "key.pem").expect("read").expect("given");
        assert_eq!(read.expose_secret(), b"-----BEGIN PRIVATE KEY-----\n");
        let ended = given_bytes(at, "ended").expect("read").expect("given");
        assert_eq!(ended.expose_secret().len(), NOT_GIVEN.len() + 1);
        assert!(matches!(
            given_bytes(at, "missing"),
            Err(Error::Absent { name }) if name == "missing"
        ));
    }

    /// Verifies: REQ-VAULT-49. Technique: partition. Oracle: specification.
    ///
    /// A line's end is the file's, never the secret's: one `\n` or `\r\n`
    /// at the end goes, anything else stays, whatever endings a file is
    /// written with.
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

    /// Verifies: REQ-VAULT-47. Technique: partition. Oracle: specification.
    ///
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

    /// Verifies: REQ-VAULT-47. Technique: fault-injection. Oracle: specification.
    ///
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

    /// Verifies: REQ-VAULT-47. Technique: boundary. Oracle: specification (1 MiB, systemd's
    /// `CREDENTIAL_SIZE_MAX`).
    ///
    /// The bound: a credential of exactly `LONGEST` bytes is read, one byte
    /// more is refused.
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

    /// Verifies: REQ-VAULT-48. Technique: fault-injection. Oracle: specification.
    ///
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
        /// Verifies: REQ-VAULT-47. Technique: property. Oracle: relation (a round trip).
        ///
        /// Any bytes handed over come back the same.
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
