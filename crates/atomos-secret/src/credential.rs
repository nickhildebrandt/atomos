// SPDX-License-Identifier: MIT OR Apache-2.0

//! The one reader of a credential: a secret systemd hands a service as a
//! file in the directory `$CREDENTIALS_DIRECTORY` names (systemd.exec(5),
//! "Credentials"), read straight into a [`SecretBox`] --
//! and of a key of a length its reader names ([`key`]), whether systemd
//! handed it over or a program keeps it in a file of its own.
//!
//! **The open.** A credential is opened by its name as it is, never looked
//! at first: by [`regular`], `openat(2)` with `READ_UNFOLLOWED` --
//! `O_NOFOLLOW`, so that a symbolic link at the name is refused by the open
//! itself ([`Error::Linked`]), whenever it was put there; `O_NONBLOCK`, so
//! that a named pipe opens at once rather than waiting for a writer;
//! `O_NOCTTY`, so that a terminal never becomes the service's; `O_CLOEXEC`.
//! What it is -- a regular file, how long, whose, open to whom -- is then
//! asked of the open descriptor (`fstat(2)`), the one file that is read: a
//! look at the name before the open would judge a file the name may no
//! longer be by the time it is opened.
//!
//! **The read.** systemd lays each credential on a filesystem of the unit's
//! own in memory, readable by the unit alone, and bounds it at [`LONGEST`]
//! bytes. [`bytes`] and [`text`] read the file into a buffer of the length
//! it says and one byte more, which never grows: a buffer that grows is
//! moved, and the old place is freed unwiped. A file longer than it said,
//! or longer than systemd lets a credential be, is refused rather than read
//! further. What is read is copied into a box of its exact length, and the
//! buffer wiped. [`key`] reads a key of the length its caller names
//! straight into its box, nothing of it anywhere else, and refuses a file
//! of any other length, or one open to more than its caller allows
//! ([`Access`]).
//!
//! Every service of atomos's reads its credentials here, and every key of a
//! fixed length kept in a file is read by [`key`]: a secret is never a plain
//! `String` on its way in.

use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::file::{Irregular, regular};

use crate::{Bytes, SecretBox, SecretString, Zeroize as _};

/// The variable systemd names the credentials directory in.
pub const DIRECTORY: &str = "CREDENTIALS_DIRECTORY";

/// The longest credential systemd hands a unit: 1 MiB, its
/// `CREDENTIAL_SIZE_MAX`.
pub const LONGEST: usize = 1024 * 1024;

/// A file's permission bits for others than its owner and its group.
const OTHERS: u32 = 0o007;

/// A file's permission bits for its group.
const GROUP: u32 = 0o070;

atomos_error::error! {
    /// Why a credential could not be read.
    #[derive(Debug)]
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
        /// It says it is longer than systemd lets a credential be.
        #[error("the credential `{name}` is longer than {LONGEST} bytes")]
        Oversized {
            /// The credential's name.
            name: String,
        },
        /// It held more than its descriptor said when it was opened: it grew
        /// while it was read, or it is a file of the kernel's that says less
        /// than it holds. What is past what it said is never read.
        #[error("the credential `{name}` holds more than its descriptor said")]
        Grown {
            /// The credential's name.
            name: String,
        },
        /// It is no regular file -- a directory, a named pipe, a socket, a
        /// device -- which systemd never hands over: said by its open
        /// descriptor, or by the open itself where the kernel opens no such
        /// file (`ENXIO`: a socket, a device without its driver).
        #[error("the credential `{name}` is no regular file")]
        Irregular {
            /// The credential's name.
            name: String,
        },
        /// Its name is a symbolic link, which is never followed: the kernel's
        /// `ELOOP` at an open that follows no link at the name (open(2),
        /// `O_NOFOLLOW`). A loop of links on the way to the directory is
        /// answered with the same number, and said the same.
        #[error("the credential `{name}` is a symbolic link, which is never followed")]
        Linked {
            /// The credential's name.
            name: String,
        },
        /// A key's file is open to others than its owner and its group: a bit
        /// of others', which no reader allows.
        #[error(
            "the credential `{name}` is open to others than its owner and its group (mode {mode:04o})"
        )]
        Exposed {
            /// The credential's name.
            name: String,
            /// Its permission bits, as its descriptor says them.
            mode: u32,
        },
        /// A key's file is open to its group further than its reader allows.
        #[error(
            "the credential `{name}` is open to its group (mode {mode:04o}) further than its reader allows ({allowed:04o})"
        )]
        Shared {
            /// The credential's name.
            name: String,
            /// Its permission bits, as its descriptor says them.
            mode: u32,
            /// The group's bits its reader allows ([`Access::group`]).
            allowed: u32,
        },
        /// A key's file is another account's than its reader names.
        #[error("the credential `{name}` is the account {uid}'s, where it is to be {owner}'s")]
        Owned {
            /// The credential's name.
            name: String,
            /// Whose it is.
            uid: u32,
            /// Whose it is to be ([`Access::owner`]).
            owner: u32,
        },
        /// A key's file holds another number of bytes than its reader names --
        /// by what its descriptor says, or by what was read where it shrank
        /// while it was read.
        #[error("the credential `{name}` holds {length} bytes, where it is to hold {expected}")]
        Length {
            /// The credential's name.
            name: String,
            /// How many it holds.
            length: u64,
            /// How many it is to hold.
            expected: usize,
        },
        /// A credential read as text is not UTF-8.
        #[error("the credential `{name}` is no text")]
        Untext {
            /// The credential's name.
            name: String,
        },
    }
}

/// Whom a key's file may be open to beside its owner, and whose it is to
/// be: what [`key`] holds the file to. Others than its owner and its group
/// may never have a bit of it, whatever the access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    /// The group's permission bits the file may have (of `0o070`); any
    /// other bit of the group's is refused ([`Error::Shared`]). A
    /// credential systemd copies for a unit that runs as another user is
    /// root's, its reading granted to the unit by an access control list
    /// whose mask the group's bits show (`0o040`: `LoadCredential=` as the
    /// release deployment saw it on systemd 257, 2026-12-27).
    pub group: u32,
    /// The account the file is to be owned by ([`Error::Owned`]), where it
    /// matters; any where none -- a credential is the manager's copy,
    /// whoever's it is.
    pub owner: Option<u32>,
}

/// The credentials directory systemd handed this process, where it handed
/// one: what [`bytes`], [`text`] and [`key`] are given in a service's
/// program.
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

/// The key `name` in `directory` -- a credential systemd handed over, or a
/// file a program keeps its key in -- of exactly `N` bytes, read straight
/// into its box: a regular file, `access.owner`'s where it names one, with
/// no bit for others and none of its group's beyond `access.group`, as its
/// open descriptor says, and of `N` bytes, as it says and as it reads.
///
/// # Errors
///
/// [`Error`], why it could not be read: [`Error::Irregular`],
/// [`Error::Linked`], [`Error::Owned`], [`Error::Exposed`],
/// [`Error::Shared`] or [`Error::Length`] where it is not such a key, and
/// [`Error::Grown`] where it held more than its descriptor said.
pub fn key<const N: usize>(
    directory: Option<&Path>,
    name: &str,
    access: Access,
) -> Result<SecretBox<[u8; N]>, Error> {
    let (mut file, metadata) = opened(directory, name)?;
    let named = || name.to_owned();
    if let Some(owner) = access.owner
        && metadata.uid() != owner
    {
        return Err(Error::Owned {
            name: named(),
            uid: metadata.uid(),
            owner,
        });
    }
    let mode = metadata.mode() & 0o7777;
    if mode & OTHERS != 0 {
        return Err(Error::Exposed {
            name: named(),
            mode,
        });
    }
    if mode & GROUP & !access.group != 0 {
        return Err(Error::Shared {
            name: named(),
            mode,
            allowed: access.group & GROUP,
        });
    }
    if usize::try_from(metadata.len()).ok() != Some(N) {
        return Err(Error::Length {
            name: named(),
            length: metadata.len(),
            expected: N,
        });
    }
    // Read straight into secret memory: no copy of it on the heap first.
    let mut key = SecretBox::<[u8; N]>::default();
    filled(&mut file, key.expose_secret_mut(), name)?;
    Ok(key)
}

/// The credential `name` in `directory`, opened as it is -- through no link
/// at its name, without waiting, held to being a regular file
/// ([`regular`]) -- and what its descriptor says of it: a link is
/// [`Error::Linked`], anything else but a regular file
/// [`Error::Irregular`].
fn opened(directory: Option<&Path>, name: &str) -> Result<(File, Metadata), Error> {
    let directory = directory.ok_or(Error::Ungiven)?;
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(Error::Unnamed {
            name: name.to_owned(),
        });
    }
    let unread = |source: io::Error| Error::Unread {
        name: name.to_owned(),
        source,
    };
    let file = match regular(&directory.join(name)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(Error::Absent {
                name: name.to_owned(),
            });
        }
        Err(error) => {
            return Err(match Irregular::of(&error) {
                Some(Irregular::Link) => Error::Linked {
                    name: name.to_owned(),
                },
                Some(_) => Error::Irregular {
                    name: name.to_owned(),
                },
                None => unread(error),
            });
        }
    };
    let metadata = file.metadata().map_err(unread)?;
    Ok((file, metadata))
}

/// `into` filled from `reader`, and `reader` at its end there: a read
/// interrupted by a signal is made again; a reader that ends before `into`
/// is full is [`Error::Length`], one that gives a byte more
/// [`Error::Grown`], that byte wiped.
fn filled(reader: &mut impl Read, into: &mut [u8], name: &str) -> Result<(), Error> {
    let unread = |source: io::Error| Error::Unread {
        name: name.to_owned(),
        source,
    };
    let mut count = 0;
    while count < into.len() {
        match reader.read(&mut into[count..]) {
            Ok(0) => {
                return Err(Error::Length {
                    name: name.to_owned(),
                    length: u64::try_from(count).unwrap_or(u64::MAX),
                    expected: into.len(),
                });
            }
            Ok(read) => count += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(unread(error)),
        }
    }
    let mut past = [0; 1];
    loop {
        match reader.read(&mut past) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                past.zeroize();
                return Err(Error::Grown {
                    name: name.to_owned(),
                });
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(unread(error)),
        }
    }
}

/// The credential `name` in `directory`, read whole into a buffer that
/// never grows ([`crate::whole`]), and handed to `kept`, which copies what
/// it keeps into a box of its own.
fn read_whole<T>(
    directory: Option<&Path>,
    name: &str,
    kept: impl FnOnce(&[u8]) -> Result<T, Error>,
) -> Result<T, Error> {
    let (mut file, metadata) = opened(directory, name)?;
    // As long as the file says it is, no longer than systemd lets a
    // credential be; a file longer than it said is refused, never read
    // further.
    let said = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
    if said > LONGEST {
        return Err(Error::Oversized {
            name: name.to_owned(),
        });
    }
    let read = crate::whole(&mut file, said).map_err(|source| match source.kind() {
        io::ErrorKind::FileTooLarge => Error::Grown {
            name: name.to_owned(),
        },
        _ => Error::Unread {
            name: name.to_owned(),
            source,
        },
    })?;
    kept(read.expose_secret())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::Path;

    use proptest::prelude::*;

    use super::{
        Access, Error, LONGEST, NOT_GIVEN, bytes, directory, filled, given_bytes, is_given, key,
        text,
    };
    use crate::tests::parts;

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

    /// The file `name` in `directory` given the permission bits `mode`.
    fn moded(directory: &Path, name: &str, mode: u32) {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test gives a credential it just laid the mode the case asks"
        )]
        std::fs::set_permissions(directory.join(name), std::fs::Permissions::from_mode(mode))
            .expect("its mode");
    }

    /// A key's file as a unit's own copy is: its owner's alone.
    const ALONE: Access = Access {
        group: 0,
        owner: None,
    };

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

    /// Verifies: REQ-VAULT-47. Technique: fault-injection -- no credentials
    /// directory, a credential absent, a name that is none, a directory in
    /// its place, a file its reader may not read and one that is no text.
    /// Oracle: specification (decision 0156 as amended 2026-12-22): every
    /// way a credential is not there, or not one, is its own error, naming
    /// the credential and never its contents.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_credential_not_handed_over_is_said_by_its_name() {
        let directory = laid(&[("binary", &[0xff, 0xfe, b's', b'e', b'c'])]);
        let at = Some(directory.path());
        assert!(matches!(bytes(None, "key"), Err(Error::Ungiven)));
        assert!(matches!(text(None, "key"), Err(Error::Ungiven)));
        assert!(matches!(key::<32>(None, "key", ALONE), Err(Error::Ungiven)));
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
        {
            use std::os::unix::fs::PermissionsExt as _;
            let unpermitted = directory.path().join("unpermitted");
            std::fs::write(&unpermitted, "a secret of its own").expect("written");
            std::fs::set_permissions(&unpermitted, std::fs::Permissions::from_mode(0o000))
                .expect("unreadable");
            let unread = bytes(at, "unpermitted").expect_err("unreadable");
            assert!(
                matches!(&unread, Error::Unread { name, source }
                    if name == "unpermitted"
                        && source.kind() == std::io::ErrorKind::PermissionDenied),
                "{unread:?}"
            );
            assert_eq!(
                unread.to_string(),
                "the credential `unpermitted` could not be read"
            );
            std::fs::set_permissions(&unpermitted, std::fs::Permissions::from_mode(0o600))
                .expect("readable again");
        }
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

    /// Verifies: REQ-VAULT-47. Technique: fault-injection -- a symbolic link
    /// at a credential's name, to a regular file and to itself; partition
    /// of what a link leads to. Oracle: open(2) with `O_NOFOLLOW`: a link at
    /// the name is refused with `ELOOP`, whether it leads to a regular file
    /// or to itself, and nothing it leads to is read.
    #[test]
    fn a_link_at_a_credential_s_name_is_refused_never_followed() {
        let directory = laid(&[("key", &[7; 32])]);
        let at = Some(directory.path());
        std::os::unix::fs::symlink("a-loop", directory.path().join("a-loop")).expect("made");
        std::os::unix::fs::symlink(directory.path().join("key"), directory.path().join("link"))
            .expect("made");
        for name in ["a-loop", "link"] {
            for refused in [
                bytes(at, name).map(drop),
                text(at, name).map(drop),
                key::<32>(at, name, ALONE).map(drop),
            ] {
                assert!(
                    matches!(&refused, Err(Error::Linked { name: said }) if said == name),
                    "{name}: {refused:?}"
                );
            }
        }
        assert_eq!(
            bytes(at, "link").expect_err("refused").to_string(),
            "the credential `link` is a symbolic link, which is never followed"
        );
    }

    /// Verifies: REQ-VAULT-47. Technique: fault-injection -- in a
    /// credential's place, each thing that is no regular file: a named pipe
    /// nobody writes, a socket (`ENXIO` at the open), a directory. Oracle:
    /// open(2) with `O_NONBLOCK`: a named pipe with no writer opens at once,
    /// and what its descriptor says refuses it, within the bound a thread's
    /// answer has, never a wait for a writer that never comes.
    #[test]
    fn a_named_pipe_or_a_socket_is_refused_without_waiting() {
        // The kit's directory (§5d rule 31), whose path is short wherever it
        // lies: a socket is bound in it by its path.
        let directory =
            atomos_testkit::shallow::directory("secret-credential").expect("a directory");
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            directory.path().join("pipe"),
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a named pipe");
        let _socket = std::os::unix::net::UnixListener::bind(directory.path().join("socket"))
            .expect("a socket");
        std::fs::create_dir(directory.path().join("folder")).expect("a directory");
        let at = directory.path().to_owned();
        let (said, heard) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let answers: Vec<_> = ["pipe", "socket", "folder"]
                .into_iter()
                .flat_map(|name| {
                    [
                        bytes(Some(&at), name).map(drop),
                        text(Some(&at), name).map(drop),
                        key::<32>(Some(&at), name, ALONE).map(drop),
                    ]
                    .map(|answer| (name, answer))
                })
                .collect();
            said.send(answers).expect("heard");
        });
        let answers = heard
            .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
            .expect("answered without waiting for a writer");
        assert_eq!(answers.len(), 9);
        for (name, answer) in answers {
            assert!(
                matches!(&answer, Err(Error::Irregular { name: said }) if said == name),
                "{name}: {answer:?}"
            );
        }
    }

    /// A name the kernel cannot open for another reason than these --
    /// longer than a name may be (`ENAMETOOLONG`), or a directory whose
    /// path holds a NUL, which no call can be handed -- or a regular file
    /// whose read fails cannot be read: the error is the system's, kept as
    /// its source (§5d rule 39). Oracle: open(2), and proc(5), whose
    /// `/proc/<pid>/mem` is a regular file that answers a read at an
    /// address the process has not mapped -- its first page, below
    /// `vm.mmap_min_addr` -- with `EIO`.
    #[test]
    fn a_credential_that_cannot_be_read_says_why_beneath() {
        let directory = laid(&[]);
        let long = "a".repeat(256);
        let unread = bytes(Some(directory.path()), &long).expect_err("unread");
        // ENAMETOOLONG, the system's word for a name longer than 255 bytes.
        assert!(
            matches!(&unread, Error::Unread { name, source }
                if name == &long && source.raw_os_error() == Some(36)),
            "{unread:?}"
        );
        assert_eq!(
            unread.to_string(),
            format!("the credential `{long}` could not be read")
        );
        let failed = bytes(Some(Path::new("/proc/self")), "mem").expect_err("unread");
        // EIO, the kernel's answer to a read of memory not mapped.
        assert!(
            matches!(&failed, Error::Unread { name, source }
                if name == "mem" && source.raw_os_error() == Some(5)),
            "{failed:?}"
        );
        let nul = key::<32>(Some(Path::new("/run/a\0b")), "key", ALONE).expect_err("unread");
        assert!(
            matches!(&nul, Error::Unread { name, source }
                if name == "key" && source.kind() == std::io::ErrorKind::InvalidInput),
            "{nul:?}"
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
            "the credential `past` is longer than 1048576 bytes"
        );
    }

    /// Verifies: REQ-VAULT-48. Technique: fault-injection -- a file that
    /// holds more than it says when its size is asked: a file of the
    /// kernel's, which says nought and holds a line. Oracle: specification:
    /// it holds more than its buffer and is refused, never grown.
    #[test]
    fn a_file_longer_than_it_says_is_refused_rather_than_grown() {
        let kernel = Path::new("/proc/self");
        assert_eq!(
            std::fs::metadata(kernel.join("stat")).expect("there").len(),
            0,
            "the kernel says its file is empty"
        );
        let refused = bytes(Some(kernel), "stat").expect_err("refused");
        assert!(matches!(&refused, Error::Grown { name } if name == "stat"));
        assert_eq!(
            refused.to_string(),
            "the credential `stat` holds more than its descriptor said"
        );
    }

    /// A key of its length, its owner's alone, is read whole into its box,
    /// whether systemd's copy is the unit's alone (`0400`) or its reading
    /// is granted to the group the access allows (`0440`). The oracle is
    /// the bytes written.
    #[test]
    fn a_key_of_its_length_and_its_owner_s_alone_is_read_whole() {
        let seed: Vec<u8> = (0..32).collect();
        let directory = laid(&[("seed", &seed)]);
        let at = Some(directory.path());
        let mine = std::fs::metadata(directory.path().join("seed"))
            .expect("there")
            .uid();
        for (mode, access) in [
            (0o600, ALONE),
            (0o400, ALONE),
            (
                0o440,
                Access {
                    group: 0o040,
                    owner: None,
                },
            ),
            (
                0o600,
                Access {
                    group: 0,
                    owner: Some(mine),
                },
            ),
        ] {
            moded(directory.path(), "seed", mode);
            let read = key::<32>(at, "seed", access).expect("read");
            assert_eq!(read.expose_secret().as_slice(), seed.as_slice(), "{mode:o}");
        }
    }

    /// Each way a key's file is not the key's is its own error, naming the
    /// credential and its mode, length or owner, never its bytes.
    /// Technique: equivalence partitioning over each permission bit of
    /// the group's and others', the owner, and boundary values of the
    /// length (one byte short, one long). Oracle: the access asked for.
    #[test]
    fn a_key_open_to_more_than_its_access_another_s_or_not_its_length_is_refused() {
        let directory = laid(&[("seed", &[7; 32]), ("short", &[7; 31]), ("long", &[7; 33])]);
        let at = Some(directory.path());
        let readable = Access {
            group: 0o040,
            owner: None,
        };
        for mode in [0o604, 0o602, 0o601, 0o644, 0o4644] {
            moded(directory.path(), "seed", mode);
            for access in [ALONE, readable] {
                let refused = key::<32>(at, "seed", access).expect_err("exposed");
                assert!(
                    matches!(&refused, Error::Exposed { name, mode: said }
                        if name == "seed" && *said == mode),
                    "{mode:o}: {refused:?}"
                );
            }
        }
        for (mode, access, allowed) in [
            (0o640, ALONE, 0),
            (0o620, ALONE, 0),
            (0o610, ALONE, 0),
            (0o660, readable, 0o040),
            (0o650, readable, 0o040),
        ] {
            moded(directory.path(), "seed", mode);
            let refused = key::<32>(at, "seed", access).expect_err("shared");
            assert!(
                matches!(&refused, Error::Shared { name, mode: said, allowed: allows }
                    if name == "seed" && *said == mode && *allows == allowed),
                "{mode:o}: {refused:?}"
            );
        }
        moded(directory.path(), "seed", 0o640);
        assert_eq!(
            key::<32>(at, "seed", ALONE)
                .expect_err("shared")
                .to_string(),
            "the credential `seed` is open to its group (mode 0640) further than its reader allows (0000)"
        );
        moded(directory.path(), "seed", 0o644);
        assert_eq!(
            key::<32>(at, "seed", ALONE)
                .expect_err("exposed")
                .to_string(),
            "the credential `seed` is open to others than its owner and its group (mode 0644)"
        );
        moded(directory.path(), "seed", 0o600);
        let mine = std::fs::metadata(directory.path().join("seed"))
            .expect("there")
            .uid();
        let other = mine.wrapping_add(1);
        let owned = key::<32>(
            at,
            "seed",
            Access {
                group: 0,
                owner: Some(other),
            },
        )
        .expect_err("another's");
        assert!(
            matches!(&owned, Error::Owned { name, uid, owner }
                if name == "seed" && *uid == mine && *owner == other),
            "{owned:?}"
        );
        assert_eq!(
            owned.to_string(),
            format!("the credential `seed` is the account {mine}'s, where it is to be {other}'s")
        );
        for (name, length) in [("short", 31), ("long", 33)] {
            moded(directory.path(), name, 0o600);
            let refused = key::<32>(at, name, ALONE).expect_err("not a key's length");
            assert!(
                matches!(&refused, Error::Length { name: said, length: held, expected: 32 }
                    if said == name && *held == length),
                "{name}: {refused:?}"
            );
        }
        assert_eq!(
            key::<32>(at, "short", ALONE)
                .expect_err("short")
                .to_string(),
            "the credential `short` holds 31 bytes, where it is to hold 32"
        );
    }

    /// A key's file that changes between what its descriptor says and what
    /// is read -- it shrinks, it grows, it fails -- is refused, whatever
    /// signals interrupt the reads; one that reads as it said fills the
    /// key whole. Technique: equivalence partitioning of what a read after
    /// the descriptor's answer gives. Oracle: the bytes given.
    #[test]
    fn a_key_is_filled_to_its_end_and_refused_where_its_file_changed_beneath_it() {
        let mut into = [0; 8];
        filled(&mut parts(&[b"pass", b"word"], None), &mut into, "seed").expect("filled");
        assert_eq!(&into, b"password");
        let short = filled(&mut parts(&[b"pass"], None), &mut [0; 8], "seed").expect_err("short");
        assert!(
            matches!(&short, Error::Length { name, length: 4, expected: 8 } if name == "seed"),
            "{short:?}"
        );
        let long =
            filled(&mut parts(&[b"password", b"!"], None), &mut [0; 8], "seed").expect_err("long");
        assert!(
            matches!(&long, Error::Grown { name } if name == "seed"),
            "{long:?}"
        );
        for given in [&[b"pass".as_slice()][..], &[b"password"]] {
            let failed = filled(
                &mut parts(given, Some(std::io::ErrorKind::ConnectionReset)),
                &mut [0; 8],
                "seed",
            )
            .expect_err("failed");
            assert!(
                matches!(&failed, Error::Unread { name, source }
                    if name == "seed" && source.kind() == std::io::ErrorKind::ConnectionReset),
                "{failed:?}"
            );
        }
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

        /// A key's file of any length around its own is read as written
        /// where its length is the key's, and refused naming its length
        /// otherwise (a property test over lengths from nought to twice a
        /// key's; the oracle is the bytes written and their count).
        #[test]
        fn a_key_is_read_at_its_length_alone(
            contents in proptest::collection::vec(any::<u8>(), 0..=64),
        ) {
            let directory = laid(&[("key", &contents)]);
            moded(directory.path(), "key", 0o600);
            let read = key::<32>(Some(directory.path()), "key", ALONE);
            if contents.len() == 32 {
                let read = read.expect("read");
                prop_assert_eq!(read.expose_secret().as_slice(), contents.as_slice());
            } else {
                let held = u64::try_from(contents.len()).expect("a length");
                prop_assert!(
                    matches!(&read, Err(Error::Length { name, length, expected: 32 })
                        if name == "key" && *length == held),
                    "{read:?}"
                );
            }
        }
    }
}
