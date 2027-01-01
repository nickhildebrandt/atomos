// SPDX-License-Identifier: Apache-2.0

//! The directory a machine is started in, and the sockets named in it: how
//! a socket is reached wherever the directory lies (CONTRIBUTING §5d rule
//! 40).
//!
//! ## A socket's address holds 107 bytes
//!
//! A Unix socket is bound, connected to and sent to by an address of 108
//! bytes, `sun_path`, the last the zero that ends it. The directories a
//! machine's sockets are in -- a run's under the user's cache, a test's
//! workspace -- and the names in them, which a project's configuration
//! chooses, are longer than that together where the cache lies deep or a
//! machine has a long name: a TPM's socket under a run's directory was 109
//! bytes, and `atomos test` could not bind it (2026-12-17).
//!
//! So no socket is addressed by its directory's path:
//!
//! - **A program started on a socket** -- QEMU -- is started in the
//!   directory and told the socket's name in it, [`name_in`]: what
//!   [`crate::machine::Machine::arguments`] tells QEMU of every socket, in
//!   [`crate::machine::Machine::directory`].
//! - **This process** reaches it through the directory's open descriptor,
//!   `/proc/self/fd/N/<name>` ([`Directory::address`]): Linux has no
//!   `bindat` or `connectat`, and the descriptor's path is as short wherever
//!   the directory lies. It is the address of the socket while the
//!   [`Directory`] is held, and of nothing once it is dropped, so whatever
//!   keeps an address keeps the directory beside it.
//!
//! A name of a socket is a relative path below the directory, without
//! `..`, which the kernel resolves from where the directory really is
//! rather than from its path: a socket beside it is not named in it.

use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::path::{Component, Path, PathBuf};

/// The longest address of a socket: `sun_path`'s 108 bytes, but the zero
/// that ends it.
pub const ADDRESS_LENGTH: usize = 107;

atomos_error::error! {
    /// Why a socket cannot be reached in a directory.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unaddressed {
        /// It is not below the directory.
        #[error(
            "the socket {} is not in {}, the directory it is named in: a socket is reached by its \
             name in its directory, which is below it and goes through no `..`",
            socket.display(),
            directory.display()
        )]
        Outside {
            /// The socket.
            socket: PathBuf,
            /// The directory.
            directory: PathBuf,
        },
        /// Its address is longer than a socket's holds.
        #[error(
            "the socket {} is reached as {}, {length} bytes, and a socket's address holds \
             {ADDRESS_LENGTH}",
            socket.display(),
            address.display()
        )]
        Long {
            /// The socket.
            socket: PathBuf,
            /// Its address.
            address: PathBuf,
            /// How long its address is.
            length: usize,
        },
    }
}

impl From<Unaddressed> for std::io::Error {
    /// As the system's own error: it refuses an address a socket cannot
    /// hold as invalid input as well.
    fn from(unaddressed: Unaddressed) -> Self {
        Self::new(std::io::ErrorKind::InvalidInput, unaddressed)
    }
}

/// `socket`'s name in `directory`, as a program started in the directory is
/// told it.
///
/// # Errors
///
/// Where it is not below `directory`, goes through `..`, or its name is
/// longer than [`ADDRESS_LENGTH`].
pub fn name_in<'a>(directory: &Path, socket: &'a Path) -> Result<&'a Path, Unaddressed> {
    let outside = || Unaddressed::Outside {
        socket: socket.to_owned(),
        directory: directory.to_owned(),
    };
    let name = socket.strip_prefix(directory).map_err(|_| outside())?;
    if name.as_os_str().is_empty()
        || !name
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(outside());
    }
    held(socket, name)?;
    Ok(name)
}

/// `address`, where a socket's address holds it.
fn held(socket: &Path, address: &Path) -> Result<(), Unaddressed> {
    let length = address.as_os_str().len();
    if length > ADDRESS_LENGTH {
        return Err(Unaddressed::Long {
            socket: socket.to_owned(),
            address: address.to_owned(),
            length,
        });
    }
    Ok(())
}

/// A directory held open, whose sockets this process reaches through its
/// descriptor.
#[derive(Debug)]
pub struct Directory {
    path: PathBuf,
    open: File,
}

impl Directory {
    /// The directory at `path`, opened.
    ///
    /// # Errors
    ///
    /// Where it cannot be opened, or is no directory.
    pub fn open(path: &Path) -> Result<Self, std::io::Error> {
        let open = File::open(path)?;
        if !open.metadata()?.is_dir() {
            return Err(std::io::Error::from(std::io::ErrorKind::NotADirectory));
        }
        Ok(Self {
            path: path.to_owned(),
            open,
        })
    }

    /// Its path, as it was opened by.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The address this process binds, connects to and sends to `socket`
    /// at, a path below the directory: `/proc/self/fd/N/<name>`, while this
    /// is held.
    ///
    /// # Errors
    ///
    /// As [`name_in`]; or its address is longer than a socket's holds.
    pub fn address(&self, socket: &Path) -> Result<PathBuf, Unaddressed> {
        let name = name_in(&self.path, socket)?;
        let address = Path::new(&format!("/proc/self/fd/{}", self.open.as_raw_fd())).join(name);
        held(socket, &address)?;
        Ok(address)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    use proptest::prelude::*;

    use super::{ADDRESS_LENGTH, Directory, Unaddressed, name_in};

    /// The next connection a test's own `listener` takes, made to it at its
    /// address here: the one place a test of this crate accepts one
    /// (decision 0381).
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    pub(crate) fn accepted(listener: &UnixListener) -> UnixStream {
        listener.accept().expect("connected").0
    }

    /// A directory of the test's own whose path alone is longer than a
    /// socket's address holds -- the run's directory under a deep cache.
    pub(crate) fn deep() -> (tempfile::TempDir, PathBuf) {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let deep = temporary
            .path()
            .join("a-cache-that-lies-deep".repeat(3))
            .join("atomos/test/4194304/broken");
        std::fs::create_dir_all(deep.join("beside")).expect("made");
        assert!(
            deep.as_os_str().len() > ADDRESS_LENGTH,
            "{}",
            deep.display()
        );
        (temporary, deep)
    }

    #[test]
    fn a_socket_is_named_below_its_directory_and_nowhere_else() {
        let directory = Path::new("/run/m,1");
        let name = |socket: &'static str| name_in(directory, Path::new(socket));
        assert_eq!(name("/run/m,1/gw.qmp.sock"), Ok(Path::new("gw.qmp.sock")));
        assert_eq!(
            name("/run/m,1/beside/gw.serial.sock"),
            Ok(Path::new("beside/gw.serial.sock"))
        );
        for elsewhere in [
            "/run/m/gw.qmp.sock",
            "/run/m,1",
            "/run/m,1/../m,1/gw.qmp.sock",
            "/run/m,1/./gw.qmp.sock/..",
            "gw.qmp.sock",
        ] {
            assert_eq!(
                name(elsewhere),
                Err(Unaddressed::Outside {
                    socket: PathBuf::from(elsewhere),
                    directory: directory.to_owned(),
                }),
                "{elsewhere}"
            );
        }
        let refused = name("/run/m/gw.qmp.sock").expect_err("outside").to_string();
        assert_eq!(
            refused,
            "the socket /run/m/gw.qmp.sock is not in /run/m,1, the directory it is named in: a \
             socket is reached by its name in its directory, which is below it and goes through \
             no `..`"
        );
    }

    #[test]
    fn a_name_longer_than_a_socket_s_address_holds_is_refused_saying_how_long() {
        let directory = Path::new("/run");
        let longest = format!("/run/{}", "n".repeat(ADDRESS_LENGTH));
        assert_eq!(
            name_in(directory, Path::new(&longest)),
            Ok(Path::new(&longest["/run/".len()..]))
        );
        let longer = format!("{longest}n");
        let refused = name_in(directory, Path::new(&longer)).expect_err("too long");
        assert_eq!(
            refused,
            Unaddressed::Long {
                socket: PathBuf::from(&longer),
                address: PathBuf::from(&longer["/run/".len()..]),
                length: 108,
            }
        );
        assert!(
            refused
                .to_string()
                .ends_with(", 108 bytes, and a socket's address holds 107"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381), and its test sends a frame to a card's socket by the address the directory gives it (ci/datagram-senders.tsv)"
    )]
    fn a_socket_under_a_directory_deeper_than_an_address_is_bound_connected_and_sent_to() {
        use std::io::{Read as _, Write as _};
        let (_temporary, deep) = deep();
        let directory = Directory::open(&deep).expect("opened");
        assert_eq!(directory.path(), deep);
        // The longest name of a machine's (63 bytes, a label's), in the
        // directory of the project's other machines, and its longest
        // socket's suffix.
        let serial = deep
            .join("beside")
            .join(format!("{}.own-line.sock", "m".repeat(63)));
        let address = directory.address(&serial).expect("an address");
        assert!(
            address.starts_with("/proc/self/fd/"),
            "{}",
            address.display()
        );
        let listening = UnixListener::bind(&address).expect("bound");
        assert!(serial.exists(), "bound where the directory is");
        let mut connected = UnixStream::connect(&address).expect("connected");
        connected.write_all(b"typed").expect("written");
        let (mut accepted, _) = listening.accept().expect("accepted");
        let mut heard = [0_u8; 5];
        accepted.read_exact(&mut heard).expect("read");
        assert_eq!(&heard, b"typed");
        // A datagram sent to a card's socket by its address.
        let card = deep.join("lan-0.card.sock");
        let theirs =
            UnixDatagram::bind(directory.address(&card).expect("an address")).expect("the card's");
        let ours = UnixDatagram::unbound().expect("ours");
        ours.send_to(b"frame", directory.address(&card).expect("an address"))
            .expect("sent");
        let mut frame = [0_u8; 5];
        assert_eq!(theirs.recv(&mut frame).expect("received"), 5);
        assert_eq!(&frame, b"frame");
        // By the directory's own path, the same socket is beyond reach.
        let refused = UnixStream::connect(&serial).expect_err("too long a path");
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::InvalidInput,
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn an_address_too_long_even_through_the_descriptor_is_refused() {
        let (_temporary, deep) = deep();
        let directory = Directory::open(&deep).expect("opened");
        // A name QEMU could bind in the directory, but which the
        // descriptor's path makes longer than an address holds.
        let socket = deep.join("n".repeat(ADDRESS_LENGTH - 5));
        assert!(name_in(&deep, &socket).is_ok());
        let Err(Unaddressed::Long {
            socket: refused,
            address,
            length,
        }) = directory.address(&socket)
        else {
            panic!("too long an address");
        };
        assert_eq!(refused, socket);
        assert!(
            address.starts_with("/proc/self/fd/"),
            "{}",
            address.display()
        );
        assert_eq!(length, address.as_os_str().len());
        assert!(length > ADDRESS_LENGTH);
        assert!(matches!(
            directory.address(&deep.join("../elsewhere.sock")),
            Err(Unaddressed::Outside { .. })
        ));
    }

    #[test]
    fn a_socket_with_no_address_is_the_system_s_invalid_input() {
        let refused = std::io::Error::from(Unaddressed::Outside {
            socket: PathBuf::from("/run/other/s.sock"),
            directory: PathBuf::from("/run/m"),
        });
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            atomos_error::said(&refused).starts_with("the socket /run/other/s.sock is not in"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn what_is_no_directory_is_not_opened_as_one() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let file = temporary.path().join("file");
        std::fs::write(&file, b"").expect("written");
        assert_eq!(
            Directory::open(&file).expect_err("a file").kind(),
            std::io::ErrorKind::NotADirectory
        );
        assert_eq!(
            Directory::open(&temporary.path().join("missing"))
                .expect_err("nothing there")
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_name_below_its_directory_is_the_socket_s_path_after_it(
            parts in prop::collection::vec("[a-z0-9.,=: -]{1,12}", 1..4),
            directory in "/[a-z,]{1,40}(/[a-z ,]{1,40}){0,4}",
        ) {
            // `.` and `..` alone are no names of files.
            prop_assume!(parts.iter().all(|part| part != "." && part != ".."));
            let directory = Path::new(&directory);
            let socket = parts.iter().fold(directory.to_owned(), |path, part| path.join(part));
            let name = name_in(directory, &socket).expect("named");
            prop_assert_eq!(directory.join(name), socket.clone());
            prop_assert!(name.is_relative());
            prop_assert!(name.as_os_str().len() <= ADDRESS_LENGTH);
        }
    }
}
