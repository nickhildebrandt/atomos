// SPDX-License-Identifier: MIT OR Apache-2.0

//! A secret handed from one process to another, the one way (decision
//! 0156, its amendment of 2026-12-27; coretech-r4 and coretech-r21): the
//! secret copied into a file of secret memory of its own
//! ([`Handing::of`]), whose descriptor the caller sends over a Unix socket
//! (`SCM_RIGHTS`, `atomos_syscall::net::sendmsg`), and the other process,
//! having received it, reading it into a box of its own secret memory
//! ([`taken`]) once it has held the file to secret memory's file system and
//! to the length a secret of its form is handed in. The bytes are in
//! secret memory on both sides and on their way, never in ordinary memory,
//! a pipe's or a socket's buffer, or a shared memory file the kernel may
//! swap (`memfd_create(2)`'s, which seals and is therefore no secret's):
//! the kernel maps the file's pages for the processes that hold its
//! descriptor alone.
//!
//! The login daemon hands the person's store key to the store this way
//! (decision 0316 point 4); the command line's `run` and the recovery
//! sheet's print take the same path (31-credentialcli, 39-secretprint).
//! The socket, who may connect to it and who sends are the caller's: this
//! module makes and reads the file.

use std::os::fd::{BorrowedFd, OwnedFd};

use atomos_syscall_process::memory::{self, Handed};

use crate::{LONGEST_HANDED, SecretBox, Unhanded, kept};

/// A secret in a file of secret memory of its own, ready to be handed to
/// another process by its descriptor. Dropped, the file is closed here
/// and nothing in it written, so that a taker slower than its sender waits
/// never copies a secret wiped half way: the process that takes it wipes
/// it, and the kernel clears its pages as its last descriptor closes where
/// nobody took it.
#[derive(Debug)]
pub struct Handing(Handed);

impl Handing {
    /// `secret`, `N` bytes of at most [`LONGEST_HANDED`], copied into a
    /// file of secret memory of its own -- or the program ended, saying
    /// why, as where it can have no secret memory at all.
    #[must_use]
    pub fn of<const N: usize>(secret: &SecretBox<[u8; N]>) -> Self {
        const {
            assert!(
                N <= LONGEST_HANDED,
                "a secret handed is at most a region's bytes"
            );
        };
        let mut handed = kept(Handed::new(N));
        handed.bytes_mut().copy_from_slice(secret.expose_secret());
        Self(handed)
    }

    /// The file's descriptor, to be sent.
    #[must_use]
    pub fn descriptor(&self) -> BorrowedFd<'_> {
        self.0.descriptor()
    }
}

/// The secret of `N` bytes another process handed in `file` ([`Handing`]),
/// read into a box of this process's own secret memory; the bytes in the
/// file wiped as it is let go of.
///
/// # Errors
///
/// [`Unhanded`]: the file is no secret memory, or not as long as a secret
/// of `N` bytes is handed in -- nothing of it is read then -- or the kernel
/// would not map it.
pub fn taken<const N: usize>(file: OwnedFd) -> Result<SecretBox<[u8; N]>, Unhanded> {
    let mut secret = SecretBox::<[u8; N]>::default();
    memory::take_handed(file, secret.expose_secret_mut())?;
    Ok(secret)
}

/// The secret of `N` bytes a service kept for its next start in `file` --
/// handed to systemd's file descriptor store as a [`Handing`], and handed
/// back at a start of its unit -- read into a box of this process's own
/// secret memory as [`taken`] reads it, and the file left whole: systemd
/// holds it on, and hands it back at the next start (the SSH host key
/// agent's record, the coordinator's ruling on speed-r15 D-1 (a),
/// 2026-12-31).
///
/// # Errors
///
/// [`Unhanded`]: the file is no secret memory, or not as long as a secret
/// of `N` bytes is handed in, or the kernel would not map it.
pub fn read_kept<const N: usize>(file: OwnedFd) -> Result<SecretBox<[u8; N]>, Unhanded> {
    let mut secret = SecretBox::<[u8; N]>::default();
    memory::read_kept(file, secret.expose_secret_mut())?;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;

    use super::{Handing, Unhanded, read_kept, taken};
    use crate::{KEY, SecretBox};

    /// Verifies: REQ-SECRETS-78. Technique: scenario. Oracle: observation.
    ///
    /// A secret kept in systemd's store is read at every start it is
    /// handed back, the same each time, and left whole.
    #[test]
    fn a_kept_secret_is_read_at_every_start_and_left_whole() {
        let record = SecretBox::new(Box::new([0x2b; 48]));
        let handing = Handing::of(&record);
        for _ in 0..2 {
            let read: SecretBox<[u8; 48]> =
                read_kept(handing.descriptor().try_clone_to_owned().expect("again")).expect("read");
            assert_eq!(read.expose_secret(), &[0x2b; 48]);
        }
        assert!(matches!(
            read_kept::<32>(handing.descriptor().try_clone_to_owned().expect("again")),
            Err(Unhanded::Said {
                said: 48,
                length: 32
            })
        ));
    }

    /// Verifies: REQ-SECRETS-78. Technique: scenario. Oracle: observation.
    ///
    /// A key handed is taken as it was, into the taker's own secret
    /// memory, and the file's bytes are wiped as the taker lets go: the
    /// same file is taken once.
    #[test]
    fn a_key_handed_is_taken_as_it_was_and_wiped_in_the_file() {
        let key = SecretBox::new(Box::new([0x5a; KEY]));
        let handing = Handing::of(&key);
        let sent = handing
            .descriptor()
            .try_clone_to_owned()
            .expect("a descriptor of the same file, as SCM_RIGHTS gives one");
        let held: SecretBox<[u8; KEY]> = taken(sent).expect("taken");
        assert_eq!(held.expose_secret(), &[0x5a; KEY]);
        // The same file taken again is refused: the taker wiped it, the
        // length it says among it.
        let again = handing.descriptor().try_clone_to_owned().expect("again");
        assert!(matches!(
            taken::<KEY>(again),
            Err(Unhanded::Said {
                said: 0,
                length: KEY
            })
        ));
    }

    /// Verifies: REQ-SECRETS-78. Technique: partition. Oracle: specification.
    ///
    /// A file that is no secret memory -- an ordinary file, as a pipe's or a
    /// shared memory file's descriptor would be -- and a file of another
    /// secret's length are refused before a byte is read.
    #[test]
    fn a_file_of_no_secret_memory_or_another_length_is_refused_before_it_is_read() {
        let ordinary = tempfile_in_memory();
        let refused = taken::<KEY>(ordinary).expect_err("no secret memory");
        assert!(matches!(refused, Unhanded::Ordinary(magic) if magic != 0x5345_434d));
        let handing = Handing::of(&SecretBox::new(Box::new([1_u8; KEY])));
        let longer = taken::<5000>(handing.descriptor().try_clone_to_owned().expect("again"))
            .expect_err("another length");
        assert!(
            matches!(longer, Unhanded::Length { length: 5000, .. }),
            "{longer:?}"
        );
        // What was handed is still whole for the length it was handed in.
        let whole: SecretBox<[u8; KEY]> =
            taken(handing.descriptor().try_clone_to_owned().expect("again")).expect("taken");
        assert_eq!(whole.expose_secret(), &[1; KEY]);
    }

    /// Verifies: REQ-SECRETS-78. Technique: scenario. Oracle: observation
    /// -- the kernel's map of this process (`/proc/self/maps`, proc(5)), in
    /// which a page of `memfd_secret(2)`'s is a mapping of its file system's
    /// `secretmem` file.
    ///
    /// The secret's bytes are in secret memory where they are handed and
    /// where they are taken: the two sides of the store key's hand-over,
    /// the login daemon's and the store's.
    #[test]
    fn the_secret_is_in_secret_memory_on_both_sides() {
        let key = SecretBox::new(Box::new([0x5a; KEY]));
        let mut handing = Handing::of(&key);
        let handed_at = handing.0.bytes_mut().as_ptr().addr();
        let held: SecretBox<[u8; KEY]> =
            taken(handing.descriptor().try_clone_to_owned().expect("again")).expect("taken");
        let held_at = held.expose_secret().as_ptr().addr();
        let maps = std::fs::read_to_string("/proc/self/maps").expect("the map");
        for at in [handed_at, held_at] {
            let mapping = maps
                .lines()
                .find(|line| {
                    let range = line.split(' ').next().unwrap_or_default();
                    let (start, end) = range.split_once('-').unwrap_or_default();
                    let bound = |text: &str| usize::from_str_radix(text, 16).expect("an address");
                    (bound(start)..bound(end)).contains(&at)
                })
                .expect("mapped");
            assert!(mapping.contains("secretmem"), "{mapping}");
        }
    }

    /// An ordinary file, open, as a descriptor handed over could be one.
    fn tempfile_in_memory() -> std::os::fd::OwnedFd {
        let directory = atomos_testkit::shallow::directory("handover").expect("a directory");
        let path = directory.path().join("ordinary");
        std::fs::write(&path, [7_u8; 4096]).expect("written");
        let file = std::fs::File::open(&path).expect("opened");
        file.as_fd().try_clone_to_owned().expect("its descriptor")
    }
}
