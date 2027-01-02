// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! Bytes the kernel writes that are not what it writes: the one refusal of
//! every reader of this crate that takes records apart by safe code --
//! fanotify's and inotify's events, a directory's entries, DRM's events
//! and a socket's address (CONTRIBUTING §6a: no silent end). A message's
//! control data is walked, not refused: every input has a meaning there
//! (`net::ControlMessages::of`).
//!
//! A reader that meets such bytes says where, and what they said, rather
//! than an error number no kernel sent: the kernel did not fail, the bytes
//! did not hold what it promises to write. A reader that also makes the
//! call says which of the two it met ([`Unreadable`]).

use std::io;

use atomos_syscall_process::Errno;

atomos_error::error! {
    /// A read of the kernel's records that did not give them: the kernel
    /// refused the read, or the bytes it wrote are no records as it writes
    /// them.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unreadable {
        /// The kernel refused the read: the error number it answered.
        #[error("the kernel refused the read")]
        Kernel(#[from] Errno),
        /// The kernel wrote bytes that are no records as it writes them.
        #[error("the bytes read are no records as the kernel writes them")]
        Malformed(#[from] Malformed),
    }
}

impl From<Unreadable> for io::Error {
    /// The kernel's error number as the standard library's error, which
    /// keeps the number; bytes that are no records as
    /// [`io::ErrorKind::InvalidData`], which holds what was wrong with them.
    fn from(unreadable: Unreadable) -> Self {
        match unreadable {
            Unreadable::Kernel(errno) => errno.into(),
            Unreadable::Malformed(malformed) => Self::new(io::ErrorKind::InvalidData, malformed),
        }
    }
}

atomos_error::error! {
    /// Bytes that are no records as the kernel writes them.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// The bytes end inside a record's fixed header, before the length it
        /// says could be read whole.
        #[error("a record at byte {at} is cut off in its header of {header} bytes: {left} are left")]
        Header {
            /// Where the record starts.
            at: usize,
            /// The length of the header the reader reads.
            header: usize,
            /// The bytes left from where it starts.
            left: usize,
        },
        /// A record is cut off before its end: it says more bytes than are
        /// left from where it starts.
        #[error("a record at byte {at} is cut off: it says {said} bytes and {left} are left")]
        Cut {
            /// Where the record starts.
            at: usize,
            /// The length it says.
            said: usize,
            /// The bytes left from where it starts.
            left: usize,
        },
        /// A record's header is not the version this reader reads.
        #[error("a record at byte {at} is of version {version}, and version {expected} is read")]
        Version {
            /// Where the record starts.
            at: usize,
            /// The version it says.
            version: u8,
            /// The version read.
            expected: u8,
        },
        /// A record's length is shorter than its own header or than what it
        /// holds says, or runs past the record that holds it; or what it holds
        /// is not whole within it, as a name without its NUL.
        #[error(
            "a record at byte {at} is {length} bytes long, which its header, its content or what holds it does not allow"
        )]
        Record {
            /// Where the record starts.
            at: usize,
            /// The length it says.
            length: usize,
        },
        /// An event carries an open descriptor where the reader reads events
        /// that carry none: fanotify's events of a group that reports file
        /// identifiers, whose descriptor field is `FAN_NOFD`.
        #[error(
            "an event at byte {at} carries the descriptor {descriptor}, where its group's carry none"
        )]
        Descriptor {
            /// Where the event starts.
            at: usize,
            /// The descriptor it says.
            descriptor: i32,
        },
        /// More bytes than the longest record of their kind holds: a socket's
        /// address longer than `struct sockaddr_storage`.
        #[error("{length} bytes are more than the longest record of their kind, {longest} bytes")]
        TooLong {
            /// The bytes given.
            length: usize,
            /// The most a record of the kind holds.
            longest: usize,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use atomos_syscall_process::Errno;

    use super::{Malformed, Unreadable};

    /// Technique: partition (the kernel's refusal; bytes that are no
    /// records). Oracle: the standard library's contract -- an error number
    /// kept as `raw_os_error`, and invalid data as `InvalidData` that says
    /// what is wrong with it.
    #[test]
    fn a_read_not_made_is_the_kernel_s_number_or_invalid_data() {
        let refused = io::Error::from(Unreadable::Kernel(Errno::NOTDIR));
        assert_eq!(refused.raw_os_error(), Some(libc::ENOTDIR));
        let malformed = Malformed::Record { at: 24, length: 4 };
        let invalid = io::Error::from(Unreadable::Malformed(malformed.clone()));
        assert_eq!(invalid.kind(), io::ErrorKind::InvalidData);
        assert_eq!(invalid.raw_os_error(), None);
        assert_eq!(invalid.to_string(), malformed.to_string());
    }
}
