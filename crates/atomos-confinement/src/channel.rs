// SPDX-License-Identifier: Apache-2.0

//! The framed channel between a parent and its helper (decision 0350): one
//! `SOCK_SEQPACKET` socket pair, each message one record the kernel keeps
//! whole and in order, and descriptors beside a message (`SCM_RIGHTS`).
//!
//! Each side reads the other's messages by a reader of the helper's own
//! behind one trait, [`Messages`]: the longest message of the kind, a total
//! reader of one message's bytes, and the kinds of the descriptors a
//! message carries. A message is held to them before its reader sees it,
//! in one place ([`Frame::read`]):
//!
//! - one longer than its kind's longest is refused by its whole length,
//!   which the kernel says beside the bytes it cut (`MSG_TRUNC`): its
//!   reader never reads a byte of it ([`Breach::Oversized`]);
//! - one whose descriptors the kernel cut (`MSG_CTRUNC`: more than the
//!   receiver may open) is a breach ([`Breach::Truncated`]);
//! - one that does not read is refused with its reader's reason;
//! - one with another count of descriptors than its kind carries, or one
//!   of another kind of file, is a breach ([`Breach::Descriptors`],
//!   [`Breach::Kind`]).
//!
//! Every descriptor that came with a refused message is closed as the
//! frame is dropped. What a breach ends is the receiving side's: a parent
//! ends its helper ([`crate::parent`]), a helper ends its work
//! ([`crate::helper`]).
//!
//! An empty record is the end of the channel: the kernel answers a
//! receive on a pair whose other end is closed with no bytes, and no
//! message of a helper's protocol is empty.

use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_syscall::fs::FileType;
use atomos_syscall::net::{
    AddressFamily, RecvFlags, SendFlags, SocketType, recvmsg, send, sendmsg, socketpair,
};
use atomos_syscall_process::Errno;

/// The messages one side of a channel reads -- a helper's requests, or its
/// answers -- as the helper's protocol states them.
pub trait Messages {
    /// The longest message of the kind, in bytes: a frame longer is
    /// refused before a byte of it is read.
    const LONGEST: usize;

    /// A message, as its reader reads it from the bytes it came in.
    type Message<'a>;

    /// Why a message does not read.
    type Malformed: std::error::Error + Send + Sync + 'static;

    /// The message `bytes` hold, at most [`Messages::LONGEST`] of them:
    /// total, every input answered.
    ///
    /// # Errors
    ///
    /// [`Messages::Malformed`] for bytes that are no message of the kind.
    fn read(bytes: &[u8]) -> Result<Self::Message<'_>, Self::Malformed>;

    /// The descriptors `message` carries beside it, the kind of each, in
    /// their order: none for a message of most kinds.
    fn descriptors(message: &Self::Message<'_>) -> &'static [FileType];
}

/// How a message breaks the channel, whatever its protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Breach {
    /// A message longer than its kind's longest.
    #[error("a message of {length} bytes came, longer than the {longest} its kind may be")]
    Oversized {
        /// Its length.
        length: usize,
        /// Its kind's longest.
        longest: usize,
    },
    /// A message whose descriptors the kernel cut.
    #[error("a message came with more descriptors than the receiver may hold")]
    Truncated,
    /// A message with another count of descriptors than its kind carries.
    #[error("a message came with {came} descriptors, where its kind carries {expected}")]
    Descriptors {
        /// How many came.
        came: usize,
        /// How many its kind carries.
        expected: usize,
    },
    /// A descriptor of another kind of file than its message's kind says.
    #[error("a message's descriptor {index} is a {found}, where its kind carries a {expected}")]
    Kind {
        /// Which, counted from nought.
        index: usize,
        /// What it is.
        found: Kind,
        /// What its message's kind says.
        expected: Kind,
    },
}

/// A kind of file, as a breach says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind(pub FileType);

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.0 {
            FileType::RegularFile => "regular file",
            FileType::Directory => "folder",
            FileType::Symlink => "symbolic link",
            FileType::Fifo => "pipe",
            FileType::Socket => "socket",
            FileType::CharacterDevice => "character device",
            FileType::BlockDevice => "block device",
            FileType::Unknown => "file of no known kind",
        })
    }
}

/// Why a message was not received: the channel's failure, a breach of the
/// channel, or a message that does not read.
#[derive(Debug, thiserror::Error)]
pub enum Fault<M> {
    /// The channel failed: what the kernel answered.
    #[error("the channel failed")]
    Channel(#[source] Errno),
    /// The message breaks the channel.
    #[error("{0}")]
    Breach(Breach),
    /// The message does not read.
    #[error("a message does not read")]
    Malformed(#[source] M),
}

/// A message received and held to its kind, the descriptors that came
/// beside it in their order.
#[derive(Debug)]
pub struct Received<T> {
    /// The message.
    pub message: T,
    /// Its descriptors, each of the kind its message carries.
    pub descriptors: Vec<OwnedFd>,
}

/// One record as the kernel handed it, not yet read: how long it was and
/// what came beside it.
#[derive(Debug)]
pub struct Frame {
    /// The bytes it put into the buffer.
    length: usize,
    /// Its whole length, where the kernel cut it.
    whole: Option<usize>,
    /// Its descriptors.
    descriptors: Vec<OwnedFd>,
    /// Whether the kernel cut its descriptors.
    cut: bool,
}

impl Frame {
    /// The frame, `buffer` holding the bytes it put, read as a message of
    /// `M` and held to it ([`Messages`]).
    ///
    /// # Errors
    ///
    /// [`Fault::Breach`] and [`Fault::Malformed`]; the descriptors that came
    /// are closed.
    pub fn read<M: Messages>(
        self,
        buffer: &[u8],
    ) -> Result<Received<M::Message<'_>>, Fault<M::Malformed>> {
        let length = self.whole.unwrap_or(self.length);
        if length > M::LONGEST || self.whole.is_some() {
            return Err(Fault::Breach(Breach::Oversized {
                length,
                longest: M::LONGEST,
            }));
        }
        if self.cut {
            return Err(Fault::Breach(Breach::Truncated));
        }
        let bytes = buffer.get(..self.length).unwrap_or(buffer);
        let message = M::read(bytes).map_err(Fault::Malformed)?;
        let expected = M::descriptors(&message);
        if expected.len() != self.descriptors.len() {
            return Err(Fault::Breach(Breach::Descriptors {
                came: self.descriptors.len(),
                expected: expected.len(),
            }));
        }
        for (index, (descriptor, &expected)) in self.descriptors.iter().zip(expected).enumerate() {
            let found = kind_of(descriptor).map_err(Fault::Channel)?;
            if found != expected {
                return Err(Fault::Breach(Breach::Kind {
                    index,
                    found: Kind(found),
                    expected: Kind(expected),
                }));
            }
        }
        Ok(Received {
            message,
            descriptors: self.descriptors,
        })
    }
}

/// The kind of file `descriptor` is open on.
fn kind_of(descriptor: &OwnedFd) -> Result<FileType, Errno> {
    atomos_syscall::fs::fstat(descriptor).map(|status| FileType::from_raw_mode(status.st_mode))
}

/// One end of a channel.
#[derive(Debug)]
pub struct Channel {
    /// The socket.
    socket: OwnedFd,
}

/// A channel's two ends: the parent's, and the helper's, to be handed to
/// it as its descriptor 1. Both are closed when the process executes a
/// program; the launcher hands the helper's on by its map alone.
///
/// # Errors
///
/// What the kernel answered: [`Errno::MFILE`] where the process has no
/// descriptor left.
pub fn pair() -> Result<(Channel, OwnedFd), Errno> {
    let (ours, theirs) = socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None)?;
    Ok((Channel { socket: ours }, theirs))
}

impl Channel {
    /// The end of a channel a helper was handed.
    #[must_use]
    pub const fn handed(socket: OwnedFd) -> Self {
        Self { socket }
    }

    /// `message` sent, with `descriptors` beside it, whole or not at all:
    /// at once where `waits` is false -- [`Errno::AGAIN`] where the
    /// channel has no room -- and never by `SIGPIPE` -- an end that is gone
    /// is [`Errno::PIPE`].
    ///
    /// A message that waits and carries no descriptor -- every one a
    /// helper sends -- is sent by `send(2)`, whose call is `sendto(2)`
    /// with no address: a helper's list of system calls holds that call
    /// alone, never `sendmsg(2)`, so that its filter ends a helper taken
    /// over at a descriptor it would hand on (decision 0247 §3).
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn send(
        &self,
        message: &[u8],
        descriptors: &[BorrowedFd<'_>],
        waits: bool,
    ) -> Result<(), Errno> {
        let sent = if waits && descriptors.is_empty() {
            atomos_syscall::io::retry_on_intr(|| send(&self.socket, message))
        } else {
            let flags = if waits {
                SendFlags::NOSIGNAL
            } else {
                SendFlags::NOSIGNAL | SendFlags::DONTWAIT
            };
            atomos_syscall::io::retry_on_intr(|| sendmsg(&self.socket, message, descriptors, flags))
        };
        sent.map(|_| ())
    }

    /// The next record into `buffer`, which bounds what is read of it --
    /// a record longer is cut, and its whole length said --, with what came
    /// beside it: none where the other end is closed. At once where `waits`
    /// is false: [`Errno::AGAIN`] where none is there.
    ///
    /// # Errors
    ///
    /// What the kernel answered; a channel whose other end was closed with
    /// a record unread (`ECONNRESET`) is a closed one.
    pub fn frame(&self, buffer: &mut [u8], waits: bool) -> Result<Option<Frame>, Errno> {
        let flags = if waits {
            RecvFlags::TRUNC
        } else {
            RecvFlags::TRUNC | RecvFlags::DONTWAIT
        };
        let received =
            match atomos_syscall::io::retry_on_intr(|| recvmsg(&self.socket, buffer, flags)) {
                Ok(received) => received,
                Err(Errno::CONNRESET) => return Ok(None),
                Err(errno) => return Err(errno),
            };
        if received.full_length == 0 && received.descriptors.is_empty() && !received.descriptors_cut
        {
            return Ok(None);
        }
        Ok(Some(Frame {
            length: received.length,
            whole: received.data_cut.then_some(received.full_length),
            descriptors: received.descriptors,
            cut: received.descriptors_cut,
        }))
    }

    /// Every record left in the channel taken and dropped, with the
    /// descriptors that came beside them: what a helper that was ended
    /// left unread.
    pub fn drain(&self) {
        let mut buffer = [0; 1];
        while let Ok(Some(_)) = self.frame(&mut buffer, false) {}
    }
}

impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

#[cfg(test)]
mod tests {
    //! The channel held to its frames. Technique: equivalence partitioning
    //! (a message of each length about the bound, each count of
    //! descriptors, each kind of file) and a property over lengths; oracle:
    //! the kernel's own record of what was sent.

    use std::fs::File;
    use std::os::fd::AsFd as _;

    use atomos_syscall::fs::FileType;
    use atomos_syscall_process::Errno;
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{Breach, Channel, Fault, Kind, Messages, Received, pair};
    use crate::tests::refusing;

    /// A kind of message of the tests': at most eight bytes, the first of
    /// them saying how many regular files come beside it; an empty one,
    /// or one whose first byte is past two, does not read.
    struct Counted;

    #[derive(Debug, PartialEq, Eq, thiserror::Error)]
    #[error("no counted message")]
    struct Uncounted;

    /// The files a counted message carries: none, one or two.
    const FILES: [&[FileType]; 3] = [
        &[],
        &[FileType::RegularFile],
        &[FileType::RegularFile, FileType::RegularFile],
    ];

    impl Messages for Counted {
        const LONGEST: usize = 8;
        type Message<'a> = &'a [u8];
        type Malformed = Uncounted;

        fn read(bytes: &[u8]) -> Result<&[u8], Uncounted> {
            match bytes.first() {
                Some(&count) if count <= 2 => Ok(bytes),
                _ => Err(Uncounted),
            }
        }

        fn descriptors(message: &&[u8]) -> &'static [FileType] {
            FILES[usize::from(message[0])]
        }
    }

    /// A pair of channel ends, both of them channels.
    fn ends() -> (Channel, Channel) {
        let (ours, theirs) = pair().expect("a pair");
        (ours, Channel::handed(theirs))
    }

    /// `message` and `descriptors` sent on one end and read on the other.
    fn through(
        message: &[u8],
        descriptors: &[std::os::fd::BorrowedFd<'_>],
    ) -> Result<(Vec<u8>, usize), Fault<Uncounted>> {
        let (ours, theirs) = ends();
        theirs
            .send(message, descriptors, false)
            .map_err(Fault::Channel)?;
        let mut buffer = vec![0; Counted::LONGEST];
        let frame = ours
            .frame(&mut buffer, false)
            .map_err(Fault::Channel)?
            .expect("a frame");
        let Received {
            message,
            descriptors,
        } = frame.read::<Counted>(&buffer)?;
        Ok((message.to_vec(), descriptors.len()))
    }

    /// A regular file of the test's.
    fn file() -> File {
        tempfile::tempfile().expect("a file")
    }

    #[test]
    fn a_message_and_its_descriptors_come_whole_and_held_to_their_kind() {
        let (first, second) = (file(), file());
        assert_eq!(through(&[0, 7], &[]).expect("read"), (vec![0, 7], 0));
        assert_eq!(
            through(&[2, 1, 2, 3, 4, 5, 6, 7], &[first.as_fd(), second.as_fd()]).expect("read"),
            (vec![2, 1, 2, 3, 4, 5, 6, 7], 2)
        );
    }

    #[test]
    fn descriptors_of_another_count_or_kind_than_the_message_carries_are_a_breach() {
        let (first, second) = (file(), file());
        assert!(matches!(
            through(&[1], &[]),
            Err(Fault::Breach(Breach::Descriptors {
                came: 0,
                expected: 1
            }))
        ));
        assert!(matches!(
            through(&[1], &[first.as_fd(), second.as_fd()]),
            Err(Fault::Breach(Breach::Descriptors {
                came: 2,
                expected: 1
            }))
        ));
        // A socket where a regular file is carried.
        let (socket, _other) = ends();
        assert!(matches!(
            through(&[2], &[first.as_fd(), socket.as_fd()]),
            Err(Fault::Breach(Breach::Kind {
                index: 1,
                found: Kind(FileType::Socket),
                expected: Kind(FileType::RegularFile),
            }))
        ));
    }

    #[test]
    fn a_message_that_does_not_read_is_refused_with_its_readers_reason() {
        assert!(matches!(
            through(&[3], &[]),
            Err(Fault::Malformed(Uncounted))
        ));
    }

    #[test]
    fn a_message_whose_descriptors_the_kernel_cut_is_a_breach() {
        // As the kernel hands a record whose descriptors the receiver could
        // not hold (`MSG_CTRUNC`, atomos-syscall's `descriptors_cut`): the
        // ones it installed come, and the frame is refused before its
        // bytes are read, whatever they say.
        let frame = super::Frame {
            length: 1,
            whole: None,
            descriptors: vec![std::os::fd::OwnedFd::from(file())],
            cut: true,
        };
        assert!(matches!(
            frame.read::<Counted>(&[1]),
            Err(Fault::Breach(Breach::Truncated))
        ));
    }

    #[test]
    fn an_end_closed_is_said_as_no_frame_and_an_empty_channel_as_again() {
        let (ours, theirs) = ends();
        let mut buffer = [0; 8];
        assert_eq!(
            ours.frame(&mut buffer, false).map(|_| ()),
            Err(Errno::AGAIN)
        );
        drop(theirs);
        assert!(ours.frame(&mut buffer, false).expect("closed").is_none());
        // A send to an end that is gone is said, never by a signal.
        assert_eq!(ours.send(&[0], &[], false), Err(Errno::PIPE));
        // A channel of which no record waits is drained at once.
        ours.drain();
    }

    #[test]
    fn what_a_helper_left_unread_is_drained_with_its_descriptors() {
        let (ours, theirs) = ends();
        let first = file();
        for _ in 0..3 {
            theirs.send(&[1], &[first.as_fd()], false).expect("sent");
        }
        ours.drain();
        let mut buffer = [0; 8];
        assert_eq!(
            ours.frame(&mut buffer, false).map(|_| ()),
            Err(Errno::AGAIN)
        );
    }

    #[test]
    fn every_breach_says_itself() {
        for (breach, said) in [
            (
                Breach::Oversized {
                    length: 9,
                    longest: 8,
                },
                "a message of 9 bytes came, longer than the 8 its kind may be",
            ),
            (
                Breach::Truncated,
                "a message came with more descriptors than the receiver may hold",
            ),
            (
                Breach::Descriptors {
                    came: 2,
                    expected: 1,
                },
                "a message came with 2 descriptors, where its kind carries 1",
            ),
            (
                Breach::Kind {
                    index: 0,
                    found: Kind(FileType::Fifo),
                    expected: Kind(FileType::RegularFile),
                },
                "a message's descriptor 0 is a pipe, where its kind carries a regular file",
            ),
        ] {
            assert_eq!(breach.to_string(), said);
        }
        for (kind, said) in [
            (FileType::Directory, "folder"),
            (FileType::Symlink, "symbolic link"),
            (FileType::CharacterDevice, "character device"),
            (FileType::BlockDevice, "block device"),
            (FileType::Unknown, "file of no known kind"),
            (FileType::Socket, "socket"),
        ] {
            assert_eq!(Kind(kind).to_string(), said);
        }
        assert_eq!(
            Fault::<Uncounted>::Channel(Errno::PIPE).to_string(),
            "the channel failed"
        );
        assert_eq!(
            Fault::Malformed(Uncounted).to_string(),
            "a message does not read"
        );
        assert_eq!(
            Fault::<Uncounted>::Breach(Breach::Truncated).to_string(),
            "a message came with more descriptors than the receiver may hold"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: decision 0350 (the framed channel). Technique:
        /// property over every length about the bound. Oracle: the
        /// length sent: a message over the bound is refused by its whole
        /// length before its reader reads it, any other comes whole.
        #[test]
        fn a_frame_over_the_bound_is_refused_before_it_is_read(length in 1_usize..64) {
            let mut message = vec![0_u8; length];
            message[0] = 0;
            let answered = through(&message, &[]);
            if length > Counted::LONGEST {
                let refused = matches!(
                    answered,
                    Err(Fault::Breach(Breach::Oversized { length: came, longest: 8 })) if came == length
                );
                prop_assert!(refused);
            } else {
                prop_assert_eq!(answered.expect("read"), (message, 0));
            }
        }
    }

    /// A descriptor whose kind the kernel does not say (`fstat(2)`
    /// refused): the channel's failure, never taken for a kind.
    #[test]
    fn a_descriptor_whose_kind_the_kernel_does_not_say_is_the_channels_failure() {
        let (ours, theirs) = ends();
        let file = tempfile::tempfile().expect("a file");
        theirs.send(&[1], &[file.as_fd()], false).expect("sent");
        let mut buffer = vec![0; Counted::LONGEST];
        let frame = ours
            .frame(&mut buffer, false)
            .expect("received")
            .expect("a frame");
        let read = refusing(&["fstat", "newfstatat", "statx"], || {
            frame
                .read::<Counted>(&buffer)
                .map(|received| received.descriptors.len())
        });
        assert!(
            matches!(read, Err(Fault::Channel(Errno::NOSYS))),
            "{read:?}"
        );
    }
}
