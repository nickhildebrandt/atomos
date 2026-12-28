// SPDX-License-Identifier: Apache-2.0

//! A channel of records between two processes: a `SOCK_SEQPACKET` socket of
//! the Unix family (unix(7)), each record kept whole, its bound stated by
//! the channel's owner, and descriptors beside a record (`SCM_RIGHTS`).
//!
//! What a peer sends is read as untrusted: a record longer than the bound
//! is refused as a breach -- the kernel says its whole length
//! (`MSG_TRUNC`), so it is never taken for a shorter one --, and so are a
//! record whose descriptors the control data could not hold
//! (`MSG_CTRUNC`), descriptors past the bound on them, and an empty
//! record, which no protocol of atomos sends. Both an empty record and the
//! peer's end read as nothing; the socket's state tells them apart, asked
//! once without waiting: the end is a peer hung up (`POLLRDHUP`, set for
//! good once the peer is gone), an empty record from a peer still there a
//! breach, never taken for the end. A breach leaves the channel to
//! its owner to end; nothing is repaired. Every descriptor received is
//! closed when the process executes a program (`MSG_CMSG_CLOEXEC`).
//!
//! The channel is the browser's seam (the seam protocol of roadmap M22.701, read by
//! `atomos-web-protocol`), and the framed channel of a confined helper the
//! helpers' start is to stand on (03-helperstart).

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{
    AddressFamily, RecvFlags, SendFlags, SocketType, recvmsg, sendmsg, socketpair,
    sockopt::socket_type,
};
use atomos_syscall_process::Errno;

/// The most descriptors one record carries: the kernel's `SCM_MAX_FD`.
pub const MOST_DESCRIPTORS: usize = atomos_syscall::net::MAX_DESCRIPTORS;

/// A channel's bounds: the most bytes and the most descriptors a record
/// carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most bytes of a record.
    pub bytes: usize,
    /// The most descriptors beside a record, at most [`MOST_DESCRIPTORS`].
    pub descriptors: usize,
}

/// One end of a channel of records.
#[derive(Debug)]
pub struct Channel {
    /// The socket.
    socket: OwnedFd,
    /// Its bounds.
    bounds: Bounds,
}

/// A record received: its bytes and the descriptors beside it, each owned.
#[derive(Debug)]
pub struct Record {
    /// The bytes.
    pub bytes: Vec<u8>,
    /// The descriptors, in the order they were sent.
    pub descriptors: Vec<OwnedFd>,
}

/// Why a record was not sent or received.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The kernel refused the call: [`Errno::AGAIN`] where the socket does
    /// not wait, `EPIPE` where the peer is gone.
    #[error("the channel's socket failed")]
    Kernel(#[source] Errno),
    /// The descriptor handed over is no `SOCK_SEQPACKET` socket.
    #[error("the descriptor is no SOCK_SEQPACKET socket")]
    NotRecords,
    /// The descriptor is no socket at all.
    #[error("the descriptor is no socket")]
    NotSocket,
    /// The channel's bound on descriptors is past what the kernel carries.
    #[error("a bound of {0} descriptors, more than the kernel carries with one record")]
    Bounds(usize),
    /// A record to send or one received that breaks the channel's bounds.
    #[error("a record that breaks the channel's bounds: {0}")]
    Breach(Breach),
}

/// What a record breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Breach {
    /// More bytes than the bound: as many as the kernel said came.
    #[error("{0} bytes")]
    TooLong(usize),
    /// No bytes.
    #[error("no bytes")]
    Empty,
    /// More descriptors than the bound.
    #[error("{0} descriptors")]
    TooManyDescriptors(usize),
    /// Descriptors the control data could not hold, which the kernel
    /// closed.
    #[error("descriptors cut off")]
    DescriptorsCut,
}

impl Channel {
    /// A connected pair of channels of `bounds`: a parent's end and the
    /// end it hands a child, each closed when its process executes a
    /// program.
    ///
    /// # Errors
    ///
    /// Bounds past what the kernel carries, or the kernel's refusal.
    pub fn pair(bounds: Bounds) -> Result<(Self, Self), Error> {
        checked(bounds)?;
        let (one, other) =
            socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).map_err(Error::Kernel)?;
        Ok((
            Self {
                socket: one,
                bounds,
            },
            Self {
                socket: other,
                bounds,
            },
        ))
    }

    /// The channel over `socket`, an end a parent handed down.
    ///
    /// # Errors
    ///
    /// Bounds past what the kernel carries, a descriptor that is no
    /// `SOCK_SEQPACKET` socket, or the kernel's refusal to say.
    pub fn of(socket: OwnedFd, bounds: Bounds) -> Result<Self, Error> {
        checked(bounds)?;
        if socket_type(&socket).map_err(Error::Kernel)? != SocketType::SEQPACKET {
            return Err(Error::NotRecords);
        }
        Ok(Self { socket, bounds })
    }

    /// The channel's bounds.
    #[must_use]
    pub const fn bounds(&self) -> Bounds {
        self.bounds
    }

    /// `bytes` sent as one record, `descriptors` beside it.
    ///
    /// # Errors
    ///
    /// A record that breaks the bounds, refused before anything is sent,
    /// or the kernel's refusal: `EPIPE` where the peer is gone, never a
    /// `SIGPIPE`.
    pub fn send(&self, bytes: &[u8], descriptors: &[BorrowedFd<'_>]) -> Result<(), Error> {
        if bytes.is_empty() {
            return Err(Error::Breach(Breach::Empty));
        }
        if bytes.len() > self.bounds.bytes {
            return Err(Error::Breach(Breach::TooLong(bytes.len())));
        }
        if descriptors.len() > self.bounds.descriptors {
            return Err(Error::Breach(Breach::TooManyDescriptors(descriptors.len())));
        }
        retry_on_intr(|| sendmsg(&self.socket, bytes, descriptors, SendFlags::NOSIGNAL))
            .map_err(Error::Kernel)?;
        Ok(())
    }

    /// The next record, or none where the peer has closed its end.
    ///
    /// # Errors
    ///
    /// A record that breaks the bounds -- its descriptors closed -- or the
    /// kernel's refusal: [`Errno::AGAIN`] where the socket does not wait
    /// and nothing came.
    pub fn receive(&self) -> Result<Option<Record>, Error> {
        let mut buffer = vec![0_u8; self.bounds.bytes.saturating_add(1)];
        let received = retry_on_intr(|| recvmsg(&self.socket, &mut buffer, RecvFlags::TRUNC))
            .map_err(Error::Kernel)?;
        if received.full_length == 0
            && received.descriptors.is_empty()
            && !received.descriptors_cut
            && self.hung_up()?
        {
            return Ok(None);
        }
        if let Some(breach) = breach(
            self.bounds,
            received.full_length,
            received.descriptors.len(),
            received.descriptors_cut,
        ) {
            return Err(Error::Breach(breach));
        }
        buffer.truncate(received.full_length);
        Ok(Some(Record {
            bytes: buffer,
            descriptors: received.descriptors,
        }))
    }
}

impl Channel {
    /// Whether the peer has hung up: the socket's state, asked once with no
    /// wait. What follows a read of nothing, which is the peer's end or an
    /// empty record.
    fn hung_up(&self) -> Result<bool, Error> {
        let no_wait = Duration::ZERO.into();
        let mut asked = [PollFd::new(&self.socket, PollFlags::READ_HANG_UP)];
        retry_on_intr(|| poll(&mut asked, Some(&no_wait))).map_err(Error::Kernel)?;
        Ok(asked[0]
            .revents()
            .intersects(PollFlags::READ_HANG_UP | PollFlags::HUP))
    }
}

impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl From<Channel> for OwnedFd {
    fn from(channel: Channel) -> Self {
        channel.socket
    }
}

impl Error {
    /// Whether the call found nothing to read on a socket that does not
    /// wait ([`Errno::AGAIN`]): the one failure after which the same call
    /// may be made again.
    #[must_use]
    pub fn would_block(&self) -> bool {
        *self == Self::Kernel(Errno::AGAIN)
    }
}

/// Nothing, where `descriptor` is a socket of any type: what a receiver
/// holds a descriptor named as a socket to.
///
/// # Errors
///
/// [`Error::NotSocket`] where it is another file, or the kernel's refusal
/// to say.
pub fn socket(descriptor: BorrowedFd<'_>) -> Result<(), Error> {
    match socket_type(descriptor) {
        Ok(_) => Ok(()),
        Err(Errno::NOTSOCK) => Err(Error::NotSocket),
        Err(errno) => Err(Error::Kernel(errno)),
    }
}

/// What a received record of `length` bytes and `descriptors`
/// descriptors breaks of `bounds`, where `cut` says the kernel closed
/// descriptors its control data could not hold; none where it keeps
/// them. A receive makes room for every control message a socket asks
/// for, so a cut is a kernel's or a sender's surprise, never a bound met.
const fn breach(bounds: Bounds, length: usize, descriptors: usize, cut: bool) -> Option<Breach> {
    if length > bounds.bytes {
        return Some(Breach::TooLong(length));
    }
    if cut {
        return Some(Breach::DescriptorsCut);
    }
    if descriptors > bounds.descriptors {
        return Some(Breach::TooManyDescriptors(descriptors));
    }
    if length == 0 {
        return Some(Breach::Empty);
    }
    None
}

/// `bounds`, where the kernel carries their descriptors.
const fn checked(bounds: Bounds) -> Result<(), Error> {
    if bounds.descriptors > MOST_DESCRIPTORS {
        return Err(Error::Bounds(bounds.descriptors));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{Read as _, Write as _};
    use std::os::fd::{AsFd as _, OwnedFd};

    use atomos_syscall::fs::{Mode, OFlags, fcntl_getfl, fcntl_setfl, open};
    use atomos_syscall::net::sockopt::set_socket_passcred;
    use atomos_syscall::net::{AddressFamily, SendFlags, SocketType, sendmsg, socketpair};
    use atomos_syscall_process::Errno;
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{Bounds, Breach, Channel, Error, MOST_DESCRIPTORS, breach, socket};

    /// The bounds the tests' channels have: 64 bytes, two descriptors.
    const BOUNDS: Bounds = Bounds {
        bytes: 64,
        descriptors: 2,
    };

    /// A file holding `text`, as a descriptor.
    fn file(text: &str) -> OwnedFd {
        let mut file = tempfile::tempfile().expect("a file");
        file.write_all(text.as_bytes()).expect("written");
        OwnedFd::from(file)
    }

    /// The text a received descriptor's file holds, read from its start.
    fn text(descriptor: OwnedFd) -> String {
        let mut file = File::from(descriptor);
        std::io::Seek::rewind(&mut file).expect("rewound");
        let mut text = String::new();
        file.read_to_string(&mut text).expect("read");
        text
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: partition. Oracle: observation.
    /// The channel carries a record and its descriptors whole.
    #[test]
    fn a_record_and_its_descriptors_arrive_whole_and_in_order() {
        let (parent, child) = Channel::pair(BOUNDS).expect("a pair");
        let first = file("first");
        let second = file("second");
        parent
            .send(b"a record", &[first.as_fd(), second.as_fd()])
            .expect("sent");
        let record = child.receive().expect("received").expect("a record");
        assert_eq!(record.bytes, b"a record");
        let texts: Vec<String> = record.descriptors.into_iter().map(text).collect();
        assert_eq!(texts, ["first", "second"]);
        assert_eq!(child.bounds(), BOUNDS);
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: state-transition. Oracle: observation.
    /// The peer's close is told apart from an empty record, alone or with
    /// a descriptor beside it.
    #[test]
    fn the_end_of_the_channel_is_none_and_an_empty_record_a_breach() {
        let (parent, child) = Channel::pair(BOUNDS).expect("a pair");
        let raw = OwnedFd::from(parent);
        sendmsg(&raw, b"", &[], SendFlags::NOSIGNAL).expect("an empty record sent");
        let file = file("beside");
        sendmsg(&raw, b"", &[file.as_fd()], SendFlags::NOSIGNAL).expect("sent");
        for _ in 0..2 {
            assert_eq!(
                child
                    .receive()
                    .map(|record| record.map(|record| record.bytes)),
                Err(Error::Breach(Breach::Empty)),
                "an empty record from a peer still there is never the end"
            );
        }
        drop(raw);
        assert_eq!(child.receive().map(|record| record.is_none()), Ok(true));
        assert_eq!(
            child.receive().map(|record| record.is_none()),
            Ok(true),
            "the end stays the end"
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: boundary. Oracle: specification.
    /// A record longer than the bound is a breach, never cut short.
    #[test]
    fn a_record_past_the_bound_is_refused_at_its_whole_length() {
        let (one, other) =
            socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair");
        let child = Channel::of(other, BOUNDS).expect("a channel");
        sendmsg(&one, &[7; 64], &[], SendFlags::NOSIGNAL).expect("sent");
        sendmsg(&one, &[7; 65], &[], SendFlags::NOSIGNAL).expect("sent");
        sendmsg(&one, &[7; 1000], &[], SendFlags::NOSIGNAL).expect("sent");
        assert_eq!(
            child
                .receive()
                .expect("received")
                .expect("a record")
                .bytes
                .len(),
            64
        );
        assert_eq!(
            child.receive().map(|_| ()),
            Err(Error::Breach(Breach::TooLong(65)))
        );
        assert_eq!(
            child.receive().map(|_| ()),
            Err(Error::Breach(Breach::TooLong(1000)))
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: boundary. Oracle: specification.
    /// Descriptors are bounded per record.
    #[test]
    fn descriptors_past_the_bound_are_refused_both_ways() {
        let (one, other) =
            socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair");
        let parent = Channel::of(one, BOUNDS).expect("a channel");
        let child = Channel::of(other, BOUNDS).expect("a channel");
        let files = [file("a"), file("b"), file("c")];
        let all: Vec<_> = files.iter().map(|file| file.as_fd()).collect();
        assert_eq!(
            parent.send(b"three", &all),
            Err(Error::Breach(Breach::TooManyDescriptors(3)))
        );
        sendmsg(&parent, b"three", &all, SendFlags::NOSIGNAL).expect("sent past the channel");
        assert_eq!(
            child.receive().map(|_| ()),
            Err(Error::Breach(Breach::TooManyDescriptors(3)))
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: partition. Oracle: specification.
    /// A truncated control part is a breach, whatever else the record holds.
    #[test]
    fn descriptors_the_control_data_cannot_hold_are_a_breach() {
        for (length, descriptors) in [(4, 0), (4, 1), (0, 0), (4, MOST_DESCRIPTORS)] {
            assert_eq!(
                breach(BOUNDS, length, descriptors, true),
                Some(Breach::DescriptorsCut),
                "{length} bytes, {descriptors} descriptors"
            );
        }
        assert_eq!(breach(BOUNDS, 4, 2, false), None);
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: boundary. Oracle: observation.
    /// A socket that asked for credentials still receives the most
    /// descriptors whole, so the channel's own bound refuses them.
    #[test]
    fn the_most_descriptors_beside_credentials_arrive_whole_and_meet_the_bound() {
        let (one, other) =
            socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair");
        let child = Channel::of(other, BOUNDS).expect("a channel");
        set_socket_passcred(&child, true).expect("credentials asked for");
        let files: Vec<OwnedFd> = (0..MOST_DESCRIPTORS).map(|_| file("x")).collect();
        let borrowed: Vec<_> = files.iter().map(|file| file.as_fd()).collect();
        sendmsg(&one, b"many", &borrowed, SendFlags::NOSIGNAL).expect("sent");
        assert_eq!(
            child.receive().map(|_| ()),
            Err(Error::Breach(Breach::TooManyDescriptors(MOST_DESCRIPTORS)))
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: partition. Oracle: specification.
    /// The channel refuses what it cannot carry before it asks the kernel.
    #[test]
    fn records_and_bounds_out_of_reach_are_refused_before_a_call() {
        let (parent, _child) = Channel::pair(BOUNDS).expect("a pair");
        assert_eq!(parent.send(&[], &[]), Err(Error::Breach(Breach::Empty)));
        assert_eq!(
            parent.send(&[0; 65], &[]),
            Err(Error::Breach(Breach::TooLong(65)))
        );
        let too_many = Bounds {
            bytes: 1,
            descriptors: MOST_DESCRIPTORS + 1,
        };
        assert_eq!(
            Channel::pair(too_many).map(|_| ()),
            Err(Error::Bounds(MOST_DESCRIPTORS + 1))
        );
        let (stream, _) =
            socketpair(AddressFamily::UNIX, SocketType::STREAM, None).expect("a pair");
        assert_eq!(
            Channel::of(stream, BOUNDS).map(|_| ()),
            Err(Error::NotRecords)
        );
        let (seqpacket, _) =
            socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair");
        assert_eq!(
            Channel::of(seqpacket, too_many).map(|_| ()),
            Err(Error::Bounds(MOST_DESCRIPTORS + 1))
        );
        let not_a_socket = OwnedFd::from(tempfile::tempfile().expect("a file"));
        assert_eq!(
            Channel::of(not_a_socket, BOUNDS).map(|_| ()),
            Err(Error::Kernel(Errno::NOTSOCK))
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-8. Technique: state-transition. Oracle: observation.
    /// A peer gone is an error, never SIGPIPE.
    #[test]
    fn a_send_to_a_gone_peer_is_said_without_a_signal() {
        let (parent, child) = Channel::pair(BOUNDS).expect("a pair");
        drop(child);
        assert_eq!(parent.send(b"late", &[]), Err(Error::Kernel(Errno::PIPE)));
    }

    /// Verifies: REQ-WEBPROTOCOL-7. Technique: partition. Oracle: specification.
    /// A descriptor named as a socket is held to being one: a socket of
    /// any type passes, a file is no socket, and a descriptor the kernel
    /// cannot ask is its refusal.
    #[test]
    fn a_socket_is_told_from_a_file() {
        let (stream, _) = std::os::unix::net::UnixStream::pair().expect("a pair");
        assert_eq!(socket(stream.as_fd()), Ok(()));
        let (records, _) = Channel::pair(BOUNDS).expect("a pair");
        assert_eq!(socket(records.as_fd()), Ok(()));
        assert_eq!(socket(file("x").as_fd()), Err(Error::NotSocket));
        let path = open("/proc", OFlags::PATH, Mode::empty()).expect("opened");
        assert_eq!(socket(path.as_fd()), Err(Error::Kernel(Errno::BADF)));
    }

    /// Verifies: REQ-WEBPROTOCOL-6. Technique: partition. Oracle: specification.
    /// A socket that does not wait and holds nothing is the one failure a
    /// caller may read again after; every other is not.
    #[test]
    fn nothing_yet_on_a_socket_that_does_not_wait_is_told_apart() {
        let (one, other) = Channel::pair(BOUNDS).expect("a pair");
        let flags = fcntl_getfl(one.as_fd()).expect("flags");
        fcntl_setfl(one.as_fd(), flags | OFlags::NONBLOCK).expect("set");
        let nothing = one.receive().expect_err("nothing yet");
        assert!(nothing.would_block(), "{nothing:?}");
        other.send(b"x", &[]).expect("sent");
        assert_eq!(one.receive().expect("read").expect("a record").bytes, b"x");
        assert!(!Error::Kernel(Errno::PIPE).would_block());
        assert!(!Error::NotSocket.would_block());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-WEBPROTOCOL-8. Technique: property. Oracle: relation.
        /// Every record within the bound arrives whole.
        #[test]
        fn every_record_within_the_bound_arrives_as_it_was_sent(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 1..=64)
        ) {
            let (parent, child) = Channel::pair(BOUNDS).expect("a pair");
            parent.send(&bytes, &[]).expect("sent");
            let record = child.receive().expect("received").expect("a record");
            prop_assert_eq!(record.bytes, bytes);
        }
    }
}
