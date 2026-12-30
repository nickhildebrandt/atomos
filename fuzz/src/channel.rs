// SPDX-License-Identifier: Apache-2.0

//! A helper's message as the one channel hands it over (decision 0350): the
//! input sent as one record of a `SOCK_SEQPACKET` pair of
//! `atomos_confinement::channel`'s own, with the descriptors a target
//! chooses beside it, received as a frame and read by
//! `channel::Frame::read` for the message kind -- the bound, the cut
//! record, the descriptors' count and kind, and then the kind's reader --
//! so that a target reaches a reader only as a parent or a helper does.
//!
//! What the channel promises is checked here, for every kind; what a kind
//! promises, by the target's `check`:
//!
//! - an input longer than the kind's longest is refused by its length,
//!   whole, before its reader reads a byte of it (or not sent at all where
//!   it is longer than the channel or the socket takes);
//! - an empty input is never sent by the channel -- its send refuses it --,
//!   and one put on the socket by hand from a peer still there is a
//!   breach, never the channel's end;
//! - a message read is the very bytes sent, its descriptors as many as its
//!   kind carries.

use std::os::fd::BorrowedFd;

use atomos_confinement::channel::{Breach, Channel, Error, FRAMED, Fault, Messages, Received};
use atomos_syscall::net::{SendFlags, sendmsg};
use atomos_syscall_process::Errno;

/// What a frame read as `M` answered.
pub type FrameRead<'b, M> =
    Result<Received<<M as Messages>::Message<'b>>, Fault<<M as Messages>::Malformed>>;

/// `data` sent with `beside` as one message on a channel of its own and
/// read as a message of `M`, the channel's promises checked, then `check`
/// asked with what the frame read as. Nothing is asked where the record
/// is longer than the channel or the socket takes.
///
/// # Panics
///
/// Where the channel breaks a promise: the target's finding.
pub fn framed<M: Messages>(
    data: &[u8],
    beside: &[BorrowedFd<'_>],
    check: impl FnOnce(&FrameRead<'_, M>),
) {
    let (ours, theirs) = Channel::pair(FRAMED).expect("a channel");
    let sent = theirs.send_now(data, beside);
    match sent {
        // The channel sends no empty record: put on the socket by hand, it
        // is a breach from a peer still there.
        Err(Error::Breach(Breach::Empty)) => {
            assert!(data.is_empty(), "a record refused as empty");
            sendmsg(&theirs, data, beside, SendFlags::NOSIGNAL).expect("an empty record");
        }
        // Longer than the channel or the socket takes at all: never a
        // message.
        Err(Error::Breach(Breach::Oversized { .. })) => {
            assert!(data.len() > M::LONGEST, "a message the channel refused");
            return;
        }
        Err(Error::Kernel(errno)) if errno == Errno::NOBUFS || errno.word() == Some("EMSGSIZE") => {
            assert!(data.len() > M::LONGEST, "a message the socket refused");
            return;
        }
        other => other.expect("the channel sends what the socket takes"),
    }
    let mut buffer = vec![0; M::LONGEST];
    let frame = ours
        .frame(&mut buffer, false)
        .expect("a record")
        .expect("a record from a peer still there, never the channel's end");
    let read = frame.read::<M>(&buffer);
    if data.is_empty() {
        assert!(
            matches!(read, Err(Fault::Breach(Breach::Empty))),
            "an empty record not refused"
        );
    }
    if data.len() > M::LONGEST {
        assert!(
            matches!(
                read,
                Err(Fault::Breach(Breach::Oversized { length, longest }))
                    if length == data.len() && longest == M::LONGEST
            ),
            "a message past the longest not refused by its length"
        );
    }
    if let Ok(received) = &read {
        assert!(data.len() <= M::LONGEST, "a message past the longest read");
        assert_eq!(
            received.descriptors.len(),
            M::descriptors(&received.message).len(),
            "descriptors other than its kind carries"
        );
        assert_eq!(
            received.descriptors.len(),
            beside.len(),
            "descriptors lost or added"
        );
    }
    check(&read);
}
