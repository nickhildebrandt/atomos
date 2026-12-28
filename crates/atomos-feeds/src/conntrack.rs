// SPDX-License-Identifier: Apache-2.0

//! The connections the kernel tracks, forgotten where one end is in a set
//! of the firewall's (decision 0092): a connection the machine forwards or
//! answers is let through by `ct state established,related accept` before
//! any set is asked, so a list that newly names one of its ends would stop
//! nothing it already carries -- and with flow offload (F23) not even the
//! ruleset sees its packets. Once `nft` committed the sets, the connections
//! whose original sender or receiver a set of a feed's holds are deleted
//! from the tracker: the next packet of each is a new conversation, which
//! the sets stop.
//!
//! The tracker is asked over a netfilter netlink socket (`ctnetlink`, the
//! interface `conntrack(8)` uses): a dump of its IPv4 entries, each read
//! for the sender and receiver of its original direction, and a delete of
//! each entry chosen, naming it by its original tuple as the dump gave it
//! -- the kernel's own bytes back, so that every protocol's tuple is named
//! exactly, whatever its fields. No program is started: the unit's one
//! capability, `CAP_NET_ADMIN`, is what the tracker asks of both.
//!
//! Each request is framed, and its answer read, by atomos-netlink, the one
//! reading of netlink (decision 0312): an answer of the request's own
//! sequence, read whole or refused, a dump asked again where the kernel
//! changed its table while it was read. The tracker's messages are its
//! [`atomos_netlink::conntrack`], which the Network Manager reads the
//! tracker by too; what is this crate's is which entries are deleted
//! ([`chosen`]), the socket they are asked over ([`forget`]) and what a
//! deletion's answer counts.
//!
//! An entry is deleted only where a set holds one of its ends: those a list
//! held before could not have been made, as the sets stopped them, so this
//! is the same as deleting those of the networks newly added -- without
//! remembering what was loaded before, which a reload of the ruleset would
//! leave wrong.

use atomos_netlink::conntrack::{Asked, Reply, Tracked, read};
use atomos_netlink::{Answer, Heard, Requests, flags};
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};

use crate::networks::{self, Network};

/// `ENOENT`: an entry gone before it was deleted.
const GONE: i32 = 2;
/// The most one read of a dump holds: the kernel's dump never fills more
/// than 32 KiB for one read.
const READ: usize = 64 * 1024;

/// The entries of `tracked` whose sender or receiver `cover` -- disjoint
/// networks in order -- holds.
#[must_use]
pub fn chosen<'a>(tracked: &'a [Tracked], cover: &[Network]) -> Vec<&'a Tracked> {
    tracked
        .iter()
        .filter(|entry| {
            networks::holding(cover, entry.source) || networks::holding(cover, entry.destination)
        })
        .collect()
}

/// Forget every connection the kernel tracks whose original sender or
/// receiver `cover` holds: how many were deleted. Nothing is asked where
/// `cover` is empty.
///
/// # Errors
///
/// What the kernel or the socket said: a dump refused, or a delete refused
/// for another reason than that the entry was gone.
#[expect(
    clippy::disallowed_methods,
    reason = "tells the kernel's conntrack family over netlink which tracked connections to forget (ci/raw-datagram-senders.tsv)"
)]
pub fn forget(cover: &[Network]) -> Result<usize, std::io::Error> {
    if cover.is_empty() {
        return Ok(0);
    }
    let socket = atomos_syscall::net::netlink::socket(
        atomos_syscall::net::netlink::NETFILTER,
        Waiting::Blocks,
    )?;
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0))?;
    let kernel = SocketAddrNetlink::new(0, 0);
    let mut requests = Requests::default();
    let mut buffer = vec![0u8; READ];
    let tracked = atomos_netlink::redumped(|| {
        let request = requests.framed(&Asked::dump(), flags::DUMP);
        atomos_syscall::net::sendto(&socket, request.bytes(), &kernel)?;
        let mut answer = request.answer();
        let mut tracked = Vec::new();
        loop {
            let received = received(&socket, &mut buffer)?;
            if read(&mut answer, &buffer[..received], &mut tracked)
                .map_err(std::io::Error::other)?
            {
                return Ok::<_, std::io::Error>((tracked, answer));
            }
        }
    })?;
    let mut forgotten = 0;
    for entry in chosen(&tracked, cover) {
        let request = requests.framed(&Asked::deletion(entry), flags::ACKNOWLEDGE);
        atomos_syscall::net::sendto(&socket, request.bytes(), &kernel)?;
        forgotten += answered(&socket, &mut buffer, request.answer())?;
    }
    Ok(forgotten)
}

/// How many entries the kernel's `answer` to one deletion says it deleted,
/// read from `socket` into `buffer` datagram by datagram until it ends.
fn answered(
    socket: &std::os::fd::OwnedFd,
    buffer: &mut [u8],
    mut answer: Answer,
) -> Result<usize, std::io::Error> {
    loop {
        let received = received(socket, buffer)?;
        if let Some(count) = deleted(&mut answer, &buffer[..received])? {
            return Ok(count);
        }
    }
}

/// The kernel's answer to a deletion that is no acknowledgement: the end
/// of a dump, which no deletion is answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the kernel answered the deletion of a tracked connection with the end of a dump")]
pub struct Unacknowledged;

/// What one datagram of the kernel's answer to a deletion counts: one
/// entry forgotten, none where it was gone already, or nothing yet.
///
/// # Errors
///
/// The deletion refused for another reason, an answer that cannot be
/// read, or one that is no acknowledgement ([`Unacknowledged`]).
fn deleted(answer: &mut Answer, datagram: &[u8]) -> Result<Option<usize>, std::io::Error> {
    match answer.read(datagram, |_: Reply| {}) {
        Ok(Heard::Acknowledged) => Ok(Some(1)),
        Ok(Heard::Continues) => Ok(None),
        Ok(Heard::Dumped) => Err(std::io::Error::other(Unacknowledged)),
        Err(error) if error.errno() == Some(GONE) => Ok(Some(0)),
        Err(error) => Err(std::io::Error::other(error)),
    }
}

/// One read of `socket` into `buffer`, made again where a signal broke it
/// off: how many bytes.
fn received(socket: &std::os::fd::OwnedFd, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
    retried(|| {
        atomos_syscall::net::recv(socket, &mut *buffer, RecvFlags::empty())
            .map(|(received, _)| received)
    })
}

/// `call`, made again for as long as a signal breaks it off.
fn retried<T>(
    mut call: impl FnMut() -> Result<T, atomos_syscall_process::Errno>,
) -> Result<T, std::io::Error> {
    loop {
        match call() {
            Err(atomos_syscall_process::Errno::INTR) => {}
            done => return done.map_err(Into::into),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_netlink::conntrack::{Asked, Tracked};
    use atomos_netlink::{Answer, Requests, flags};
    use atomos_syscall::net::RecvFlags;
    use proptest::prelude::{any, proptest};

    use super::{GONE, READ, Unacknowledged, answered, chosen, deleted, forget, retried};
    use crate::networks::{Network, cover};

    /// `NLMSG_ERROR` and `NLMSG_DONE`.
    const FAILED: u16 = 2;
    const DONE: u16 = 3;

    /// A netlink message of `kind` holding `body`, answering request 1.
    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(16 + body.len()).expect("small").to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&1u32.to_ne_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(body);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// The answer to a socket's first request, the one `message` answers.
    fn answer() -> Answer {
        Requests::default()
            .framed(&Asked::dump(), flags::DUMP)
            .answer()
    }

    fn done() -> Vec<u8> {
        message(DONE, &[0; 4])
    }

    /// The kernel's answer `error` to request 1: nought acknowledges it.
    fn failed(error: i32) -> Vec<u8> {
        let mut body = (-error).to_ne_bytes().to_vec();
        // The request it answers, its header at least.
        body.extend_from_slice(&[0; 16]);
        message(FAILED, &body)
    }

    /// Verifies: REQ-FIREWALL-103. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_entry_is_chosen_where_a_set_holds_either_end() {
        let tracked = |source: [u8; 4], destination: [u8; 4]| Tracked {
            source: Ipv4Addr::from(source),
            destination: Ipv4Addr::from(destination),
            protocol: None,
            id: None,
            status: 0,
            tcp_state: None,
            counters: None,
            started: None,
            named: Vec::new(),
        };
        let all = [
            tracked([192, 168, 1, 5], [1, 10, 16, 5]),
            tracked([1, 10, 31, 255], [203, 0, 113, 1]),
            tracked([192, 168, 1, 5], [8, 8, 8, 8]),
        ];
        let sets = cover([(Ipv4Addr::new(1, 10, 16, 0), Ipv4Addr::new(1, 10, 31, 255))]);
        assert_eq!(chosen(&all, &sets), [&all[0], &all[1]]);
        assert_eq!(chosen(&all, &[]), Vec::<&Tracked>::new());
        let _: &[Network] = &sets;
    }

    /// Verifies: REQ-FIREWALL-103. Technique: boundary. Oracle: specification.
    #[test]
    fn nothing_is_asked_of_the_kernel_for_no_networks() {
        assert_eq!(forget(&[]).expect("nothing asked"), 0);
    }

    /// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_deletion_counts_one_or_none_where_the_entry_was_gone() {
        assert_eq!(
            deleted(&mut answer(), &failed(0)).expect("acknowledged"),
            Some(1)
        );
        assert_eq!(
            deleted(&mut answer(), &failed(GONE)).expect("gone already"),
            Some(0)
        );
        assert_eq!(
            deleted(&mut answer(), &[]).expect("nothing yet"),
            None,
            "no answer yet"
        );
        // Refused otherwise, or answered with no acknowledgement.
        let refused = deleted(&mut answer(), &failed(1)).expect_err("EPERM");
        assert_eq!(
            refused.to_string(),
            atomos_netlink::Error::refused(1).to_string()
        );
        let ended = deleted(&mut answer(), &done()).expect_err("no acknowledgement");
        assert_eq!(
            ended
                .into_inner()
                .and_then(|error| error.downcast::<Unacknowledged>().ok())
                .map(|unacknowledged| *unacknowledged),
            Some(Unacknowledged)
        );
        assert_eq!(
            Unacknowledged.to_string(),
            "the kernel answered the deletion of a tracked connection with the end of a dump"
        );
    }

    /// Verifies: REQ-NETLINK-2, REQ-NETLINK-3. Technique: scenario. Oracle: specification.
    /// A deletion's answer is read datagram by datagram until it ends: a
    /// refusal of another request, left on the socket, is passed over --
    /// read as this one's, it would refuse the deletion -- and the
    /// acknowledgement after it counts the entry forgotten, with nothing
    /// left unread. The socket never waits: a read past the two datagrams
    /// fails at once.
    #[test]
    fn a_deletion_s_answer_is_read_past_a_datagram_of_another_request() {
        let (ours, kernel) = std::os::unix::net::UnixDatagram::pair().expect("a pair");
        ours.set_nonblocking(true).expect("never waiting");
        let mut foreign = failed(1);
        foreign[8..12].copy_from_slice(&9u32.to_ne_bytes());
        kernel.send(&foreign).expect("sent");
        kernel.send(&failed(0)).expect("sent");
        let mut buffer = vec![0u8; READ];
        let socket = std::os::fd::OwnedFd::from(ours);
        assert_eq!(
            answered(&socket, &mut buffer, answer()).expect("acknowledged"),
            1
        );
        assert_eq!(
            atomos_syscall::net::recv(&socket, &mut buffer, RecvFlags::DONTWAIT).map(|_| ()),
            Err(atomos_syscall_process::Errno::AGAIN),
            "both datagrams read"
        );
    }

    #[test]
    fn a_call_a_signal_broke_off_is_made_again() {
        let mut calls = 0;
        let answer = retried(|| {
            calls += 1;
            if calls < 3 {
                Err(atomos_syscall_process::Errno::INTR)
            } else {
                Ok(calls)
            }
        });
        assert_eq!(answer.expect("made again"), 3);
        let refused =
            retried(|| Err::<(), _>(atomos_syscall_process::Errno::NOBUFS)).expect_err("refused");
        assert_eq!(
            refused.raw_os_error(),
            Some(atomos_syscall_process::Errno::NOBUFS.raw_os_error())
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-4. Technique: property. Oracle: invariant.
        #[test]
        fn a_deletion_s_answer_of_any_bytes_is_read_or_refused_without_a_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let _ = deleted(&mut answer(), &bytes);
        }
    }
}
