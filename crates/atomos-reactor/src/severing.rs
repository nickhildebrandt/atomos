// SPDX-License-Identifier: Apache-2.0

//! Why a thread severed a connection: the step of the connection's that
//! failed, kept with what the kernel or the TLS session answered, counted
//! by cause and said at the first, second, fourth connection of a cause and
//! on -- never once for each, which a flood of failing peers would make a
//! flood of lines (CONTRIBUTING §6: a failure is said with its cause).

use std::io;

use atomos_cryptography::tls::nonblocking;
use atomos_journal::message::journal::CONNECTION_SEVERED;
use atomos_journal::{Priority, Said};
use atomos_syscall_process::Errno;

/// The step of a connection that failed, and so severed it: what its
/// thread's handling of it came to where it could not go on.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Severed {
    /// The kernel could not say which user connected over a Unix socket.
    #[error("its peer's user could not be named")]
    Unnamed(#[source] atomos_peer::Refusal),
    /// The kernel named a TCP peer by no address of IPv4 or IPv6.
    #[error("its peer has no address of IPv4 or IPv6")]
    Unaddressed(#[source] atomos_syscall::malformed::Malformed),
    /// Its TLS session could not be begun.
    #[error("its TLS session could not be begun")]
    Session(#[source] nonblocking::Error),
    /// Its TLS handshake failed.
    #[error("its TLS handshake failed")]
    Handshake(#[source] nonblocking::Error),
    /// Reading it failed: the peer reset it, or its TLS records were
    /// refused.
    #[error("reading it failed")]
    Read(#[source] io::Error),
    /// Sending to it failed: the peer reset it, or reads no more.
    #[error("sending to it failed")]
    Send(#[source] io::Error),
    /// Its thread's loop could not watch it.
    #[error("its thread's event loop could not watch it")]
    Watch(#[source] atomos_event_loop::Error),
    /// Its sending could not be shut, as its close lingers.
    #[error("its sending could not be shut")]
    Shut(#[source] Errno),
    /// It hung up, or was reset, while it waited for a block of its
    /// thread's pool, reading nothing.
    #[error("it hung up while it waited for memory")]
    HungUp,
}

/// The steps a connection fails at, by which a thread counts the connections it
/// severed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cause {
    /// Its peer could not be named: its user, or its address.
    Peer,
    /// Its TLS session could not be begun.
    Session,
    /// Its TLS handshake failed.
    Handshake,
    /// Reading it failed.
    Read,
    /// Sending to it failed.
    Send,
    /// Its thread's loop could not watch it.
    Watch,
    /// Its sending could not be shut.
    Shut,
    /// It hung up while it waited for memory.
    HungUp,
}

impl Cause {
    /// How many causes there are.
    pub const COUNT: usize = 8;

    /// Every cause, in the order of its count's place.
    pub const ALL: [Self; Self::COUNT] = [
        Self::Peer,
        Self::Session,
        Self::Handshake,
        Self::Read,
        Self::Send,
        Self::Watch,
        Self::Shut,
        Self::HungUp,
    ];

    /// Its count's place among a thread's counts of each cause.
    #[must_use]
    pub const fn place(self) -> usize {
        self as usize
    }
}

impl Severed {
    /// Its kind.
    pub(crate) const fn cause(&self) -> Cause {
        match self {
            Self::Unnamed(_) | Self::Unaddressed(_) => Cause::Peer,
            Self::Session(_) => Cause::Session,
            Self::Handshake(_) => Cause::Handshake,
            Self::Read(_) => Cause::Read,
            Self::Send(_) => Cause::Send,
            Self::Watch(_) => Cause::Watch,
            Self::Shut(_) => Cause::Shut,
            Self::HungUp => Cause::HungUp,
        }
    }

    /// The line that says it -- thread `thread` severed its `count`th
    /// connection for this cause --, where that count is one a run says:
    /// the first, second, fourth, eighth and on.
    pub(crate) fn said(&self, thread: usize, count: u64) -> Option<Said> {
        count.is_power_of_two().then(|| {
            (
                Priority::Warning,
                &CONNECTION_SEVERED,
                format!(
                    "reactor thread {thread}: a connection was severed, {count} for this \
                     cause so far: {}",
                    atomos_error::said(self)
                ),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use atomos_cryptography::tls::nonblocking;
    use atomos_journal::Priority;
    use atomos_journal::message::journal::CONNECTION_SEVERED;
    use atomos_syscall_process::Errno;

    use super::{Cause, Severed};

    /// Verifies: REQ-SERVING-12. Technique: boundary. Oracle: specification.
    ///
    /// A cause is said at its first connection and each doubling, with
    /// the error that severed it.
    #[test]
    fn a_cause_is_said_at_its_first_connection_and_each_doubling() {
        let severed = Severed::Read(io::Error::from(Errno::CONNRESET));
        let said: Vec<u64> = (1..=20)
            .filter(|&count| severed.said(3, count).is_some())
            .collect();
        assert_eq!(said, [1, 2, 4, 8, 16]);
        let (priority, message, line) = severed.said(3, 4).expect("said");
        assert_eq!(
            (priority, message),
            (Priority::Warning, &CONNECTION_SEVERED)
        );
        assert_eq!(
            line,
            format!(
                "reactor thread 3: a connection was severed, 4 for this cause so far: \
                 reading it failed: {}",
                io::Error::from(Errno::CONNRESET)
            )
        );
        assert_eq!(severed.said(3, 0), None);
    }

    /// Verifies: REQ-SERVING-12. Technique: partition. Oracle: specification.
    ///
    /// Each failure has a cause of its own, in a place of its own.
    #[test]
    fn each_failure_is_counted_in_a_place_of_its_own() {
        let refused = || io::Error::from(Errno::PIPE);
        let unmet = || nonblocking::Error::Unmet {
            why: "no protocol of ours".to_owned(),
        };
        let failures = [
            Severed::Unaddressed(atomos_syscall::malformed::Malformed::Address {
                family: Some(1),
                length: 5,
                expected: 10,
                expected_length: 28,
            }),
            Severed::Session(nonblocking::Error::Truncated),
            Severed::Handshake(unmet()),
            Severed::Read(refused()),
            Severed::Send(refused()),
            Severed::Watch(atomos_event_loop::Error::Stale),
            Severed::Shut(Errno::NOTCONN),
            Severed::HungUp,
        ];
        let causes: Vec<Cause> = failures.iter().map(Severed::cause).collect();
        assert_eq!(causes, Cause::ALL);
        let unnamed = Severed::Unnamed(atomos_peer::Refusal::Untold(refused()));
        assert_eq!(unnamed.cause(), Cause::Peer);
        let places: Vec<usize> = Cause::ALL.iter().map(|cause| cause.place()).collect();
        assert_eq!(places, (0..Cause::COUNT).collect::<Vec<_>>());
        assert_eq!(
            Severed::HungUp.to_string(),
            "it hung up while it waited for memory"
        );
    }
}
