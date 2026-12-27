// SPDX-License-Identifier: Apache-2.0

//! A wait with a bound, its bound given as a category: a value on a channel
//! ([`received`]), a change a condition variable is told of ([`notified`]),
//! a connection a server accepts ([`connected`]) -- each within a
//! [`Timeout`], never a duration (CONTRIBUTING.md §5d rule 35).
//!
//! A timeout is a liveness bound, the one kind of wall-clock bound §5d rule
//! 45 lets a test keep that load cannot turn into a verdict: it ends a wait
//! that would otherwise hang, and fails the test there; a test that passes
//! never reaches it. The standard library's timed waits --
//! `Receiver::recv_timeout`, `Condvar::wait_timeout` and its kin,
//! `TcpStream::connect_timeout` -- take any duration, so the owner table
//! refuses them everywhere (`ci/owners.tsv`, §7a rule 17) but here and in a
//! product that keeps a bound of its own and says why in an `expect`. A
//! test's wait takes its category through this module, and a bound shorter
//! than a category, which load reaches first, cannot be written. The
//! receive and the wait on a condition each have a twin of the crate's own
//! taking a bound of any length, for the tests that show the end at a bound
//! of none; the connect has one for the kit's tests of an exchange whose
//! deadline the connection shares.
//!
//! **What is no timeout.** A window -- nothing is to arrive within a while,
//! and the test passes at its end -- is a pause, not a bound: it is written
//! as the event it waits for, a word the code says once it has decided
//! (§5d rule 44), or kept as a pause's debt, listed in `ci/pauses.tsv` with
//! the event that would end it. A bound the code under test keeps is the
//! code's, handed to it as a value, and its test waits for its end within a
//! category.

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Condvar, LockResult, MutexGuard, WaitTimeoutResult};
use std::time::Duration;

use crate::timeout::Timeout;

/// The next value on `receiver`, waited for within `within`.
///
/// # Errors
///
/// [`RecvTimeoutError::Timeout`] where nothing came within `within`, and
/// [`RecvTimeoutError::Disconnected`] at once where every sender is gone and
/// nothing is left to receive.
pub fn received<T>(receiver: &Receiver<T>, within: Timeout) -> Result<T, RecvTimeoutError> {
    received_by(receiver, within.duration())
}

/// [`received`] with a bound of any length: its tests show a bound of none,
/// which no category is; and the test kit's load sampler waits its
/// interval by it, a time chosen that only the sampler's end cuts short
/// ([`crate::contention::Sampled`]).
#[expect(
    clippy::disallowed_methods,
    reason = "the test kit's one timed receive, its bound a Timeout category's but in its own tests and its load sampler's interval (CONTRIBUTING.md §5d rule 35)"
)]
pub(crate) fn received_by<T>(
    receiver: &Receiver<T>,
    bound: Duration,
) -> Result<T, RecvTimeoutError> {
    receiver.recv_timeout(bound)
}

/// `guard` given back once `condvar` was told of a change after which
/// `condition` no longer holds of what the guard guards -- at once where it
/// does not hold already -- or once `within` has passed, which the result's
/// [`WaitTimeoutResult::timed_out`] says: `Condvar::wait_timeout_while`,
/// whose wait goes on while its condition holds.
///
/// # Errors
///
/// Where a thread panicked while it held the mutex: the guard given back
/// poisoned, as the standard library gives it.
pub fn notified<'a, T>(
    condvar: &Condvar,
    guard: MutexGuard<'a, T>,
    within: Timeout,
    condition: impl FnMut(&mut T) -> bool,
) -> LockResult<(MutexGuard<'a, T>, WaitTimeoutResult)> {
    notified_by(condvar, guard, within.duration(), condition)
}

/// [`notified`] with a bound of any length: its tests show a bound of none,
/// which no category is -- its own, and those of the kit's waits built on
/// it.
#[expect(
    clippy::disallowed_methods,
    reason = "the test kit's one timed wait on a condition variable, its bound a Timeout category's but in the kit's own tests (CONTRIBUTING.md §5d rule 35)"
)]
pub(crate) fn notified_by<'a, T>(
    condvar: &Condvar,
    guard: MutexGuard<'a, T>,
    bound: Duration,
    condition: impl FnMut(&mut T) -> bool,
) -> LockResult<(MutexGuard<'a, T>, WaitTimeoutResult)> {
    condvar.wait_timeout_while(guard, bound, condition)
}

/// A connection to `address`, made within `within`.
///
/// # Errors
///
/// What the kernel answered -- a refusal, no route to the address -- or
/// [`io::ErrorKind::TimedOut`] where nothing answered within `within`.
pub fn connected(address: &SocketAddr, within: Timeout) -> Result<TcpStream, io::Error> {
    connected_by(address, within.duration())
}

/// [`connected`] with a bound of any length: the kit's own tests show an
/// exchange whose deadline, theirs and no category's, the connection
/// shares.
#[expect(
    clippy::disallowed_methods,
    reason = "the test kit's one timed connect, its bound a Timeout category's but in the kit's own tests (CONTRIBUTING.md §5d rule 35)"
)]
pub(crate) fn connected_by(address: &SocketAddr, bound: Duration) -> Result<TcpStream, io::Error> {
    TcpStream::connect_timeout(address, bound)
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    use super::{connected, notified, notified_by, received, received_by};
    use crate::listening::refusing;
    use crate::port::Port;
    use crate::timeout::Timeout;

    // The end at the bound itself is shown with a bound of none, which no
    // category is, through the crate's twins taking a duration. A connect
    // that no answer ends is not shown: the standard library refuses a
    // bound of none as invalid input, every listener on the loopback
    // answers, and no address here reliably drops what is sent to it.

    /// Verifies: REQ-CI-647. Technique: boundary. Oracle: specification.
    ///
    /// A channel nothing was sent on, waited for with a bound of none --
    /// over as it begins -- against `Receiver::recv_timeout`'s documented
    /// contract: the wait ends at its bound as timed out, its senders still
    /// there.
    #[test]
    fn a_channel_with_nothing_sent_ends_at_its_bound_as_timed_out() {
        let (sender, receiver) = mpsc::channel::<u32>();
        assert_eq!(
            received_by(&receiver, Duration::ZERO),
            Err(RecvTimeoutError::Timeout)
        );
        drop(sender);
    }

    /// Verifies: REQ-CI-647. Technique: boundary. Oracle: specification.
    ///
    /// A condition that holds and is never told of a change, waited on with
    /// a bound of none, against `Condvar::wait_timeout_while`'s documented
    /// contract: the guard comes back at the bound, the value unchanged and
    /// the wait timed out.
    #[test]
    fn a_condition_never_told_of_a_change_comes_back_timed_out_at_its_bound() {
        let (count, changed) = (Mutex::new(0_u32), Condvar::new());
        let (held, waited) = notified_by(
            &changed,
            count.lock().expect("the count"),
            Duration::ZERO,
            |count| *count == 0,
        )
        .expect("the count");
        assert_eq!((*held, waited.timed_out()), (0, true));
    }

    /// Verifies: REQ-CI-647. Technique: partition. Oracle: specification.
    ///
    /// The channel's states, against `Receiver::recv_timeout`'s documented
    /// contract: a value sent before the wait and one a thread sends while it
    /// waits are each received, in the order they were sent.
    #[test]
    fn a_value_sent_is_received_within_its_bound() {
        let (sender, receiver) = mpsc::channel();
        sender.send(1).expect("sent before the wait");
        let later = sender.clone();
        let sending = std::thread::spawn(move || later.send(2).expect("sent while it waits"));
        assert_eq!(received(&receiver, Timeout::Answer), Ok(1));
        assert_eq!(received(&receiver, Timeout::Answer), Ok(2));
        sending.join().expect("the sender ended");
    }

    /// Verifies: REQ-CI-647. Technique: state-transition. Oracle: specification.
    ///
    /// The channel, against `Receiver::recv_timeout`'s documented contract:
    /// what was sent before every sender went is still received, and then
    /// the wait ends at once as disconnected, never at its bound.
    #[test]
    fn a_channel_whose_senders_are_gone_says_so_once_it_is_emptied() {
        let (sender, receiver) = mpsc::channel();
        sender.send("last").expect("sent");
        drop(sender);
        assert_eq!(received(&receiver, Timeout::Answer), Ok("last"));
        assert_eq!(
            received(&receiver, Timeout::Answer),
            Err(RecvTimeoutError::Disconnected)
        );
    }

    /// Verifies: REQ-CI-647. Technique: state-transition. Oracle: specification.
    ///
    /// The guarded value, against `Condvar::wait_timeout_while`'s documented
    /// contract: a condition that no longer holds is not waited for; one that
    /// holds is waited on until a change told after which it no longer does,
    /// a change after which it still holds waited past; neither wait timed
    /// out.
    #[test]
    fn a_wait_on_a_condition_ends_once_a_change_told_ends_the_condition() {
        let shared = Arc::new((Mutex::new(0_u32), Condvar::new()));
        let (count, changed) = &*shared;
        let (held, waited) = notified(
            changed,
            count.lock().expect("the count"),
            Timeout::Answer,
            |count| *count != 0,
        )
        .expect("the count");
        assert_eq!((*held, waited.timed_out()), (0, false));
        drop(held);
        let counting = Arc::clone(&shared);
        let counter = std::thread::spawn(move || {
            let (count, changed) = &*counting;
            for _ in 0..2 {
                *count.lock().expect("the count") += 1;
                changed.notify_all();
            }
        });
        let (held, waited) = notified(
            changed,
            count.lock().expect("the count"),
            Timeout::Answer,
            |count| *count < 2,
        )
        .expect("the count");
        assert_eq!((*held, waited.timed_out()), (2, false));
        drop(held);
        counter.join().expect("the counter ended");
    }

    /// Verifies: REQ-CI-647. Technique: partition. Oracle: observation.
    ///
    /// The address, against the kernel's `connect(2)`: a port a listener of
    /// the test's own holds is connected to, the listener accepting the
    /// connection's end; a port bound and never listening is refused at
    /// once, never at the bound.
    #[test]
    fn a_listening_port_is_connected_to_and_a_refusing_one_is_refused() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener");
        let port = Port::of_listener(&listener).expect("its port");
        let connection = connected(&port.address(), Timeout::Answer).expect("connected");
        let (_, peer) = listener.accept().expect("accepted");
        assert_eq!(connection.local_addr().ok(), Some(peer));
        assert_eq!(connection.peer_addr().ok(), Some(port.address()));
        let (_held, refused) = refusing();
        let refusal = connected(&SocketAddr::V4(refused), Timeout::Answer)
            .expect_err("a port nothing listens on");
        assert_eq!(refusal.kind(), ErrorKind::ConnectionRefused);
    }
}
