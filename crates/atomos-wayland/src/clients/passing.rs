// SPDX-License-Identifier: Apache-2.0

//! The descriptors the compositor passes its clients, and what they leave
//! unread.
//!
//! A descriptor the compositor sends a client -- a keymap, a table of
//! DMA-BUF formats, the pipe a selection's data is to be written into --
//! is in flight until the client reads it, counted against the
//! compositor's user, the person's, meanwhile: the kernel refuses every
//! sender of that user once the count is past its soft limit of open files
//! (`ETOOMANYREFS`, unix(7); measurement 0497). A client that never reads
//! could so make the compositor carry its hoard, until every program of
//! the person is refused (rulebook R22.64). So a message that carries
//! descriptors is sent a client only while at most
//! [`UNREAD_DESCRIPTORS`] passed it stay unread with it
//! ([`atomos_syscall::net::Unread`], as the bus does), and only while all
//! the clients hold at most [`IN_FLIGHT`] so; else it waits, in the
//! compositor's own queue of that client, [`HELD_PASSES`] at most, past
//! which the client is ended -- its own end, never another's
//! ([`super::Dropped::Waiting`]). A client's reading is seen by its
//! connection's watch in the compositor's waker, by its edge, while
//! something waits for it ([`super::Clients::dispatch`]).
//!
//! The bound on all of them reached is put down to the client that holds
//! the most: ended for it ([`super::Dropped::Unread`]), its socket kept,
//! with what it holds counted, until it read or closed -- the kernel lets
//! go of nothing a client holds unread because the compositor closed its
//! end. A client waiting for the bound on all of them is no client to
//! blame: it is never ended for it.

use std::collections::VecDeque;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use atomos_syscall::net::{UNREAD_DESCRIPTORS, Unread};
use wayland_server::Client;

use crate::access::ClientAccess;
use crate::locking::locked;

/// The most descriptors the compositor's clients may hold that it passed
/// them and they may not have read, together: a broker's
/// ([`atomos_syscall::net::IN_FLIGHT_BOUND`], 16,384), which no desktop's
/// use comes near -- a client is passed a keymap for each keyboard and a
/// table for each surface's feedback, and reads them as it starts. With an
/// app's most (`atomos_modules`'s `APPS_IN_FLIGHT`, 16,637) and the bus's
/// own bound of the same figure, it stays below the soft limit of open
/// files of the person's session programs, 65,536, so that the count of
/// descriptors in flight that they share never refuses them (rulebook
/// R22.64).
pub const IN_FLIGHT: usize = atomos_syscall::net::IN_FLIGHT_BOUND;

/// The most messages carrying descriptors that may wait for one client to
/// read what it was passed before: past it, the client is ended. Each
/// holds one descriptor at most of the compositor's own, the pipe of a
/// selection's `send`, which [`crate::quota::HELD_DESCRIPTORS`] counts.
pub const HELD_PASSES: usize = 16;

/// A send held for a client's reading.
pub(crate) type Later = Box<dyn FnOnce() + Send>;

/// What all the clients hold, together.
#[derive(Debug)]
pub(crate) struct Whole {
    /// The descriptors passed and maybe unread.
    count: AtomicUsize,
    /// The most they may: [`IN_FLIGHT`].
    bound: usize,
    /// Whether a send waited for the bound since the last look.
    reached: AtomicBool,
}

impl Whole {
    /// None held, under `bound`.
    pub(crate) const fn new(bound: usize) -> Self {
        Self {
            count: AtomicUsize::new(0),
            bound,
            reached: AtomicBool::new(false),
        }
    }

    /// The descriptors held.
    pub(crate) fn count(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    /// `read` let go of.
    pub(crate) fn read(&self, read: usize) {
        let _ = self
            .count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                Some(count.saturating_sub(read))
            });
    }

    /// Whether `more` may pass within the bound: counted where they may,
    /// the bound marked reached where not.
    fn admits(&self, more: usize) -> bool {
        let admitted = self
            .count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count + more <= self.bound).then_some(count + more)
            })
            .is_ok();
        if !admitted {
            self.reached.store(true, Ordering::Relaxed);
        }
        admitted
    }

    /// Whether a send waited for the bound since this was last asked.
    pub(crate) fn reached(&self) -> bool {
        self.reached.swap(false, Ordering::Relaxed)
    }

    /// Whether the bound leaves no room for a message's most.
    pub(crate) fn full(&self) -> bool {
        self.count() + UNREAD_DESCRIPTORS > self.bound
    }
}

/// What one client holds of what was passed it, and what waits for it.
#[derive(Default)]
pub(crate) struct Passing {
    /// Its connection, and what all the clients hold: set as it is taken
    /// in ([`super::Clients::insert`]); a client taken in otherwise is
    /// passed whatever is sent it. The connection held weakly: it closes
    /// with the client, as the dispatch lets go of it, but where the
    /// dispatch keeps it for what it holds ([`super::Clients::dispatch`]).
    ledger: OnceLock<(Weak<UnixStream>, Arc<Whole>)>,
    /// What it holds unread, and what waits.
    state: Mutex<State>,
}

/// What [`Passing`] keeps under its lock.
#[derive(Default)]
struct State {
    unread: Unread,
    held: VecDeque<(usize, Later)>,
    /// Whether a send found [`HELD_PASSES`] waiting.
    overflowed: bool,
}

impl std::fmt::Debug for Passing {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = locked(&self.state);
        formatter
            .debug_struct("Passing")
            .field("unread", &state.unread)
            .field("held", &state.held.len())
            .field("overflowed", &state.overflowed)
            .finish_non_exhaustive()
    }
}

impl Passing {
    /// Nothing passed, nothing waiting, no ledger yet.
    pub(crate) const fn new() -> Self {
        Self {
            ledger: OnceLock::new(),
            state: Mutex::new(State {
                unread: Unread::new(),
                held: VecDeque::new(),
                overflowed: false,
            }),
        }
    }

    /// Its connection and what all hold set, once.
    pub(crate) fn set(&self, socket: &Arc<UnixStream>, whole: Arc<Whole>) {
        let _first = self.ledger.set((Arc::downgrade(socket), whole));
    }

    /// Its connection while it is open, and what all hold.
    fn ledger(&self) -> Option<(Arc<UnixStream>, &Whole)> {
        let (socket, whole) = self.ledger.get()?;
        Some((socket.upgrade()?, whole))
    }

    /// Whether `descriptors` may be passed now: counted then. Else
    /// `later`'s send is held, in order, for the client's reading -- where
    /// `later` makes one --, and `false`; past [`HELD_PASSES`] held, the
    /// client is marked to be ended, and nothing more held.
    fn passes_now(&self, descriptors: usize, later: impl FnOnce() -> Option<Later>) -> bool {
        let Some((_, whole)) = self.ledger() else {
            return true;
        };
        let mut state = locked(&self.state);
        if state.held.is_empty() && admitted(&mut state.unread, whole, descriptors) {
            return true;
        }
        if state.held.len() >= HELD_PASSES {
            state.overflowed = true;
            return false;
        }
        if let Some(send) = later() {
            state.held.push_back((descriptors, send));
        }
        false
    }

    /// The sends held that may pass now, in order, taken out and counted:
    /// to be run by the caller, the lock let go.
    pub(crate) fn released(&self) -> Vec<Later> {
        let Some((_, whole)) = self.ledger() else {
            return Vec::new();
        };
        let mut state = locked(&self.state);
        let mut sends = Vec::new();
        while let Some((descriptors, _)) = state.held.front() {
            let descriptors = *descriptors;
            if !admitted(&mut state.unread, whole, descriptors) {
                break;
            }
            if let Some((_, send)) = state.held.pop_front() {
                sends.push(send);
            }
        }
        sends
    }

    /// What it holds unread, looked at again: let go of where its peer
    /// read all. Asked once the backend wrote everything it held for the
    /// client: what it still holds would be no part of the socket's queue.
    pub(crate) fn looked_at(&self) -> usize {
        let Some((socket, whole)) = self.ledger() else {
            return 0;
        };
        let mut state = locked(&self.state);
        let read = state.unread.read(&*socket).unwrap_or(0);
        whole.read(read);
        state.unread.descriptors()
    }

    /// What it holds unread, as last counted.
    pub(crate) fn unread(&self) -> Unread {
        locked(&self.state).unread
    }

    /// Whether something waits for it.
    pub(crate) fn waiting(&self) -> bool {
        !locked(&self.state).held.is_empty()
    }

    /// Whether more than [`HELD_PASSES`] would have waited.
    pub(crate) fn overflowed(&self) -> bool {
        locked(&self.state).overflowed
    }
}

/// Whether `descriptors` pass now, against what the client holds unread
/// and what all hold, by the counts alone: counted where they do. The
/// socket is not asked here: what is sent goes into the backend's buffer
/// first, and a socket asked while that holds descriptors not yet written
/// would be found read too soon. It is asked once the client's buffer is
/// written ([`Passing::looked_at`]).
fn admitted(unread: &mut Unread, whole: &Whole, descriptors: usize) -> bool {
    if !unread.within(descriptors) || !whole.admits(descriptors) {
        return false;
    }
    unread.passed(descriptors);
    true
}

/// Whether a message carrying `descriptors` may be sent `client` -- the
/// client of the object it is an event of -- now: then counted as passed.
/// Else `later`'s send, where it makes one, waits for the client's
/// reading, and `false`: the caller sends nothing now. A client gone, or
/// taken in otherwise, is passed what is sent it: the send goes nowhere,
/// or is no client's of [`super::Clients`].
pub(crate) fn passes_now(
    client: Option<Client>,
    descriptors: usize,
    later: impl FnOnce() -> Option<Later>,
) -> bool {
    let Some(client) = client else {
        return true;
    };
    client
        .get_data::<ClientAccess>()
        .is_none_or(|access| access.passing().passes_now(descriptors, later))
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use atomos_syscall::net::{SendFlags, sendmsg};

    use super::{HELD_PASSES, Passing, UNREAD_DESCRIPTORS, Whole};

    /// `count` descriptors of `/dev/null` written on `socket`, as the
    /// backend writes what a send queued.
    fn written(socket: &UnixStream, count: usize) {
        let null = std::fs::File::open("/dev/null").expect("opened");
        sendmsg(
            socket,
            b"m",
            &vec![null.as_fd(); count],
            SendFlags::DONTWAIT,
        )
        .expect("sent");
    }

    /// Verifies: R22.64. Technique: scenario, boundary. Oracle: unix(7),
    /// `SIOCOUTQ`; the sends run.
    ///
    /// A client that reads nothing is passed a message's worth; the next
    /// send waits, and the one after it behind it, in order, until the
    /// client read; past [`HELD_PASSES`] waiting it is marked to be ended.
    #[test]
    fn a_client_that_reads_nothing_holds_a_message_s_worth_and_the_rest_waits_in_order() {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let ours = Arc::new(ours);
        let whole = Arc::new(Whole::new(super::IN_FLIGHT));
        let passing = Passing::default();
        passing.set(&ours, Arc::clone(&whole));
        assert!(passing.passes_now(UNREAD_DESCRIPTORS, || None));
        written(&ours, UNREAD_DESCRIPTORS);
        let order = Arc::new(AtomicUsize::new(0));
        for place in 1..=2 {
            let order = Arc::clone(&order);
            let held = passing.passes_now(1, || {
                Some(Box::new(move || {
                    assert_eq!(order.fetch_add(1, Ordering::Relaxed) + 1, place);
                }))
            });
            assert!(!held);
        }
        assert!(passing.waiting());
        assert!(passing.released().is_empty(), "nothing read yet");
        let mut byte = [0; 1];
        theirs.read_exact(&mut byte).expect("read");
        assert_eq!(passing.looked_at(), 0);
        for send in passing.released() {
            send();
        }
        assert_eq!(order.load(Ordering::Relaxed), 2);
        assert!(!passing.waiting());
        assert_eq!(whole.count(), 2);
        // Past what may wait.
        written(&ours, 1);
        assert!(passing.passes_now(UNREAD_DESCRIPTORS - 2, || None));
        for _ in 0..HELD_PASSES {
            assert!(!passing.passes_now(1, || Some(Box::new(|| {}))));
        }
        assert!(!passing.overflowed());
        assert!(!passing.passes_now(1, || Some(Box::new(|| {}))));
        assert!(passing.overflowed());
    }

    /// Verifies: R22.64. Technique: boundary. Oracle: the bound itself.
    ///
    /// Two clients under a bound on all of 300: the first passed 200, the
    /// second's 200 wait and mark the bound reached, though its own
    /// connection holds nothing; once the first read, the second's pass.
    #[test]
    fn the_bound_on_all_holds_a_client_back_that_holds_nothing() {
        let whole = Arc::new(Whole::new(300));
        let (first, mut first_peer) = UnixStream::pair().expect("a pair");
        let (second, _second_peer) = UnixStream::pair().expect("a pair");
        let (first, second) = (Arc::new(first), Arc::new(second));
        let (one, other) = (Passing::default(), Passing::default());
        one.set(&first, Arc::clone(&whole));
        other.set(&second, Arc::clone(&whole));
        assert!(one.passes_now(200, || None));
        written(&first, 200);
        assert!(!other.passes_now(200, || Some(Box::new(|| {}))));
        assert!(whole.reached());
        assert!(!whole.reached(), "told once");
        assert!(whole.full());
        assert_eq!(one.looked_at(), 200);
        let mut byte = [0; 1];
        first_peer.read_exact(&mut byte).expect("read");
        assert_eq!(one.looked_at(), 0);
        assert_eq!(other.released().len(), 1);
        assert_eq!(whole.count(), 200);
        assert_eq!(other.unread().descriptors(), 200);
    }

    /// Verifies: R22.64. Technique: partition. Oracle: the documentation
    /// of [`Passing`].
    ///
    /// A client taken in without a ledger is passed whatever is sent it,
    /// and has nothing to look at or release.
    #[test]
    fn a_client_without_a_ledger_is_passed_whatever_is_sent_it() {
        let passing = Passing::default();
        assert!(passing.passes_now(UNREAD_DESCRIPTORS + 1, || None));
        assert!(passing.released().is_empty());
        assert_eq!(passing.looked_at(), 0);
        assert!(!passing.waiting());
    }
}
