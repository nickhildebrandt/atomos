// SPDX-License-Identifier: Apache-2.0

//! Whose end a connection to Unbound reached, asked before its first byte
//! (the coordinator's ruling of 2026-12-29, its way (b)).
//!
//! While Unbound is stopped, another account can bind its port of the
//! loopback and take the front's connections -- a client's address in the
//! PROXY header, then its queries. The firewall drops what such an account
//! sends from the port (`atomos_modules::firewall`'s wall, the second
//! layer), but where the kernel answers a handshake with a SYN cookie, the
//! handshake's SYN-ACK has no socket and passes it, and the other account
//! reads what the front sends (measured on Linux 6.12, 2026-12-29). So the
//! front asks who holds the connection's other end -- its local address
//! Unbound's, its remote the front's own -- and sends nothing unless it is
//! Unbound's account. The proof is atomos-peer's, the one owner of "who is
//! at the other end" ([`atomos_peer::tcp`], coretech-r66 E-2); the policy,
//! Unbound's account and how long to wait for it, is this module's.
//!
//! **An end nobody accepted yet** is none of an account's -- the kernel
//! says such an end as root's until a process accepts it, and atomos-peer
//! refuses it as unaccepted -- and an end not found yet is waited for
//! alike: the front asks again, waiting on its connection between two
//! questions by the one doubling backoff ([`atomos_serving::Backoff`]),
//! until the account is Unbound's -- or until the connection's own bound
//! ([`crate::serve::CONNECTED_WITHIN`]), when it closes without a byte.
//! Another account's end is waited for alike, never taken; root's is never
//! taken for Unbound's. Any other refusal -- an end in another state, more
//! than one, a kernel that cannot be asked -- ends the question at once.
//! One question a connection to Unbound, where Unbound has accepted it by
//! then; none a query.

use std::net::SocketAddr;
use std::time::Duration;

use atomos_peer::tcp::{Sockets, Unheld, holder};
use atomos_serving::Backoff;

/// The first wait between two questions: well within the time Unbound
/// takes to accept a connection it is told of, measured under a
/// millisecond.
pub const ASKED_AGAIN_AFTER: Duration = Duration::from_millis(1);

/// The longest wait between two questions, the first doubled up to it: an
/// Unbound slow to accept is asked a few times a second, never in a loop.
pub const ASKED_AT_LEAST_EVERY: Duration = Duration::from_millis(128);

atomos_error::error! {
    /// Why a connection's other end is not taken for Unbound's.
    #[derive(Debug)]
    pub enum Unproven {
        /// No process of Unbound's account took it within its time: another
        /// account's did, by the uid the kernel said last, or nobody did.
        #[error("no process of Unbound's account took the connection in its time ({})", held(*.0))]
        Untaken(Option<u32>),
        /// Whose the other end is could not be said.
        #[error("whose the other end is could not be said")]
        Unasked(#[source] Unheld),
    }
}

/// Who the kernel said last held the other end: an account by its uid, or
/// nobody.
fn held(holder: Option<u32>) -> String {
    holder.map_or_else(
        || "nobody had accepted it".to_owned(),
        |uid| format!("the kernel said last it is uid {uid}'s"),
    )
}

/// That the other end of the connection from `ours` to `theirs` is held by
/// `unbound`, Unbound's account, asked of `sockets` and asked again after
/// each `waited` -- told how long to wait, answering whether there is time
/// left to ask again: how many questions it took.
///
/// # Errors
///
/// [`Unproven`]: no end of Unbound's by the time `waited` says is up --
/// another account's, or nobody's; an end atomos-peer refuses otherwise.
pub fn unbound_s(
    sockets: &mut dyn Sockets,
    (ours, theirs): (SocketAddr, SocketAddr),
    unbound: u32,
    waited: &mut dyn FnMut(Duration) -> bool,
) -> Result<u32, Unproven> {
    let mut backoff = Backoff::new(ASKED_AGAIN_AFTER, ASKED_AT_LEAST_EVERY);
    let mut questions = 0_u32;
    loop {
        questions = questions.saturating_add(1);
        let last = match holder(sockets, theirs, ours) {
            // Root's is never Unbound's, whatever account it is given.
            Ok(end) if end.account() == unbound && unbound != 0 => return Ok(questions),
            Ok(end) => Some(end.account()),
            Err(Unheld::Absent | Unheld::Unaccepted) => None,
            Err(refused) => return Err(Unproven::Unasked(refused)),
        };
        if !waited(backoff.failed()) {
            return Err(Unproven::Untaken(last));
        }
    }
}

#[cfg(test)]
mod tests {
    //! The question's loop held to its bounds (technique: state
    //! transitions of what the kernel says of an end, in turn -- none,
    //! queued and accepted by nobody, Unbound's, another's; boundary values
    //! of the time left), each with sockets of the test's own, and a wait
    //! that counts.

    use std::collections::VecDeque;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use atomos_netlink::diagnostics::{ESTABLISHED, Ends, InetSocket};
    use atomos_peer::tcp::{Sockets, Unheld};

    use super::{ASKED_AGAIN_AFTER, ASKED_AT_LEAST_EVERY, Unproven, unbound_s};

    const UNBOUND: u32 = 101;

    /// What the kernel says of the end at one question.
    #[derive(Debug, Clone, Copy)]
    enum End {
        /// No socket of the ends.
        Absent,
        /// Queued, accepted by nobody: no file holds it.
        Queued,
        /// Accepted, by the account.
        Held(u32),
    }

    /// Sockets that say each of `said` in turn, the last one again.
    struct Said {
        said: VecDeque<End>,
        asked: Vec<Ends>,
    }

    impl Said {
        fn of(said: &[End]) -> Self {
            Self {
                said: said.iter().copied().collect(),
                asked: Vec::new(),
            }
        }
    }

    impl Sockets for Said {
        fn of(&mut self, ends: Ends) -> Result<Vec<InetSocket>, std::io::Error> {
            self.asked.push(ends);
            let end = if self.said.len() > 1 {
                self.said.pop_front()
            } else {
                self.said.front().copied()
            };
            let socket = |uid, inode| InetSocket {
                local: ends.local(),
                remote: ends.remote(),
                state: ESTABLISHED,
                device: 0,
                v6only: false,
                cgroup: None,
                uid,
                inode,
            };
            Ok(match end {
                None | Some(End::Absent) => Vec::new(),
                Some(End::Queued) => vec![socket(0, 0)],
                Some(End::Held(uid)) => vec![socket(uid, 7)],
            })
        }
    }

    fn ends() -> (SocketAddr, SocketAddr) {
        (
            SocketAddr::from((Ipv4Addr::LOCALHOST, 40_000)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 8853)),
        )
    }

    fn proven(
        said: &[End],
        unbound: u32,
        left: usize,
    ) -> (Result<u32, Unproven>, Vec<Duration>, Said) {
        let mut sockets = Said::of(said);
        let mut waited = Vec::new();
        let mut left = left;
        let outcome = unbound_s(&mut sockets, ends(), unbound, &mut |wait| {
            waited.push(wait);
            let more = left > 0;
            left = left.saturating_sub(1);
            more
        });
        (outcome, waited, sockets)
    }

    #[test]
    fn unbound_s_end_at_the_first_question_is_taken_with_no_wait() {
        let (outcome, waited, sockets) = proven(&[End::Held(UNBOUND)], UNBOUND, 0);
        assert_eq!(outcome.expect("Unbound's"), 1);
        assert_eq!(waited, Vec::<Duration>::new());
        // Asked of the end itself: its local address Unbound's port, its
        // remote the front's own.
        let (ours, theirs) = ends();
        assert_eq!(sockets.asked, [Ends::of(theirs, ours).expect("one family")]);
    }

    #[test]
    fn unbound_slow_to_accept_is_asked_again_until_its_account_holds_the_end() {
        // Not found, then queued -- nobody accepted it yet -- then
        // Unbound's: taken at the third question, after two waits, the
        // second twice the first.
        let (outcome, waited, _) =
            proven(&[End::Absent, End::Queued, End::Held(UNBOUND)], UNBOUND, 5);
        assert_eq!(outcome.expect("Unbound's"), 3);
        assert_eq!(waited, [ASKED_AGAIN_AFTER, ASKED_AGAIN_AFTER * 2]);
    }

    #[test]
    fn root_s_end_is_never_taken_for_unbound_s_even_where_unbound_s_account_is_root() {
        // Queued with no time left: nobody's.
        let (outcome, waited, _) = proven(&[End::Queued], UNBOUND, 0);
        assert!(
            matches!(outcome, Err(Unproven::Untaken(None))),
            "{outcome:?}"
        );
        assert_eq!(waited, [ASKED_AGAIN_AFTER]);
        // An end root accepted, where Unbound's account is said to be root.
        let (outcome, _, _) = proven(&[End::Held(0)], 0, 0);
        assert!(
            matches!(outcome, Err(Unproven::Untaken(Some(0)))),
            "{outcome:?}"
        );
    }

    #[test]
    fn an_impostor_that_never_accepts_is_waited_for_until_the_time_is_up_and_sent_nothing() {
        // Queued at every question: the waits double up to their bound and
        // stay there, and the end is refused once the time is up.
        let (outcome, waited, sockets) = proven(&[End::Queued], UNBOUND, 9);
        assert!(
            matches!(outcome, Err(Unproven::Untaken(None))),
            "{outcome:?}"
        );
        assert_eq!(sockets.asked.len(), 10);
        assert_eq!(waited.first(), Some(&ASKED_AGAIN_AFTER));
        assert_eq!(waited.last(), Some(&ASKED_AT_LEAST_EVERY));
        assert!(
            waited
                .windows(2)
                .all(|pair| matches!(pair, [a, b] if a <= b))
        );
    }

    #[test]
    fn an_impostor_that_accepts_late_is_never_taken_and_its_end_said() {
        // Queued while it waits, then its own: asked again until the time
        // is up, never taken, and its account said.
        let (outcome, _, sockets) =
            proven(&[End::Queued, End::Queued, End::Held(2000)], UNBOUND, 4);
        assert!(
            matches!(outcome, Err(Unproven::Untaken(Some(2000)))),
            "{outcome:?}"
        );
        assert_eq!(sockets.asked.len(), 5);
        // And an end the kernel finds no more is said as nobody's.
        let (outcome, _, _) = proven(&[End::Queued, End::Absent], UNBOUND, 1);
        assert!(
            matches!(outcome, Err(Unproven::Untaken(None))),
            "{outcome:?}"
        );
    }

    #[test]
    fn a_kernel_that_cannot_be_asked_ends_the_question() {
        struct Refusing;
        impl Sockets for Refusing {
            fn of(&mut self, _: Ends) -> Result<Vec<InetSocket>, std::io::Error> {
                Err(std::io::Error::other("refused"))
            }
        }
        let outcome = unbound_s(&mut Refusing, ends(), UNBOUND, &mut |_| true);
        assert!(
            matches!(outcome, Err(Unproven::Unasked(Unheld::Unread(_)))),
            "{outcome:?}"
        );
    }
}
