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
//! front asks the kernel's sockets' diagnostics (`sock_diag(7)`,
//! `NETLINK_SOCK_DIAG`) for the socket at the connection's other end -- its
//! local address Unbound's, its remote the front's own -- and sends nothing
//! unless the account that holds it is Unbound's.
//!
//! **What the kernel says of an end nobody accepted yet:** the user of a
//! socket's file, and a connection waiting in its listener's queue has none
//! -- the kernel says root's, uid 0, until a process accepts it, then the
//! accepting account's (measured the same day, SYN cookies or not, log
//! `~/tcc/offload-logs/foldtrainr4-cli-measure-peer-uid.log`). So 0 is
//! never taken for Unbound's, and an end not found yet is waited for alike:
//! the front asks again, waiting on its connection between two questions,
//! until the account is Unbound's -- or until the connection's own bound
//! ([`crate::serve::CONNECTED_WITHIN`]), when it closes without a byte.
//! Another account's end is waited for alike, never taken: in a user
//! namespace the kernel says an unaccepted end's root as the namespace's
//! overflow uid, not 0, so no other answer is told apart as final. One
//! question a connection to Unbound, where Unbound has accepted it by then;
//! none a query.

use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::time::Duration;

use atomos_netlink::diagnostics::{Diagnostics, inet};
use atomos_netlink::{Answer, Heard, NLM_F_ACK, Requests, SockDiagMessage};
use atomos_syscall::net::netlink::{SOCK_DIAG, SocketAddrNetlink};
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall_process::Errno;

/// The first wait between two questions: well within the time Unbound
/// takes to accept a connection it is told of, measured under a
/// millisecond.
pub const ASKED_AGAIN_AFTER: Duration = Duration::from_millis(1);

/// The longest wait between two questions, the first doubled up to it: an
/// Unbound slow to accept is asked a few times a second, never in a loop.
pub const ASKED_AT_LEAST_EVERY: Duration = Duration::from_millis(128);

/// Why a connection's other end is not taken for Unbound's.
#[derive(Debug, thiserror::Error)]
pub enum Unproven {
    /// No process of Unbound's account took it within its time: another
    /// account's did, by the uid the kernel said last, or nobody did -- the
    /// kernel said root's, or found no such end.
    #[error("no process of Unbound's account took the connection in its time ({})", held(*.0))]
    Untaken(Option<u32>),
    /// The kernel's sockets could not be asked.
    #[error("the kernel's sockets could not be asked whose the other end is")]
    Unasked(#[source] std::io::Error),
}

/// Who the kernel said last held the other end: an account by its uid, or
/// nobody it found.
fn held(holder: Option<u32>) -> String {
    holder.map_or_else(
        || "the kernel found no such end".to_owned(),
        |uid| format!("the kernel said last it is uid {uid}'s"),
    )
}

/// Who asks the kernel whose a socket is.
pub trait Asker {
    /// The account holding the socket whose local address is `local` and
    /// whose remote one is `remote`, as the kernel says it: none where it
    /// holds no such socket.
    ///
    /// # Errors
    ///
    /// Where the kernel cannot be asked.
    fn holder(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Option<u32>, std::io::Error>;
}

/// That the other end of the connection from `ours` to `theirs` is held by
/// `unbound`, Unbound's account, asked of `asker` and asked again after
/// each `waited` -- told how long to wait, answering whether there is time
/// left to ask again: how many questions it took.
///
/// # Errors
///
/// [`Unproven`]: no end of Unbound's by the time `waited` says is up --
/// another account's, root's or none; a kernel that cannot be asked.
pub fn unbound_s(
    asker: &mut dyn Asker,
    (ours, theirs): (SocketAddr, SocketAddr),
    unbound: u32,
    waited: &mut dyn FnMut(Duration) -> bool,
) -> Result<u32, Unproven> {
    let mut questions = 0_u32;
    let mut wait = ASKED_AGAIN_AFTER;
    loop {
        questions = questions.saturating_add(1);
        let holder = asker.holder(theirs, ours).map_err(Unproven::Unasked)?;
        // Root's is what the kernel says of an end nobody accepted.
        if holder.is_some_and(|holder| holder == unbound && holder != 0) {
            return Ok(questions);
        }
        if !waited(wait) {
            return Err(Unproven::Untaken(holder));
        }
        wait = wait.saturating_mul(2).min(ASKED_AT_LEAST_EVERY);
    }
}

/// The kernel's sockets' diagnostics, asked over a netlink socket of its
/// own.
#[derive(Debug)]
pub struct Kernel {
    socket: OwnedFd,
    requests: Requests,
}

/// The longest answer to one question: one socket's message and the
/// acknowledgement after it, far under a page.
const ANSWERED_IN: usize = 4096;

impl Kernel {
    /// A socket of `NETLINK_SOCK_DIAG`, bound.
    ///
    /// # Errors
    ///
    /// Where the kernel gives none.
    pub fn new() -> Result<Self, std::io::Error> {
        let socket = atomos_syscall::net::netlink::socket(SOCK_DIAG, Waiting::Blocks)?;
        atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0))?;
        Ok(Self {
            socket,
            requests: Requests::default(),
        })
    }
}

impl Asker for Kernel {
    fn holder(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Option<u32>, std::io::Error> {
        let request = self.requests.framed(
            Diagnostics::Socket(SockDiagMessage::InetRequest(
                atomos_netlink::diagnostics::exact(local, remote),
            )),
            NLM_F_ACK,
        );
        atomos_syscall::net::sendto(&self.socket, request.bytes(), &SocketAddrNetlink::new(0, 0))?;
        let mut answer: Answer = request.answer();
        let mut buffer = vec![0_u8; ANSWERED_IN];
        let mut found = None;
        loop {
            let (copied, whole) =
                atomos_syscall::net::recv(&self.socket, &mut buffer, RecvFlags::TRUNC)?;
            if whole > copied {
                return Err(std::io::Error::other(format!(
                    "a netlink datagram of {whole} bytes, longer than the {copied} it was read \
                     into"
                )));
            }
            let heard = answer.read(
                buffer.get(..copied).unwrap_or_default(),
                |message: Diagnostics| {
                    if let Diagnostics::Socket(SockDiagMessage::InetResponse(response)) = message {
                        let socket = inet(&response);
                        // The end itself, never a listener the kernel
                        // found in its place.
                        if socket.local == local && socket.remote == remote {
                            found = Some(socket.uid);
                        }
                    }
                },
            );
            match heard {
                Ok(Heard::Continues) => {}
                Ok(Heard::Acknowledged | Heard::Dumped) => return Ok(found),
                // No such socket: not there yet, or gone.
                Err(refused) if refused.errno() == Some(Errno::NOENT.raw_os_error()) => {
                    return Ok(None);
                }
                Err(refused) => return Err(refused.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! The question's loop held to its bounds (technique: state
    //! transitions of what the kernel says of an end, in turn -- none,
    //! root's, Unbound's, another's; boundary values of the time left),
    //! each with an asker of the test's own, and a wait that counts.

    use std::collections::VecDeque;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use super::{ASKED_AGAIN_AFTER, ASKED_AT_LEAST_EVERY, Asker, Unproven, unbound_s};

    const UNBOUND: u32 = 101;

    /// An asker that says each of `said` in turn, the last one again.
    struct Said {
        said: VecDeque<Option<u32>>,
        asked: Vec<(SocketAddr, SocketAddr)>,
    }

    impl Said {
        fn of(said: &[Option<u32>]) -> Self {
            Self {
                said: said.iter().copied().collect(),
                asked: Vec::new(),
            }
        }
    }

    impl Asker for Said {
        fn holder(
            &mut self,
            local: SocketAddr,
            remote: SocketAddr,
        ) -> Result<Option<u32>, std::io::Error> {
            self.asked.push((local, remote));
            Ok(if self.said.len() > 1 {
                self.said.pop_front().flatten()
            } else {
                self.said.front().copied().flatten()
            })
        }
    }

    fn ends() -> (SocketAddr, SocketAddr) {
        (
            SocketAddr::from((Ipv4Addr::LOCALHOST, 40_000)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 8853)),
        )
    }

    fn proven(said: &[Option<u32>], left: usize) -> (Result<u32, Unproven>, Vec<Duration>, Said) {
        let mut asker = Said::of(said);
        let mut waited = Vec::new();
        let mut left = left;
        let outcome = unbound_s(&mut asker, ends(), UNBOUND, &mut |wait| {
            waited.push(wait);
            let more = left > 0;
            left = left.saturating_sub(1);
            more
        });
        (outcome, waited, asker)
    }

    #[test]
    fn unbound_s_end_at_the_first_question_is_taken_with_no_wait() {
        let (outcome, waited, asker) = proven(&[Some(UNBOUND)], 0);
        assert_eq!(outcome.expect("Unbound's"), 1);
        assert_eq!(waited, Vec::<Duration>::new());
        // Asked of the end itself: its local address Unbound's port, its
        // remote the front's own.
        let (ours, theirs) = ends();
        assert_eq!(asker.asked, [(theirs, ours)]);
    }

    #[test]
    fn unbound_slow_to_accept_is_asked_again_until_its_account_holds_the_end() {
        // Not found, then root's -- nobody accepted it yet -- then
        // Unbound's: taken at the third question, after two waits, the
        // second twice the first.
        let (outcome, waited, _) = proven(&[None, Some(0), Some(UNBOUND)], 5);
        assert_eq!(outcome.expect("Unbound's"), 3);
        assert_eq!(waited, [ASKED_AGAIN_AFTER, ASKED_AGAIN_AFTER * 2]);
    }

    #[test]
    fn root_s_end_is_never_taken_for_unbound_s_even_where_unbound_s_account_is_root() {
        // An end nobody accepted reads as root's: with no time left, none.
        let (outcome, waited, _) = proven(&[Some(0)], 0);
        assert!(
            matches!(outcome, Err(Unproven::Untaken(Some(0)))),
            "{outcome:?}"
        );
        assert_eq!(waited, [ASKED_AGAIN_AFTER]);
        let mut asker = Said::of(&[Some(0)]);
        let outcome = unbound_s(&mut asker, ends(), 0, &mut |_| false);
        assert!(
            matches!(outcome, Err(Unproven::Untaken(Some(0)))),
            "{outcome:?}"
        );
    }

    #[test]
    fn an_impostor_that_never_accepts_is_waited_for_until_the_time_is_up_and_sent_nothing() {
        // Root's at every question: the waits double up to their bound and
        // stay there, and the end is refused once the time is up.
        let (outcome, waited, asker) = proven(&[Some(0)], 9);
        assert!(
            matches!(outcome, Err(Unproven::Untaken(Some(0)))),
            "{outcome:?}"
        );
        assert_eq!(asker.asked.len(), 10);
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
        // Root's while it waits, then its own: asked again until the time
        // is up, never taken, and its account said.
        let (outcome, _, asker) = proven(&[Some(0), Some(0), Some(2000)], 4);
        assert!(
            matches!(outcome, Err(Unproven::Untaken(Some(2000)))),
            "{outcome:?}"
        );
        assert_eq!(asker.asked.len(), 5);
        // And an end the kernel finds no more is said as none.
        let (outcome, _, _) = proven(&[Some(0), None], 1);
        assert!(
            matches!(outcome, Err(Unproven::Untaken(None))),
            "{outcome:?}"
        );
    }

    #[test]
    fn a_kernel_that_cannot_be_asked_ends_the_question() {
        struct Refusing;
        impl Asker for Refusing {
            fn holder(
                &mut self,
                _: SocketAddr,
                _: SocketAddr,
            ) -> Result<Option<u32>, std::io::Error> {
                Err(std::io::Error::other("refused"))
            }
        }
        let outcome = unbound_s(&mut Refusing, ends(), UNBOUND, &mut |_| true);
        assert!(matches!(outcome, Err(Unproven::Unasked(_))), "{outcome:?}");
    }
}
