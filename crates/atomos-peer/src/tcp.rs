// SPDX-License-Identifier: Apache-2.0

//! Who holds the other end of one TCP connection of this machine's -- the
//! second way of the crate's one question, "who is at the other end"
//! (coretech-r66 E-2, the coordinator's ruling of 2026-12-29 23:0x).
//!
//! TCP has no `SO_PEERCRED`: a socket says nothing of whoever holds the
//! other end. Where both ends are of this machine, the kernel's sockets'
//! diagnostics (`sock_diag(7)`, `NETLINK_SOCK_DIAG`) say it of the other
//! end's own socket: asked by its exact four-tuple -- its local address
//! and port, the asker's remote ones, and its remote, the asker's local
//! ones -- the kernel answers with that one socket, its state, the account
//! whose file holds it, and that file's inode.
//!
//! **What it proves, and what not.** An [`EndHolder`] is the account that
//! holds the other end of this one connection, on this machine alone, as
//! the kernel said it when asked: no process, no pidfd, no session, no
//! group. It is no [`crate::Caller`] and no [`crate::User`] and cannot be
//! made one, and no [`crate::Rule`] takes it: a service that would admit a
//! TCP peer by an [`crate::admission`] rule has no way to.
//!
//! **What it refuses**, each by its own [`Unheld`]: ends that are not both
//! of this machine -- both on the loopback, or one and the same address
//! (an address of the machine's own, connected to itself); no socket of
//! those ends; more than one; one in another state than established; one
//! no file holds yet -- a connection in its listener's queue, accepted by
//! nobody, which the kernel says as root's (measured on Linux 6.12,
//! 2026-12-29, log `~/tcc/offload-logs/foldtrainr4-cli-measure-peer-uid.log`)
//! and which is no account's; and a kernel that could not be asked, or
//! whose answer could not be read.
//!
//! **When it is asked:** after the asker's own end is connected -- or
//! accepted -- and before the first byte of the connection is used.
//!
//! **The race with a port used again.** The four-tuple names one
//! connection for as long as the asker holds its own end open: the kernel
//! keeps no two sockets of one four-tuple in its table of connections
//! (`__inet_check_established` refuses the second; `inet_diag_find_one_icsk`
//! looks up the same table), and the asker's open end keeps its four-tuple
//! taken. So the answer is of the asker's own connection, or of none -- the
//! one way it could be of another is the asker's end reset and its port
//! taken again between the connection and the question, and then the
//! asker's first use of its end fails, before anything it sends reaches
//! anyone. A connection the other end closes between the question and its
//! use is the same: what the asker sends goes nowhere. The asker's one
//! duty is to ask while its end is open, which a caller holding the
//! stream does. Its tests hold each refusal to the answer that brings it;
//! the kernel itself is asked of both ends on the loopback, queued and
//! accepted, by atomos-resolver-tls's test of its own connections
//! (`the_kernel_says_nobody_s_of_an_end_nobody_accepted_and_the_acceptor_s_once_accepted`).

use std::net::SocketAddr;
use std::os::fd::OwnedFd;

use atomos_netlink::diagnostics::{
    Diagnostics, ESTABLISHED, Ends, InetRequest, InetSocket, Transport, inet, state_name,
};
use atomos_netlink::flags::ACKNOWLEDGE;
use atomos_netlink::{Answer, Heard, Requests};
use atomos_syscall::net::netlink::{SOCK_DIAG, SocketAddrNetlink};
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall_process::Errno;

/// The account that holds the other end of one TCP connection of this
/// machine's, as the kernel said it: proven of that connection alone, and
/// of nothing a Unix socket's peer is proven of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndHolder {
    account: u32,
}

impl EndHolder {
    /// The account's uid.
    #[must_use]
    pub const fn account(self) -> u32 {
        self.account
    }
}

atomos_error::error! {
    /// Why the other end of a connection is held by no account the kernel
    /// says.
    #[derive(Debug)]
    pub enum Unheld {
        /// The ends are not both of this machine: not both on the loopback,
        /// nor one address, or of two families.
        #[error("{local} and {remote} are not both of this machine")]
        Foreign {
            /// The other end's address.
            local: SocketAddr,
            /// The asker's.
            remote: SocketAddr,
        },
        /// The kernel holds no socket of these ends: not there yet, or gone.
        #[error("the kernel holds no socket of these ends")]
        Absent,
        /// The kernel said more than one socket of these ends.
        #[error("the kernel said {0} sockets of these ends, not one")]
        Several(usize),
        /// The socket is in another state than established.
        #[error("the socket of these ends is {0}, not ESTABLISHED")]
        Unestablished(&'static str),
        /// No file holds the socket: a connection its listener's process has
        /// not accepted yet.
        #[error("nobody has accepted the connection yet")]
        Unaccepted,
        /// The kernel could not be asked, or its answer could not be read.
        #[error("the kernel's sockets could not be asked whose the other end is")]
        Unread(#[source] std::io::Error),
    }
}

/// Who answers for the kernel's sockets.
pub trait Sockets {
    /// Every socket the kernel answers a question of exactly `ends` with:
    /// none where it holds none.
    ///
    /// # Errors
    ///
    /// Where the kernel cannot be asked, or its answer cannot be read.
    fn of(&mut self, ends: Ends) -> Result<Vec<InetSocket>, std::io::Error>;
}

/// The account holding the other end of the connection whose other end's
/// address is `theirs` and whose own, the asker's, is `ours`, asked of
/// `sockets`.
///
/// # Errors
///
/// [`Unheld`], as the module says.
pub fn holder(
    sockets: &mut dyn Sockets,
    theirs: SocketAddr,
    ours: SocketAddr,
) -> Result<EndHolder, Unheld> {
    let foreign = || Unheld::Foreign {
        local: theirs,
        remote: ours,
    };
    let local = theirs.ip().is_loopback() && ours.ip().is_loopback();
    if !local && theirs.ip() != ours.ip() {
        return Err(foreign());
    }
    let ends = Ends::of(theirs, ours).ok_or_else(foreign)?;
    // The end itself, never a listener the kernel found in its place.
    let found: Vec<InetSocket> = sockets
        .of(ends)
        .map_err(Unheld::Unread)?
        .into_iter()
        .filter(|socket| socket.local == theirs && socket.remote == ours)
        .collect();
    let socket = match found.as_slice() {
        [] => return Err(Unheld::Absent),
        [socket] => socket,
        several => return Err(Unheld::Several(several.len())),
    };
    if socket.state != ESTABLISHED {
        return Err(Unheld::Unestablished(state_name(socket.state)));
    }
    if socket.inode == 0 {
        return Err(Unheld::Unaccepted);
    }
    Ok(EndHolder {
        account: socket.uid,
    })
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

impl Sockets for Kernel {
    fn of(&mut self, ends: Ends) -> Result<Vec<InetSocket>, std::io::Error> {
        // Framed without `NLM_F_DUMP`: the kernel answers with the one
        // socket of both ends (`inet_diag_find_one_icsk`), or refuses.
        let request = self.requests.framed(
            &Diagnostics::InetRequest(InetRequest {
                transport: Transport::Tcp,
                states: u32::MAX,
                ends,
            }),
            ACKNOWLEDGE,
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "asks the kernel's socket diagnostics, a netlink request, which account holds a connection's other end (ci/raw-datagram-senders.tsv)"
        )]
        atomos_syscall::net::sendto(&self.socket, request.bytes(), &SocketAddrNetlink::new(0, 0))?;
        let mut answer: Answer = request.answer();
        let mut buffer = vec![0_u8; ANSWERED_IN];
        let mut found = Vec::new();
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
                    if let Diagnostics::InetResponse(response) = message {
                        found.push(inet(&response));
                    }
                },
            );
            match heard {
                Ok(Heard::Continues) => {}
                Ok(Heard::Acknowledged | Heard::Dumped) => return Ok(found),
                // No such socket.
                Err(refused) if refused.errno() == Some(Errno::NOENT.raw_os_error()) => {
                    return Ok(Vec::new());
                }
                Err(refused) => return Err(refused.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! Each refusal held to the answer that brings it (technique: decision
    //! table over what the kernel says of the ends -- none, a listener in
    //! their place, one, two, another state, no file; ends of this machine
    //! or not), with sockets of the test's own.

    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use atomos_netlink::diagnostics::{ESTABLISHED, Ends, InetSocket, LISTEN};

    use super::{EndHolder, Sockets, Unheld, holder};

    /// Sockets that say `said`, whatever is asked.
    struct Said(Vec<InetSocket>);

    impl Sockets for Said {
        fn of(&mut self, _: Ends) -> Result<Vec<InetSocket>, std::io::Error> {
            Ok(self.0.clone())
        }
    }

    fn at(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    }

    fn socket(local: SocketAddr, remote: SocketAddr, state: u8, inode: u32) -> InetSocket {
        InetSocket {
            local,
            remote,
            state,
            device: 0,
            v6only: false,
            cgroup: None,
            uid: 101,
            inode,
        }
    }

    #[test]
    fn the_one_established_end_a_file_holds_is_its_account_s() {
        let (theirs, ours) = (at(8853), at(40_000));
        let mut said = Said(vec![socket(theirs, ours, ESTABLISHED, 7)]);
        let held = holder(&mut said, theirs, ours).expect("held");
        assert_eq!(held.account(), 101);
    }

    #[test]
    fn every_other_answer_is_refused_by_its_own_cause() {
        let (theirs, ours) = (at(8853), at(40_000));
        let listener = socket(
            theirs,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            LISTEN,
            7,
        );
        let one = socket(theirs, ours, ESTABLISHED, 7);
        for (said, refused) in [
            (vec![], "Absent"),
            (vec![listener], "Absent"),
            (vec![one.clone(), one], "Several(2)"),
            (
                vec![socket(theirs, ours, 8, 7)],
                "Unestablished(\"CLOSE_WAIT\")",
            ),
            (vec![socket(theirs, ours, ESTABLISHED, 0)], "Unaccepted"),
        ] {
            let outcome = holder(&mut Said(said.clone()), theirs, ours);
            assert_eq!(
                format!("{:?}", outcome.expect_err("refused")),
                refused,
                "{said:?}"
            );
        }
    }

    #[test]
    fn ends_not_both_of_this_machine_are_never_asked() {
        struct Unasked;
        impl Sockets for Unasked {
            fn of(&mut self, _: Ends) -> Result<Vec<InetSocket>, std::io::Error> {
                panic!("asked")
            }
        }
        let away = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 853));
        let six = SocketAddr::from((Ipv6Addr::LOCALHOST, 853));
        let own = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 40_000));
        for (theirs, ours) in [
            (away, at(40_000)),
            (at(853), own),
            (away, own),
            (six, at(1)),
        ] {
            assert!(
                matches!(
                    holder(&mut Unasked, theirs, ours),
                    Err(Unheld::Foreign { .. })
                ),
                "{theirs} {ours}"
            );
        }
        // One address of the machine's own, connected to itself, is of
        // this machine.
        let mut said = Said(vec![socket(away, away, ESTABLISHED, 7)]);
        assert_eq!(
            holder(&mut said, away, away).map(EndHolder::account).ok(),
            Some(101)
        );
    }

    #[test]
    fn a_kernel_that_cannot_be_asked_is_said_so() {
        struct Refusing;
        impl Sockets for Refusing {
            fn of(&mut self, _: Ends) -> Result<Vec<InetSocket>, std::io::Error> {
                Err(std::io::Error::other("refused"))
            }
        }
        assert!(matches!(
            holder(&mut Refusing, at(853), at(40_000)),
            Err(Unheld::Unread(_))
        ));
    }
}
