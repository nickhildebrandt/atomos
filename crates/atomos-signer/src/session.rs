// SPDX-License-Identifier: Apache-2.0

//! A build's way to its signer: one connection the two hold for the
//! build's whole length, a `SOCK_SEQPACKET` pair of sockets, on which the
//! build asks one request at a time and reads its answer before it asks the
//! next (roadmap M15.155, decision 0056 as amended 2026-12-30). The records
//! are the protocol's ([`crate::protocol`]), as on the device signer's
//! socket, which takes one request a connection: a build asks many, and
//! nothing but its signer is at the other end, so no connection of its own
//! is made for each.
//!
//! The build's side is a [`Session`]: its requests are asked in turn,
//! whichever of the build's threads asks, each answer read within
//! [`crate::client::PATIENCE`]. The signer's side is [`serve`]: every
//! request read and answered in turn until the build closes its end.
//!
//! A request may carry one descriptor beside its record (`SCM_RIGHTS`): what
//! it asks to be signed, a kernel module or a UKI, sealed in memory, which
//! the signer reads and hashes itself ([`Request::SignModule`],
//! [`Request::SignAuthenticode`], [`Request::SignPolicy`]).

use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, PoisonError};

use atomos_cryptography::tls::Uninterrupted;

use crate::client::{Error, PATIENCE, record_of};
use crate::protocol::{Answer, LARGEST, Request, Unread};

/// The build's end of its connection to its signer.
#[derive(Debug)]
pub struct Session {
    /// The connection, and whether a request on it went unanswered: an
    /// answer read after that one could be its, so none is asked again.
    connection: Mutex<(Uninterrupted<UnixStream>, bool)>,
}

impl Session {
    /// The build's end, `connection`: a connected `SOCK_SEQPACKET` socket,
    /// whose other end its signer holds.
    #[must_use]
    pub fn new(connection: OwnedFd) -> Self {
        Self {
            connection: Mutex::new((
                Uninterrupted::new(UnixStream::from(connection), PATIENCE),
                false,
            )),
        }
    }

    /// `request` asked, and its answer: a refusal is an answer, which the
    /// caller says.
    ///
    /// # Errors
    ///
    /// [`Error::Unasked`] where the signer is gone or does not answer
    /// within [`PATIENCE`] -- or did not, once, on this session: its answer
    /// to that request could come in place of the next one's, so nothing
    /// is asked again; [`Error::Unread`] where the request is no record or
    /// the answer none of `request`'s.
    pub fn ask(&self, request: &Request) -> Result<Answer, Error> {
        self.asked(request, None)
    }

    /// `request` asked with `handed` beside it -- the sealed file of the
    /// kernel module or the UKI whose signature it asks --, and its answer.
    ///
    /// # Errors
    ///
    /// As [`Self::ask`].
    pub fn ask_handing(&self, request: &Request, handed: BorrowedFd<'_>) -> Result<Answer, Error> {
        self.asked(request, Some(handed))
    }

    /// `request` asked, with `handed` beside it where there is one.
    fn asked(&self, request: &Request, handed: Option<BorrowedFd<'_>>) -> Result<Answer, Error> {
        let record = request.encoded()?;
        let mut held = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (connection, unanswered) = &mut *held;
        if *unanswered {
            return Err(Error::Unasked(std::io::ErrorKind::NotConnected.into()));
        }
        let exchanged = exchanged(connection, &record, handed);
        *unanswered = exchanged.is_err();
        Ok(Answer::read(&exchanged?, request.operation())?)
    }
}

/// `record` sent on `connection`, `handed` beside it where there is one,
/// and the record answered. A record goes whole or not at all.
fn exchanged(
    connection: &mut Uninterrupted<UnixStream>,
    record: &[u8],
    handed: Option<BorrowedFd<'_>>,
) -> Result<Vec<u8>, Error> {
    let handed: Vec<BorrowedFd<'_>> = handed.into_iter().collect();
    connection.sent(|socket| {
        atomos_syscall::net::sendmsg(
            &*socket,
            record,
            &handed,
            atomos_syscall::net::SendFlags::empty(),
        )
        .map_err(std::io::Error::from)
    })?;
    let answer = record_of(connection)?;
    if answer.is_empty() {
        // A record is never empty: the signer closed its end.
        return Err(Error::Unasked(std::io::ErrorKind::UnexpectedEof.into()));
    }
    Ok(answer)
}

/// Every request `connection` brings answered by `answer`, in turn, until
/// the build closes its end -- each with the descriptor handed beside it,
/// where one was: a record that is no request, or one with more than one
/// descriptor beside it, answered as refused, saying why, and the
/// connection kept.
///
/// # Errors
///
/// What the kernel said where a record could not be read or an answer
/// sent; an answer that is no record of the protocol, which `answer`
/// made.
pub fn serve(
    connection: OwnedFd,
    mut answer: impl FnMut(Request, Option<OwnedFd>) -> Answer,
) -> Result<(), Error> {
    // The build may take an hour between two requests: no bound but its
    // end.
    let mut connection = Uninterrupted::unbounded(UnixStream::from(connection));
    loop {
        let mut record = vec![0_u8; LARGEST + 1];
        let received = connection.received(|socket| {
            atomos_syscall::net::recvmsg(
                &*socket,
                &mut record,
                atomos_syscall::net::RecvFlags::empty(),
            )
            .map_err(std::io::Error::from)
        })?;
        record.truncate(received.length);
        if record.is_empty() {
            return Ok(());
        }
        let count = received.descriptors.len();
        let handed = (count > 1 || received.descriptors_cut)
            .then_some(Unread::Handed(count))
            .map_or(Ok(received.descriptors.into_iter().next()), Err);
        let answered = match (Request::read(&record), handed) {
            (Ok(request), Ok(handed)) => answer(request, handed),
            (Err(unread), _) | (_, Err(unread)) => Answer::Refused(atomos_error::said(&unread)),
        };
        std::io::Write::write_all(&mut connection, &answered.encoded()?)?;
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;

    use atomos_syscall::net::{AddressFamily, SocketType};

    use super::{Session, serve};
    use crate::client::Error;
    use crate::protocol::{Answer, Request, Unread};

    /// A pair of connected `SOCK_SEQPACKET` sockets, as a build hands its
    /// signer one.
    fn pair() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
        atomos_syscall::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None)
            .expect("a pair")
    }

    /// Verifies: REQ-BUILD-785. Technique: scenario. Oracle: specification.
    /// A build's requests are answered in turn on its one connection, a
    /// record that is no request is refused naming why and the next
    /// answered all the same, and the signer ends when the build closes its
    /// end.
    #[test]
    fn requests_are_answered_in_turn_until_the_build_closes_its_end() {
        let (build, signer) = pair();
        let serving = std::thread::spawn(move || {
            let mut asked = Vec::new();
            serve(signer, |request, handed| {
                asked.push((request.clone(), handed.is_some()));
                match request {
                    Request::SignModule { length } => Answer::Signed(length.to_be_bytes().to_vec()),
                    _ => Answer::Refused("not held".to_owned()),
                }
            })
            .expect("served");
            asked
        });
        let session = Session::new(build);
        let module = std::fs::File::open("/dev/null").expect("a file to hand");
        assert_eq!(
            session
                .ask_handing(&Request::SignModule { length: 4 }, module.as_fd())
                .expect("answered"),
            Answer::Signed(4_u64.to_be_bytes().to_vec())
        );
        assert_eq!(
            session.ask(&Request::DbCertificate).expect("answered"),
            Answer::Refused("not held".to_owned())
        );
        // A record of no request: refused, and the connection kept.
        let mut held = session.connection.lock().expect("held");
        held.0.write_all(&[1, 9, 9]).expect("sent");
        let refused = super::record_of(&mut held.0).expect("read");
        drop(held);
        assert_eq!(
            Answer::read(&refused, crate::protocol::Operation::SignModule),
            Ok(Answer::Refused(atomos_error::said(&Unread::Operation {
                purpose: 9,
                operation: 9
            })))
        );
        assert_eq!(
            session
                .ask(&Request::SignModule { length: 5 })
                .expect("answered"),
            Answer::Signed(5_u64.to_be_bytes().to_vec())
        );
        // Two descriptors beside one request: refused, nothing asked.
        let mut held = session.connection.lock().expect("held");
        let record = Request::SignModule { length: 6 }
            .encoded()
            .expect("encoded");
        atomos_syscall::net::sendmsg(
            held.0.get_ref(),
            &record,
            &[module.as_fd(), module.as_fd()],
            atomos_syscall::net::SendFlags::empty(),
        )
        .expect("sent");
        let refused = super::record_of(&mut held.0).expect("read");
        drop(held);
        assert_eq!(
            Answer::read(&refused, crate::protocol::Operation::SignModule),
            Ok(Answer::Refused(atomos_error::said(&Unread::Handed(2))))
        );
        drop(session);
        assert_eq!(
            serving.join().expect("ended"),
            [
                (Request::SignModule { length: 4 }, true),
                (Request::DbCertificate, false),
                (Request::SignModule { length: 5 }, false),
            ]
        );
    }

    /// Verifies: REQ-BUILD-785. Technique: fault-injection. Oracle:
    /// specification. A signer gone -- before the request, or before its
    /// answer -- is said as unasked, and an answer that is none of the
    /// request's as unread: never a signature.
    #[test]
    fn a_gone_signer_is_unasked_and_an_answer_of_another_kind_unread() {
        let (build, signer) = pair();
        drop(signer);
        let session = Session::new(build);
        assert!(matches!(
            session.ask(&Request::DbCertificate),
            Err(Error::Unasked(_))
        ));
        // Gone after reading the request, answering nothing.
        let (build, signer) = pair();
        let reading = std::thread::spawn(move || {
            let mut connection = std::os::unix::net::UnixStream::from(signer);
            super::record_of(&mut connection).expect("read")
        });
        let session = Session::new(build);
        assert!(matches!(
            session.ask(&Request::ModuleCertificate),
            Err(Error::Unasked(gone)) if gone.kind() == std::io::ErrorKind::UnexpectedEof
        ));
        // And nothing asked on it again: an answer after that could be the
        // one to the request before.
        assert!(matches!(
            session.ask(&Request::DbCertificate),
            Err(Error::Unasked(unasked)) if unasked.kind() == std::io::ErrorKind::NotConnected
        ));
        assert_eq!(
            reading.join().expect("read"),
            Request::ModuleCertificate.encoded().expect("encoded")
        );
        // An answer marked neither done nor refused.
        let (build, signer) = pair();
        let answering = std::thread::spawn(move || {
            let mut connection = std::os::unix::net::UnixStream::from(signer);
            super::record_of(&mut connection).expect("read");
            connection.write_all(&[1, 7]).expect("answered");
        });
        let session = Session::new(build);
        assert!(matches!(
            session.ask(&Request::PolicyPublic),
            Err(Error::Unread(Unread::Done(7)))
        ));
        answering.join().expect("answered");
    }
}
