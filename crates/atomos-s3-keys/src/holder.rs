// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The holder's side: the reader's end of the socket pair waited for on
//! the holder's loop, each record it brings read as a claim, judged by the
//! holder's signer -- the one that holds keys -- and answered with its
//! verdict; a record that is no claim, or one no verdict could be had on,
//! answered as refused, saying why. The holder reads nothing else: it
//! holds no socket of the network.
//!
//! **What the reader can do to it.** The reader is the process that reads
//! what strangers send, and is not trusted: it can ask any claim, whose
//! answer says whether a signature holds and nothing of a key; it can send
//! what is no claim, which is refused by name; and it can stop reading its
//! answers, after which, once its socket's queue is full, the holder's
//! answer finds no room and the holder ends with [`Error::Answered`] -- a
//! reader asks one claim and waits for its answer ([`crate::Remote`]), so
//! one that does not is no reader of the seam's.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::rc::Rc;

use atomos_event_loop::{Generic, LoopHandle, PostAction, RegistrationToken, Stop};
use atomos_s3::signature::seam::Answer;
use atomos_s3::signature::{Claim, Signer};
use atomos_signer::client::record_of;
use atomos_syscall::net::{SendFlags, sendmsg};

/// Why the holder could not serve, or stopped.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The handed socket could not be made to wait for nothing.
    #[error("the reader's socket could not be set to answer at once")]
    Socket(#[source] std::io::Error),
    /// The loop would not wait for the handed socket.
    #[error("the holder's loop would not wait for the reader's socket")]
    Loop(#[source] atomos_event_loop::Error),
    /// A record could not be read.
    #[error("the reader's record could not be read")]
    Received(#[source] std::io::Error),
    /// An answer could not be sent: the reader is gone, or reads none.
    #[error("the answer could not be sent to the reader")]
    Answered(#[source] std::io::Error),
}

/// The holder serving `connection`, its end of a connected
/// `SOCK_SEQPACKET` pair, on the loop of `handle`: each claim judged by
/// `signer` and answered, until the reader closes its end, when `stop`
/// ends the loop's run -- the holder has no one else to answer.
///
/// # Errors
///
/// [`Error::Socket`] and [`Error::Loop`] where the socket cannot be waited
/// for; once it is, a failure to read or to answer ends the loop's run
/// with [`Error::Received`] or [`Error::Answered`] as its source's error.
pub fn hold<Data: 'static, S: Signer + 'static>(
    handle: &LoopHandle<Data>,
    connection: OwnedFd,
    signer: S,
    stop: Stop,
) -> Result<RegistrationToken, Error> {
    let stream = Rc::new(UnixStream::from(connection));
    stream.set_nonblocking(true).map_err(Error::Socket)?;
    let reader = Rc::clone(&stream);
    handle
        .insert_source(Generic::<_, Error>::new(stream), move |_, _: &mut Data| {
            served(&reader, &signer, &stop)
        })
        .map_err(Error::Loop)
}

/// The record `stream` brings, where it brings one, answered: nothing, and
/// the loop asked to end, where the reader closed its end.
fn served(stream: &UnixStream, signer: &impl Signer, stop: &Stop) -> Result<PostAction, Error> {
    let record = match record_of(&mut &*stream) {
        Ok(record) => record,
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
            return Ok(PostAction::Continue);
        }
        Err(error) => return Err(Error::Received(error)),
    };
    if record.is_empty() {
        // A record is never empty: the reader closed its end.
        stop.stop();
        return Ok(PostAction::Remove);
    }
    // One record, sent at once and never raising SIGPIPE: a reader that
    // is gone or reads nothing ends the holder.
    let answer = answered(signer, &record).encoded();
    sendmsg(
        stream,
        &answer,
        &[],
        SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
    )
    .map_err(|errno| Error::Answered(errno.into()))?;
    Ok(PostAction::Continue)
}

/// What the holder answers `record`: `signer`'s verdict on the claim it
/// asks, or a refusal saying why -- the record is no claim of the seam, or
/// no verdict could be had on it.
#[must_use]
pub fn answered(signer: &impl Signer, record: &[u8]) -> Answer {
    match Claim::read(record) {
        Ok(claim) => match signer.matches(&claim) {
            Ok(verdict) => Answer::Judged(verdict),
            Err(unjudged) => Answer::Refused(atomos_error::said(&unjudged)),
        },
        Err(unread) => Answer::Refused(atomos_error::said(&unread)),
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use atomos_event_loop::{EventLoop, PostAction};
    use atomos_s3::signature::seam::{Answer, Unread};
    use atomos_s3::signature::{
        AccessKeys, AmzDate, Claim, Credential, Signature, Signed, Signer, Unjudged, Verdict,
    };
    use atomos_secret::SecretString;
    use atomos_syscall::net::{AddressFamily, SocketType, socketpair};

    use super::{Error, answered, hold, served};
    use crate::Remote;

    /// An access key ID of no account: what is signed here never names it --
    /// a chunk's and a trailer's strings to sign carry the scope alone, and a
    /// request's claim its canonical digest -- so AWS's examples hold under it.
    const ACCESS_KEY: &str = "AKIDEXAMPLE";

    /// The examples' one key, as the holder holds it.
    fn example() -> AccessKeys {
        AccessKeys::new([(
            ACCESS_KEY.to_owned(),
            SecretString::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
        )])
        .expect("the examples' key")
    }

    /// A claim of `access_key` over what the S3 API reference's "Example:
    /// GET Object" signs, carrying `signature`.
    fn get_object(access_key: &str, signature: &str) -> Claim {
        Claim {
            credential: Credential::read(&format!(
                "{access_key}/20130524/us-east-1/s3/aws4_request"
            ))
            .expect("a credential"),
            date: AmzDate::read(b"20130524T000000Z").expect("a date"),
            over: Signed::Request {
                canonical: atomos_hexadecimal::decode(CANONICAL).expect("a digest"),
            },
            signature: Signature::read(signature.as_bytes()).expect("a signature"),
        }
    }

    /// The SHA-256 of the example's canonical request, as its string to
    /// sign writes it.
    const CANONICAL: &[u8] = b"7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972";

    /// The signature AWS documents for the example.
    const DOCUMENTED: &str = "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";

    /// A signature that is not the example's.
    const OTHER: &str = "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb40";

    /// A signer that gives no verdict.
    struct Gone;

    impl Signer for Gone {
        fn matches(&self, _: &Claim) -> Result<Verdict, Unjudged> {
            Err(Unjudged::Refused("the key could not be read".to_owned()))
        }
    }

    /// A connected `SOCK_SEQPACKET` pair: the reader's end, the holder's.
    fn pair() -> (OwnedFd, OwnedFd) {
        socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a pair")
    }

    /// The holder of the examples' key serving `connection` on a loop of
    /// its own, in a thread of its own: how its run ended.
    fn holding(
        connection: OwnedFd,
    ) -> std::thread::JoinHandle<Result<(), atomos_event_loop::Error>> {
        std::thread::spawn(move || {
            let mut event_loop = EventLoop::<()>::new().expect("a loop");
            hold(
                &event_loop.handle(),
                connection,
                example(),
                event_loop.stop(),
            )
            .expect("held");
            event_loop.run(&mut (), |()| None)
        })
    }

    /// The holder's own error a run ended with, where it ended with one.
    fn holder_s(ended: &Result<(), atomos_event_loop::Error>) -> Option<&Error> {
        match ended {
            Err(atomos_event_loop::Error::Source(source)) => source.downcast_ref::<Error>(),
            _ => None,
        }
    }

    #[test]
    fn a_wake_with_no_record_waiting_is_passed_over() {
        // Boundary: the loop woke the holder, but no record is there to
        // read -- another took it, or the wake was spurious. Nothing is
        // answered, and the holder waits on.
        let (reader, holder) = pair();
        let stream = std::os::unix::net::UnixStream::from(holder);
        stream
            .set_nonblocking(true)
            .expect("set to wait for nothing");
        let event_loop = EventLoop::<()>::new().expect("a loop");
        assert!(matches!(
            served(&stream, &example(), &event_loop.stop()),
            Ok(PostAction::Continue)
        ));
        drop(reader);
    }

    #[test]
    fn a_record_is_answered_with_the_signer_s_verdict_or_refused_saying_why() {
        // Partition: a claim that holds, one that differs, one of a key
        // not held, a record of no operation of the seam's -- among them
        // any other kind of request -- and a claim no verdict was had on.
        let keys = example();
        for (claim, verdict) in [
            (get_object(ACCESS_KEY, DOCUMENTED), Verdict::Holds),
            (get_object(ACCESS_KEY, OTHER), Verdict::Differs),
            (
                get_object("AKIDOTHER", DOCUMENTED),
                Verdict::UnknownAccessKey,
            ),
        ] {
            assert_eq!(answered(&keys, &claim.encoded()), Answer::Judged(verdict));
        }
        let mut other_kind = get_object(ACCESS_KEY, DOCUMENTED).encoded();
        for operation in [0, 3, 0xff] {
            other_kind[1] = operation;
            assert_eq!(
                answered(&keys, &other_kind),
                Answer::Refused(atomos_error::said(&Unread::Operation(operation)))
            );
        }
        assert_eq!(
            answered(&Gone, &get_object(ACCESS_KEY, DOCUMENTED).encoded()),
            Answer::Refused(
                "the key's holder refused the claim: the key could not be read".to_owned()
            )
        );
    }

    #[test]
    fn the_reader_s_claims_are_judged_across_the_pair_until_it_closes_its_end() {
        // Scenario: the reader's signer over its end, the holder on its
        // loop over the other -- every verdict as the key's own, a
        // refusal carried back as the holder said it, and the holder's
        // run ended by the reader's close.
        let (reader, holder) = pair();
        let serving = holding(holder);
        let remote = Remote::new(reader);
        assert_eq!(
            remote
                .matches(&get_object(ACCESS_KEY, DOCUMENTED))
                .expect("judged"),
            Verdict::Holds
        );
        assert_eq!(
            remote
                .matches(&get_object(ACCESS_KEY, OTHER))
                .expect("judged"),
            Verdict::Differs
        );
        assert_eq!(
            remote
                .matches(&get_object("AKIDOTHER", DOCUMENTED))
                .expect("judged"),
            Verdict::UnknownAccessKey
        );
        drop(remote);
        assert!(serving.join().expect("ended").is_ok());
    }

    #[test]
    fn a_holder_that_refuses_or_is_gone_gives_the_reader_no_verdict() {
        // Partition: the holder's refusal, carried back as said; an answer
        // that is no record of the seam; the holder gone, said as the
        // pair's end, where the claim cannot be sent.
        let (reader, holder) = pair();
        let answering = std::thread::spawn(move || {
            let mut connection = std::os::unix::net::UnixStream::from(holder);
            let asked = atomos_signer::client::record_of(&mut connection).expect("asked");
            let refused = answered(&Gone, &asked).encoded();
            std::io::Write::write_all(&mut connection, &refused).expect("answered");
            atomos_signer::client::record_of(&mut connection).expect("asked");
            std::io::Write::write_all(&mut connection, &[1, 9]).expect("answered");
        });
        let remote = Remote::new(reader);
        let claim = get_object(ACCESS_KEY, DOCUMENTED);
        assert!(matches!(
            remote.matches(&claim),
            Err(Unjudged::Refused(why)) if why == "the key's holder refused the claim: the key could not be read"
        ));
        assert!(matches!(
            remote.matches(&claim),
            Err(Unjudged::Unread(Unread::Verdict(9)))
        ));
        answering.join().expect("answered");
        assert!(matches!(
            remote.matches(&claim),
            Err(Unjudged::Unasked(gone)) if gone.kind() == std::io::ErrorKind::BrokenPipe
        ));
    }

    #[test]
    fn a_holder_that_cannot_read_or_answer_ends_its_run_saying_why() {
        // Fault injection: a reader gone before its answer could be sent;
        // a descriptor no record can be read from; one the loop will not
        // wait for.
        let (reader, holder) = pair();
        let claim = get_object(ACCESS_KEY, DOCUMENTED).encoded();
        atomos_syscall::net::send(&reader, &claim).expect("asked");
        drop(reader);
        let ended = holding(holder).join().expect("ended");
        assert!(
            matches!(holder_s(&ended), Some(Error::Answered(gone)) if gone.kind() == std::io::ErrorKind::BrokenPipe),
            "{}",
            ended
                .as_ref()
                .err()
                .map_or_default(|error| atomos_error::said(error))
        );
        let (read, written) = std::io::pipe().expect("a pipe");
        drop(read);
        let ended = holding(OwnedFd::from(written)).join().expect("ended");
        assert!(
            matches!(holder_s(&ended), Some(Error::Received(_))),
            "{}",
            ended
                .as_ref()
                .err()
                .map_or_default(|error| atomos_error::said(error))
        );
        let directory = atomos_testkit::shallow::directory("holder").expect("a directory");
        let folder = std::fs::File::open(directory.path()).expect("a folder");
        let event_loop = EventLoop::<()>::new().expect("a loop");
        let refused = hold(
            &event_loop.handle(),
            OwnedFd::from(folder),
            example(),
            event_loop.stop(),
        )
        .expect_err("refused");
        assert!(
            matches!(refused, Error::Loop(_)),
            "{}",
            atomos_error::said(&refused)
        );
        for (error, said) in [
            (
                Error::Socket(std::io::ErrorKind::InvalidInput.into()),
                "the reader's socket could not be set to answer at once",
            ),
            (
                Error::Received(std::io::ErrorKind::InvalidInput.into()),
                "the reader's record could not be read",
            ),
            (
                Error::Answered(std::io::ErrorKind::BrokenPipe.into()),
                "the answer could not be sent to the reader",
            ),
        ] {
            assert_eq!(error.to_string(), said);
        }
    }
}
