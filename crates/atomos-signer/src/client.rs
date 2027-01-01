// SPDX-License-Identifier: Apache-2.0

//! A caller's side: one request sent on a connection of its own, one record
//! on the signer's `SOCK_SEQPACKET` socket, and the one answer read, each
//! within a bound.

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;

use crate::protocol::{Answer, LARGEST, Operation, Request, Unread};

/// How long the signer has to answer, from the connection on: its start by
/// systemd for the socket, and the TPM's work, which its own attempts bound
/// -- a policy session a measurement broke started again up to 30 times.
/// At a slow start each such session took 0.28 s and the signer's start
/// 2.3 s (QEMU `signer::` on `ce31ffc8c9a`, 2027-01-01: ten sessions in
/// 2.85 s), so that 30 take some 8.5 s past a start; thirty seconds leave
/// room for that, and for one caller ahead, whose own waits the signer
/// bounds by its patience. A caller that gave up sooner would lose what
/// the TPM did for it.
pub const PATIENCE: Duration = Duration::from_secs(30);

/// Why no answer was read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The signer's socket could not be reached, or the connection failed.
    #[error("the signer could not be asked")]
    Unasked(#[from] std::io::Error),
    /// The signer ended the connection without an answer: no record came,
    /// which is no record cut short. The signer's journal says why.
    #[error("the signer ended the connection without an answer; its journal says why")]
    Unanswered,
    /// The request or the answer is no record of the protocol.
    #[error(transparent)]
    Unread(#[from] Unread),
}

/// `request` asked of the signer at `socket`, and its answer.
///
/// # Errors
///
/// [`Error::Unasked`] where nothing answers there or the connection fails,
/// or the answer takes longer than [`PATIENCE`]; [`Error::Unanswered`]
/// where the signer ended the connection with no answer;
/// [`Error::Unread`] where the answer is no record of the protocol.
pub fn ask(socket: &Path, request: &Request) -> Result<Answer, Error> {
    use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType};
    let record = request.encoded()?;
    let connected = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None)
        .and_then(|fd| {
            atomos_syscall::net::connect(&fd, &SocketAddrUnix::new(socket)?)?;
            Ok(fd)
        })
        .map_err(std::io::Error::from)?;
    let mut connection = Uninterrupted::new(UnixStream::from(connected), PATIENCE);
    connection.set_deadline(Some(std::time::Instant::now() + PATIENCE));
    answer_to(&mut connection, &record, request.operation())
}

/// `record` sent on `connection`, and the answer to `operation` read --
/// read also where the record could not be sent: the signer refuses a
/// caller admitted to nothing before it reads, and may have shut its
/// reading by then. Where no answer came -- the connection's end, which
/// no record of the protocol is, as each holds its version -- what the
/// kernel said of the sending, or that the signer gave none.
fn answer_to(
    connection: &mut (impl std::io::Read + std::io::Write),
    record: &[u8],
    operation: Operation,
) -> Result<Answer, Error> {
    let sent = connection.write_all(record);
    match (sent, record_of(connection)) {
        (Err(unsent), Ok(answer)) if answer.is_empty() => Err(unsent.into()),
        (Ok(()), Ok(answer)) if answer.is_empty() => Err(Error::Unanswered),
        (_, answer) => Ok(Answer::read(&answer?, operation)?),
    }
}

/// The one record `connection` brings next, of at most [`LARGEST`] bytes:
/// one larger is read as one byte longer, and refused as such.
///
/// # Errors
///
/// What the kernel said where it could not be read.
pub fn record_of(connection: &mut impl std::io::Read) -> Result<Vec<u8>, std::io::Error> {
    let mut record = vec![0u8; LARGEST + 1];
    let length = connection.read(&mut record)?;
    record.truncate(length);
    Ok(record)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType};

    use super::{Error, answer_to, ask, record_of};
    use crate::protocol::{Answer, Operation, Request, Unread};

    /// A signer at `path` that answers one connection with `answer`, and
    /// what it was asked.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn answering(path: &std::path::Path, answer: Vec<u8>) -> std::thread::JoinHandle<Vec<u8>> {
        let socket = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None)
            .expect("a socket");
        atomos_syscall::net::bind(&socket, &SocketAddrUnix::new(path).expect("an address"))
            .expect("bound");
        atomos_syscall::net::listen(&socket, 1).expect("listening");
        let listener = std::os::unix::net::UnixListener::from(socket);
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a caller");
            let within = atomos_testkit::timeout::Timeout::Answer.duration();
            let mut connection = atomos_cryptography::tls::Uninterrupted::new(stream, within);
            connection.set_deadline(Some(std::time::Instant::now() + within));
            let asked = record_of(&mut connection).expect("asked");
            connection.write_all(&answer).expect("answered");
            asked
        })
    }

    /// Verifies: REQ-TPM-7. Technique: scenario. Oracle: specification.
    #[test]
    fn a_request_is_one_record_and_its_answer_the_next() {
        let directory = atomos_testkit::shallow::directory("signer").expect("a directory");
        let path = directory.path().join("socket");
        let refused = Answer::Refused("not admitted".to_owned());
        let signer = answering(&path, refused.encoded().expect("encoded"));
        let request = Request::CheckJournalAnchor { kept: vec![1, 2] };
        assert_eq!(ask(&path, &request).expect("answered"), refused);
        assert_eq!(
            signer.join().expect("served"),
            request.encoded().expect("encoded")
        );
    }

    /// Verifies: REQ-TPM-7. Technique: fault-injection. Oracle: specification.
    #[test]
    fn an_answer_that_is_no_record_is_refused_as_unread_and_no_signer_as_unasked() {
        let directory = atomos_testkit::shallow::directory("signer").expect("a directory");
        let path = directory.path().join("socket");
        let signer = answering(&path, vec![9, 9]);
        assert!(matches!(
            ask(&path, &Request::CreateJournalAnchor),
            Err(Error::Unread(Unread::Version(9)))
        ));
        signer.join().expect("served");
        let nobody = directory.path().join("nobody");
        assert!(matches!(
            ask(&nobody, &Request::CreateJournalAnchor),
            Err(Error::Unasked(_))
        ));
    }

    /// Verifies: REQ-TPM-7, REQ-TPM-9. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_refusal_sent_before_the_request_is_read_and_a_gone_signer_said() {
        // The signer answered and shut its reading before the request went:
        // the sending fails, the refusal is read all the same.
        let refused = Answer::Refused("not admitted".to_owned());
        let (mut caller, signer) = std::os::unix::net::UnixStream::pair().expect("a pair");
        (&signer)
            .write_all(&refused.encoded().expect("encoded"))
            .expect("answered");
        signer
            .shutdown(std::net::Shutdown::Read)
            .expect("reading shut");
        let request = Request::CreateJournalAnchor.encoded().expect("encoded");
        assert_eq!(
            answer_to(&mut caller, &request, Operation::CreateJournalAnchor).expect("answered"),
            refused
        );
        // A signer gone without an answer: what the sending met.
        let (mut caller, signer) = std::os::unix::net::UnixStream::pair().expect("a pair");
        drop(signer);
        let unasked = answer_to(&mut caller, &request, Operation::CreateJournalAnchor);
        assert!(
            matches!(&unasked, Err(Error::Unasked(error)) if error.kind() == std::io::ErrorKind::BrokenPipe),
            "{unasked:?}"
        );
    }

    /// Verifies: REQ-TPM-37, REQ-TPM-7. Technique: fault-injection. Oracle:
    /// specification. A signer that took the request and ended the
    /// connection with no answer -- one whose answer was lost -- is said as
    /// such, pointing at its journal, and an answer cut short after its
    /// version as a record that ends before its fields do: the two apart.
    #[test]
    fn a_connection_ended_without_an_answer_is_told_apart_from_an_answer_cut_short() {
        let request = Request::CreateJournalAnchor.encoded().expect("encoded");
        let whole = Answer::Signed(vec![7; 8]).encoded().expect("encoded");
        for (given, said) in [
            (
                None,
                "the signer ended the connection without an answer; its journal says why",
            ),
            (
                Some(whole[..3].to_vec()),
                "a record that ends before its fields do",
            ),
        ] {
            let (caller, signer) = std::os::unix::net::UnixStream::pair().expect("a pair");
            let within = atomos_testkit::timeout::Timeout::Answer.duration();
            let signing = std::thread::spawn(move || {
                let mut signer = atomos_cryptography::tls::Uninterrupted::new(signer, within);
                let asked = record_of(&mut signer).expect("asked");
                if let Some(given) = given {
                    signer.write_all(&given).expect("answered");
                }
                asked
            });
            let mut caller = atomos_cryptography::tls::Uninterrupted::new(caller, within);
            let answered = answer_to(&mut caller, &request, Operation::CreateJournalAnchor);
            assert_eq!(signing.join().expect("served"), request);
            let told = answered.expect_err("no answer");
            assert_eq!(told.to_string(), said, "{told:?}");
        }
    }
}
