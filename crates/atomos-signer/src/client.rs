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

atomos_error::error! {
    /// Why no answer was read.
    #[derive(Debug)]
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

/// A key's holder that speaks this protocol at its socket -- the device
/// signer, the edge's key process -- as the forwarding key object asks it
/// (`atomos_cryptography::tls::forwarding::Holder`): each signature a
/// request of the key's TLS purpose, on a connection of its own.
#[derive(Debug, Clone)]
pub struct KeyHolder {
    /// The holder's socket.
    socket: std::path::PathBuf,
    /// The key, as the holder keeps it: the TPM's kept key, or the name the
    /// holder knows it by.
    kept: Vec<u8>,
}

impl KeyHolder {
    /// The holder at `socket`, asked to sign by the key it keeps as
    /// `kept`.
    #[must_use]
    pub fn new(socket: &Path, kept: Vec<u8>) -> Self {
        Self {
            socket: socket.to_owned(),
            kept,
        }
    }
}

impl atomos_cryptography::tls::forwarding::Holder for KeyHolder {
    fn name(&self) -> String {
        format!("the key's holder at {}", self.socket.display())
    }

    fn send(
        &self,
        signing: &atomos_cryptography::tls::forwarding::Signing,
    ) -> Result<std::os::fd::OwnedFd, atomos_cryptography::tls::forwarding::Unanswered> {
        use atomos_cryptography::tls::forwarding::{Signing, Unanswered};
        use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType, Waiting};
        let request = match signing {
            Signing::CertificateVerify { role, transcript } => Request::SignCertificateVerify {
                role: *role,
                kept: self.kept.clone(),
                transcript: *transcript,
            },
            Signing::ClientCertificateVerify12 {
                server,
                digest,
                messages,
            } => Request::SignCertificateVerify12 {
                kept: self.kept.clone(),
                server: server.clone(),
                digest: *digest,
                messages: messages.clone(),
            },
        };
        let record = request
            .encoded()
            .map_err(|why| Unanswered::Unread(why.to_string()))?;
        // Neither the connection nor the request waits: a holder whose
        // queue of connections or whose socket's buffer is full fails the
        // signature at once, as one that is gone does.
        let (family, kind) = (AddressFamily::UNIX, SocketType::SEQPACKET);
        let connected = atomos_syscall::net::socket_waiting(family, kind, None, Waiting::Returns)
            .and_then(|fd| {
                atomos_syscall::net::connect(&fd, &SocketAddrUnix::new(&self.socket)?)?;
                Ok(fd)
            })
            .map_err(|error| Unanswered::Unreached(error.into()))?;
        let mut connection = UnixStream::from(connected);
        std::io::Write::write_all(&mut connection, &record).map_err(Unanswered::Unreached)?;
        Ok(connection.into())
    }

    fn answer(
        &self,
        connection: std::os::fd::BorrowedFd<'_>,
        deadline: Option<std::time::Instant>,
    ) -> Result<Option<Vec<u8>>, atomos_cryptography::tls::forwarding::Unanswered> {
        use std::io::ErrorKind;

        use atomos_cryptography::tls::forwarding::{HOLDER_DEADLINE, Unanswered};
        let stream = connection
            .try_clone_to_owned()
            .map(UnixStream::from)
            .map_err(Unanswered::Unreached)?;
        // Looked for without waiting, or read within the deadline.
        let read = match deadline {
            None => stream
                .set_nonblocking(true)
                .and_then(|()| record_of(&mut &stream)),
            Some(deadline) => stream.set_nonblocking(false).and_then(|()| {
                let mut bounded = Uninterrupted::new(stream, HOLDER_DEADLINE);
                bounded.set_deadline(Some(deadline));
                record_of(&mut bounded)
            }),
        };
        let record = match read {
            Ok(record) => record,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Ok(None);
            }
            Err(error) => return Err(Unanswered::Unreached(error)),
        };
        if record.is_empty() {
            return Err(Unanswered::Unreached(ErrorKind::UnexpectedEof.into()));
        }
        // Every TLS operation's answer reads as a signature or a refusal,
        // or is unread, saying why.
        match Answer::read(&record, Operation::SignServerCertificateVerify) {
            Ok(Answer::Signed(signature)) => Ok(Some(signature)),
            Ok(Answer::Refused(why)) => Err(Unanswered::Refused(why)),
            unread => Err(Unanswered::Unread(
                unread.err().map_or_default(|why| why.to_string()),
            )),
        }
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

    /// The key's holder over this protocol: the forwarding key object of
    /// `atomos_cryptography::tls::forwarding` asking a holder of the test's
    /// own through [`KeyHolder`] -- standing in for the edge's key process,
    /// its key in this process, its check the one every holder makes
    /// ([`crate::tls::signed`]) --, and that holder asked on its socket
    /// directly, as any caller can.
    mod holder {
        use std::io::Write as _;
        use std::num::NonZeroUsize;
        use std::os::fd::AsFd as _;
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::path::Path;
        use std::process::Stdio;
        use std::sync::Arc;

        use atomos_cryptography::certificate::Certificate;
        use atomos_cryptography::policy::{Allowance, DeclaredException, Named};
        use atomos_cryptography::tls::forwarding::{
            ForwardingKey, HOLDER_DEADLINE, HOLDER_STACK, HeldKey, Holder, Role, SignatureDigest,
            Signing, TranscriptHash, Unanswered, Usage, certificate_verify_content,
            holder_stack_reached,
        };
        use atomos_cryptography::tls::nonblocking::{Acceptor, Step, Want};
        use atomos_cryptography::tls::{Exceptions, Server};
        use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType};
        use atomos_testkit::timeout::Timeout;

        use super::super::{KeyHolder, record_of};
        use super::answering;
        use crate::protocol::{Answer, LARGEST_MESSAGES, Operation, Purpose, Request, Unread};
        use crate::tls::signed;

        /// The name the test's holders keep their key by.
        const KEPT: &[u8] = b"edge";

        /// A listening `SOCK_SEQPACKET` socket at `path`, as a holder's.
        fn listening(path: &Path) -> UnixListener {
            let socket =
                atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None)
                    .expect("a socket");
            atomos_syscall::net::bind(&socket, &SocketAddrUnix::new(path).expect("an address"))
                .expect("bound");
            atomos_syscall::net::listen(&socket, 4).expect("listening");
            UnixListener::from(socket)
        }

        /// The next connection to `listener`, which the test's own client
        /// makes: waited for no longer than a program's start.
        #[expect(
            clippy::disallowed_methods,
            reason = "a test's own server accepts its own client (decision 0381)"
        )]
        fn accepted(listener: &UnixListener) -> UnixStream {
            assert!(
                atomos_testkit::peers::readable(listener, Timeout::Start),
                "nothing connected"
            );
            listener.accept().expect("a connection").0
        }

        /// What a holder read and answered: each request, or why its record
        /// is none.
        type Served = Vec<(Result<Request, Unread>, Answer)>;

        /// A holder of `key`, of `purpose`, at `path`: `connections`
        /// answered, each request checked by the one holder check toward
        /// `exceptions` and signed, or refused saying why.
        fn holding(
            path: &Path,
            purpose: Purpose,
            key: HeldKey,
            exceptions: Exceptions,
            connections: usize,
        ) -> std::thread::JoinHandle<Served> {
            let listener = listening(path);
            std::thread::spawn(move || {
                (0..connections)
                    .map(|_| {
                        let within = Timeout::Answer.duration();
                        let mut connection = atomos_cryptography::tls::Uninterrupted::new(
                            accepted(&listener),
                            within,
                        );
                        connection.set_deadline(Some(std::time::Instant::now() + within));
                        let read = Request::read(&record_of(&mut connection).expect("asked"));
                        let answer = match &read {
                            Err(why) => Answer::Refused(why.to_string()),
                            Ok(request) => {
                                match signed(purpose, request, key.curve_digest(), &exceptions) {
                                    Ok(made) => Answer::Signed(
                                        key.sign(made.digest, &made.content).expect("signed"),
                                    ),
                                    Err(why) => Answer::Refused(why.to_string()),
                                }
                            }
                        };
                        connection
                            .write_all(&answer.encoded().expect("encoded"))
                            .expect("answered");
                        (read, answer)
                    })
                    .collect()
            })
        }

        /// Whether `signature` is `public`'s ECDSA signature of `content`
        /// under `digest`, as OpenSSL's command verifies one.
        fn verified(
            at: &Path,
            public: &[u8],
            digest: SignatureDigest,
            content: &[u8],
            signature: &[u8],
        ) -> bool {
            for (name, bytes) in [
                ("public.der", public),
                ("content", content),
                ("signature", signature),
            ] {
                std::fs::write(at.join(name), bytes).expect("written");
            }
            let pem = atomos_testkit::run::command("openssl")
                .args(["pkey", "-pubin", "-inform", "DER", "-in", "public.der"])
                .args(["-out", "public.pem"])
                .current_dir(at)
                .output()
                .expect("openssl runs");
            assert!(
                pem.status.success(),
                "{}",
                String::from_utf8_lossy(&pem.stderr)
            );
            atomos_testkit::run::command("openssl")
                .args([
                    "dgst",
                    match digest {
                        SignatureDigest::Sha256 => "-sha256",
                        SignatureDigest::Sha384 => "-sha384",
                    },
                ])
                .args([
                    "-verify",
                    "public.pem",
                    "-signature",
                    "signature",
                    "content",
                ])
                .current_dir(at)
                .output()
                .expect("openssl runs")
                .status
                .success()
        }

        /// Whether one of `descriptors` -- a holder's connection and its
        /// alarm -- becomes readable within the test's bound: each waited on
        /// in turn for a slice, so that whichever is readable first is seen
        /// within a slice of it.
        fn one_readable(descriptors: &[std::os::fd::BorrowedFd<'_>]) -> bool {
            let deadline = std::time::Instant::now() + Timeout::Answer.duration();
            while std::time::Instant::now() < deadline {
                if descriptors.iter().any(|descriptor| {
                    atomos_testkit::peers::readable_within(descriptor, HOLDER_DEADLINE / 50)
                }) {
                    return true;
                }
            }
            false
        }

        /// What `holder` answers to `signing`.
        fn asked(holder: &KeyHolder, signing: &Signing) -> Result<Vec<u8>, Unanswered> {
            let deadline = std::time::Instant::now() + Timeout::Answer.duration();
            let connection = holder.send(signing)?;
            holder
                .answer(connection.as_fd(), Some(deadline))
                .map(|answer| answer.expect("answered within the test's bound"))
        }

        /// TLS 1.2's request toward `server` over `messages`, with SHA-256.
        fn twelve(server: &str, messages: Vec<u8>) -> Signing {
            Signing::ClientCertificateVerify12 {
                server: server.to_owned(),
                digest: SignatureDigest::Sha256,
                messages,
            }
        }

        /// Whether `holder` refused `signing`, saying `said`.
        fn refused_saying(holder: &KeyHolder, signing: &Signing, said: &str) -> bool {
            matches!(asked(holder, signing), Err(Unanswered::Refused(why)) if why.contains(said))
        }

        /// A client's TLS 1.2 handshake up to its `CertificateVerify` with
        /// the test's server for `server`: its `Certificate` carries that
        /// server's own, every other message four bytes.
        fn handshake(server: &str) -> Vec<u8> {
            /// `bytes` after their 24-bit length.
            fn lengthed(bytes: &[u8]) -> Vec<u8> {
                let length = u32::try_from(bytes.len()).expect("a length").to_be_bytes();
                [&length[1..], bytes].concat()
            }
            let stood = Server::self_certified(server).expect("a server");
            let certificate = Certificate::read_pem(stood.certificate().as_bytes())
                .expect("its certificate")
                .der()
                .expect("DER");
            let list = lengthed(&lengthed(&certificate));
            let short = |kind: u8| vec![kind, 0, 0, 4, kind, kind, kind, kind];
            [
                short(1),
                short(2),
                [&[11_u8][..], &lengthed(&list)].concat(),
                short(12),
                short(13),
                short(14),
                short(11),
                short(16),
            ]
            .concat()
        }

        /// Verifies: REQ-CRYPTO-286, REQ-CRYPTO-287, REQ-TPM-35. Technique:
        /// scenario. Oracle: OpenSSL's client (`openssl s_client`), which
        /// verifies the server's `CertificateVerify` its holder signed over
        /// this protocol's socket against the certificate. The signature's
        /// path, the deepest a forwarded key's job takes -- OpenSSL's
        /// handshake, the provider, the key object and this holder's
        /// connection, request and answer --, reaches less than half of
        /// its job's stack (decision 0261's amendment of 2026-12-31).
        #[test]
        fn a_server_s_handshake_is_signed_by_its_holder_and_openssl_s_client_verifies_it() {
            let directory = atomos_testkit::shallow::directory("tls").expect("a directory");
            let at = directory.path();
            let made = atomos_testkit::run::command("openssl")
                .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
                .args(["ec_paramgen_curve:P-384", "-nodes", "-days", "2"])
                .args([
                    "-subj",
                    "/CN=held.test",
                    "-addext",
                    "subjectAltName=DNS:held.test",
                ])
                .args(["-keyout", "held.key", "-out", "held.crt"])
                .current_dir(at)
                .output()
                .expect("openssl runs");
            assert!(
                made.status.success(),
                "{}",
                String::from_utf8_lossy(&made.stderr)
            );
            let pem = std::fs::read(at.join("held.key")).expect("the key");
            let key = HeldKey::read_pem(&pem.into()).expect("a held key");
            let public = key.public().expect("its public key");
            let socket = at.join("holder");
            let holder = holding(&socket, Purpose::TlsServer, key, Exceptions::none(), 1);
            let forwarding = ForwardingKey::new(
                &public,
                Usage::Tls13(Role::Server),
                Arc::new(KeyHolder::new(&socket, KEPT.to_vec())),
                NonZeroUsize::MIN,
            )
            .expect("a forwarding key");
            let certificate = std::fs::read(at.join("held.crt")).expect("the certificate");
            let acceptor =
                Acceptor::forwarding(&certificate, &forwarding, &[]).expect("an acceptor");
            let tls = at.join("tls");
            let listener = UnixListener::bind(&tls).expect("bound");
            let client = atomos_testkit::run::command("openssl")
                .args(["s_client", "-unix"])
                .arg(&tls)
                .args(["-CAfile", "held.crt", "-verify_return_error"])
                .args(["-verify_hostname", "held.test", "-servername", "held.test"])
                .args(["-tls1_3", "-brief"])
                .current_dir(at)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("openssl runs");
            let mut session = acceptor.session(accepted(&listener)).expect("a session");
            loop {
                match session.handshake().expect("served") {
                    Step::Done(()) => break,
                    Step::Wants(want) => {
                        assert_eq!(want, Want::Holder, "a blocking socket waits for nothing");
                        assert!(
                            one_readable(&session.holder_descriptors()),
                            "the holder's descriptors within the test's bound"
                        );
                    }
                }
            }
            let reached = holder_stack_reached().expect("measured between steps");
            assert!(
                reached > 0 && reached < HOLDER_STACK / 2,
                "{reached} bytes of the job's stack"
            );
            assert!(
                atomos_testkit::run::ended(&client, Timeout::Answer).expect("waited"),
                "openssl s_client did not end"
            );
            let said = client.wait_with_output().expect("its output");
            drop(session);
            let told = String::from_utf8_lossy(&said.stderr);
            assert!(said.status.success(), "{told}");
            assert!(told.contains("Protocol version: TLSv1.3"), "{told}");
            assert!(told.contains("Verification: OK"), "{told}");
            let served = holder.join().expect("the holder");
            assert!(
                matches!(
                    &served[..],
                    [(
                        Ok(Request::SignCertificateVerify {
                            role: Role::Server,
                            kept,
                            transcript: TranscriptHash::Sha384(_),
                        }),
                        Answer::Signed(_),
                    )] if kept == KEPT
                ),
                "{served:?}"
            );
        }

        /// Verifies: REQ-TPM-35, REQ-TPM-36. Technique: partition. Oracle:
        /// specification (RFC 8446 section 4.4.3; RFC 5246 section 7.4.8;
        /// Q-412) and OpenSSL's command, which verifies each signature. A
        /// key of `tls-server` and one of `eap-tls-client`, its server's
        /// exception declared, each asked on its holder's socket: what each
        /// signs is its own purpose's content -- the server's role's over a
        /// transcript hash of either suite's length, with its curve's
        /// digest; TLS 1.2's messages, with the digest asked --, and every
        /// other request is refused, naming why.
        #[test]
        fn a_holder_signs_its_own_purpose_s_content_alone_and_refuses_the_rest_naming_why() {
            let directory = atomos_testkit::shallow::directory("tls").expect("a directory");
            let at = directory.path();
            let server_key = HeldKey::generate(false).expect("a key");
            let server_public = server_key.public().expect("its public key");
            let eap_key = HeldKey::generate(true).expect("a key");
            let eap_public = eap_key.public().expect("its public key");
            let (server_socket, eap_socket) = (at.join("server"), at.join("eap"));
            let serving = holding(
                &server_socket,
                Purpose::TlsServer,
                server_key,
                Exceptions::none(),
                4,
            );
            let eap = holding(
                &eap_socket,
                Purpose::EapTlsClient,
                eap_key,
                Exceptions::of(&[DeclaredException {
                    named: Named::Server("radius.example".to_owned()),
                    allows: Allowance::Tls12,
                }]),
                5,
            );
            let (to_server, to_eap) = (
                KeyHolder::new(&server_socket, KEPT.to_vec()),
                KeyHolder::new(&eap_socket, KEPT.to_vec()),
            );
            for transcript in [
                TranscriptHash::Sha384([7; 48]),
                TranscriptHash::Sha256([7; 32]),
            ] {
                let signing = Signing::CertificateVerify {
                    role: Role::Server,
                    transcript,
                };
                let signature = asked(&to_server, &signing).expect("signed");
                let content = certificate_verify_content(Role::Server, &transcript);
                assert!(verified(
                    at,
                    &server_public,
                    SignatureDigest::Sha384,
                    &content,
                    &signature
                ));
            }
            let messages = handshake("radius.example");
            let signature =
                asked(&to_eap, &twelve("radius.example", messages.clone())).expect("signed");
            assert!(verified(
                at,
                &eap_public,
                SignatureDigest::Sha256,
                &messages,
                &signature
            ));
            let client = Signing::CertificateVerify {
                role: Role::Client,
                transcript: TranscriptHash::Sha256([7; 32]),
            };
            let unframed = [handshake("radius.example"), vec![20, 0, 0, 0]].concat();
            for (holder, signing, said) in [
                (&to_server, &client, "its own purpose alone"),
                (
                    &to_server,
                    &twelve("radius.example", messages.clone()),
                    "its own purpose alone",
                ),
                (&to_eap, &client, "its own purpose alone"),
                (
                    &to_eap,
                    &twelve("other.example", handshake("other.example")),
                    "`server: other.example` with `allows: tls_1_2` (Q-412)",
                ),
                (
                    &to_eap,
                    &twelve("radius.example", handshake("other.example")),
                    "an exception holds for the server the handshake shows alone",
                ),
                (
                    &to_eap,
                    &twelve("radius.example", unframed),
                    "a message after the ClientKeyExchange",
                ),
            ] {
                assert!(refused_saying(holder, signing, said), "{said}");
            }
            let served = serving.join().expect("the holder");
            assert_eq!(served.len(), 4);
            assert!(
                served.iter().all(|(read, _)| matches!(
                    read,
                    Ok(Request::SignCertificateVerify { kept, .. }
                        | Request::SignCertificateVerify12 { kept, .. }) if kept == KEPT
                )),
                "{served:?}"
            );
            assert_eq!(eap.join().expect("the holder").len(), 5);
        }

        /// Verifies: REQ-TPM-35. Technique: partition. Oracle: specification
        /// (RFC 8446 section 4.4.1). Records no request is, written to a
        /// holder's socket as any caller can -- a transcript hash of another
        /// length than its algorithm's, an operation of no purpose's -- are
        /// refused, naming why.
        #[test]
        fn a_record_that_is_no_request_is_refused_by_the_holder_naming_why() {
            let directory = atomos_testkit::shallow::directory("tls").expect("a directory");
            let server_socket = directory.path().join("server");
            let key = HeldKey::generate(false).expect("a key");
            let serving = holding(
                &server_socket,
                Purpose::TlsServer,
                key,
                Exceptions::none(),
                2,
            );
            let mut long = vec![1, 7, 1, 0, 1, 9, 1, 0, 32];
            long.extend([7; 32]);
            for (record, said) in [
                (long, "RFC 8446 section 4.4.1"),
                (vec![1, 7, 2], "the purpose 7 and the operation 2"),
            ] {
                let connected =
                    atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None)
                        .expect("a socket");
                let address = SocketAddrUnix::new(&server_socket).expect("an address");
                atomos_syscall::net::connect(&connected, &address).expect("connected");
                let mut connection = UnixStream::from(connected);
                connection.write_all(&record).expect("sent");
                let answer = Answer::read(
                    &record_of(&mut connection).expect("answered"),
                    Operation::SignServerCertificateVerify,
                );
                assert!(
                    matches!(&answer, Ok(Answer::Refused(why)) if why.contains(said)),
                    "{said}"
                );
            }
            assert_eq!(serving.join().expect("the holder").len(), 2);
        }

        /// Verifies: REQ-CRYPTO-288. Technique: fault-injection. Oracle:
        /// specification. A holder that is not there, one that closes
        /// without an answer, one that refuses, one whose answer is no
        /// record and one silent at the deadline are each said as such; a
        /// request too large for a record is never sent.
        #[test]
        fn a_holder_gone_closing_refusing_or_garbled_is_said_as_such() {
            let directory = atomos_testkit::shallow::directory("tls").expect("a directory");
            let at = directory.path();
            let signing = Signing::CertificateVerify {
                role: Role::Server,
                transcript: TranscriptHash::Sha256([1; 32]),
            };
            let gone = KeyHolder::new(&at.join("gone"), KEPT.to_vec());
            assert_eq!(
                gone.name(),
                format!("the key's holder at {}", at.join("gone").display())
            );
            assert!(matches!(gone.send(&signing), Err(Unanswered::Unreached(_))));
            let refused = Answer::Refused("no key kept as edge".to_owned())
                .encoded()
                .expect("encoded");
            for (name, answer) in [
                ("closes", Vec::new()),
                ("refuses", refused),
                ("garbles", vec![9, 9]),
            ] {
                let path = at.join(name);
                let holder = answering(&path, answer);
                let key = KeyHolder::new(&path, KEPT.to_vec());
                let answered = asked(&key, &signing);
                assert_eq!(
                    Request::read(&holder.join().expect("served")),
                    Ok(Request::SignCertificateVerify {
                        role: Role::Server,
                        kept: KEPT.to_vec(),
                        transcript: TranscriptHash::Sha256([1; 32]),
                    })
                );
                let as_said = match name {
                    "closes" => matches!(
                        &answered,
                        Err(Unanswered::Unreached(cause)) if cause.kind() == std::io::ErrorKind::UnexpectedEof
                    ),
                    "refuses" => matches!(
                        &answered,
                        Err(Unanswered::Refused(why)) if why == "no key kept as edge"
                    ),
                    _ => matches!(
                        &answered,
                        Err(Unanswered::Unread(why)) if why.contains("version 9")
                    ),
                };
                assert!(as_said, "{name}");
            }
            // A holder silent, looked at and at the deadline: its connection
            // open, nothing on it; and a connection that fails to be read.
            let (connection, _silent) = UnixStream::pair().expect("a pair");
            assert!(matches!(gone.answer(connection.as_fd(), None), Ok(None)));
            let now = std::time::Instant::now();
            assert!(matches!(
                gone.answer(connection.as_fd(), Some(now)),
                Ok(None)
            ));
            let (_reader, writer) = std::io::pipe().expect("a pipe");
            assert!(matches!(
                gone.answer(writer.as_fd(), None),
                Err(Unanswered::Unreached(_))
            ));
            let large = twelve("radius.example", vec![1; LARGEST_MESSAGES + 1]);
            assert!(matches!(
                gone.send(&large),
                Err(Unanswered::Unread(why)) if why.contains("more than the")
            ));
        }
    }
}
