// SPDX-License-Identifier: Apache-2.0

//! The forwarding key object over a holder of the test's own: the forms it
//! reads OpenSSL's input into and refuses, the handshakes of a server and
//! a client whose signature came from the holder, and a holder that is
//! gone, closes, refuses or stays silent.

use std::io::{ErrorKind, Read, Write};
use std::num::NonZeroUsize;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use atomos_openssl::forwarding::{Digest, Forward, Unsigned};
use atomos_openssl::pkey::{PKey, Private};
use atomos_openssl::sign::Signer;
use atomos_openssl::x509::X509;
use proptest::prelude::*;

use super::{
    Alarm, Forwarder, ForwardingKey, HOLDER_DEADLINE, HOLDER_STACK, HeldKey, Holder, Role,
    SignatureDigest, Signing, TranscriptHash, Unanswered, Unformed, Unmade, Usage,
    certificate_verify_content, client_handshake_framing, holder_stack_reached,
    read_certificate_verify, server_certificate,
};
use crate::tls::nonblocking::{Acceptor, Step, Want};
use crate::tls::tests::{certificates, directory};
use crate::tls::{Certified, Client, Server};

/// Whether one of `descriptors` -- a holder's connection and its alarm --
/// becomes readable within the test's bound: each waited on in turn for a
/// slice far below the holder's deadline, so that whichever is readable
/// first is seen within a slice of it.
fn one_readable(descriptors: &[BorrowedFd<'_>]) -> bool {
    let slice = HOLDER_DEADLINE / 50;
    let deadline = Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
    while Instant::now() < deadline {
        if descriptors
            .iter()
            .any(|descriptor| atomos_testkit::peers::readable_within(descriptor, slice))
        {
            return true;
        }
    }
    false
}

/// What the test's holder does when it is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    /// Signs with its key.
    Signs,
    /// Refuses the connection.
    Gone,
    /// Takes the request and closes without an answer.
    Closes,
    /// Takes the request and never answers.
    Silent,
    /// Refuses, saying why.
    Refuses,
}

/// A holder of the test's own: its key in this process, standing in for
/// one elsewhere, building what it signs from the typed request as every
/// holder does; each answer on a socket pair of its own.
struct Kept {
    key: PKey<Private>,
    behaviour: Behaviour,
    asked: Mutex<Vec<Signing>>,
    open: Mutex<Vec<UnixStream>>,
}

impl Kept {
    fn new(key: PKey<Private>, behaviour: Behaviour) -> Arc<Self> {
        Arc::new(Self {
            key,
            behaviour,
            asked: Mutex::new(Vec::new()),
            open: Mutex::new(Vec::new()),
        })
    }

    fn asked(&self) -> Vec<Signing> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The signature of what `signing` asks, as a holder makes it.
    fn signed(&self, signing: &Signing) -> Vec<u8> {
        let (digest, content) = match signing {
            Signing::CertificateVerify { role, transcript } => {
                let digest = if self.key.bits() == 384 {
                    SignatureDigest::Sha384
                } else {
                    SignatureDigest::Sha256
                };
                (digest, certificate_verify_content(*role, transcript))
            }
            Signing::ClientCertificateVerify12 {
                digest, messages, ..
            } => (*digest, messages.clone()),
        };
        Signer::new(digest.policy().message_digest(), &self.key)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(&content))
            .expect("signed")
    }
}

impl Holder for Kept {
    fn name(&self) -> String {
        "the test's holder".to_owned()
    }

    fn send(&self, signing: &Signing) -> Result<OwnedFd, Unanswered> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(signing.clone());
        if self.behaviour == Behaviour::Gone {
            return Err(Unanswered::Unreached(ErrorKind::ConnectionRefused.into()));
        }
        let (ours, mut theirs) = UnixStream::pair().map_err(Unanswered::Unreached)?;
        match self.behaviour {
            Behaviour::Signs => theirs
                .write_all(&self.signed(signing))
                .map_err(Unanswered::Unreached)?,
            Behaviour::Refuses => theirs
                .write_all(b"!no key of that use is held here")
                .map_err(Unanswered::Unreached)?,
            Behaviour::Silent => self
                .open
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(theirs),
            Behaviour::Closes | Behaviour::Gone => {}
        }
        Ok(OwnedFd::from(ours))
    }

    fn answer(
        &self,
        connection: BorrowedFd<'_>,
        deadline: Option<Instant>,
    ) -> Result<Option<Vec<u8>>, Unanswered> {
        let stream = connection
            .try_clone_to_owned()
            .map(UnixStream::from)
            .map_err(Unanswered::Unreached)?;
        // The answer is read whole by one read, as it was written by one
        // write: a read to the end would lose what it read where the end
        // is not there yet -- the other end held a moment longer by a
        // process another test forks.
        let mut answer = vec![0; 512];
        let read = match deadline {
            None => stream
                .set_nonblocking(true)
                .and_then(|()| (&stream).read(&mut answer)),
            Some(deadline) => {
                let mut bounded = crate::tls::Uninterrupted::new(stream, HOLDER_DEADLINE);
                bounded.set_deadline(Some(deadline));
                bounded.read(&mut answer)
            }
        };
        let length = match read {
            Ok(length) => length,
            Err(error) => {
                // Nothing yet, or nothing by the deadline, is no answer.
                let waited = matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut);
                return (!waited)
                    .then_some(Unanswered::Unreached(error))
                    .map_or(Ok(None), Err);
            }
        };
        answer.truncate(length);
        match answer.split_first() {
            None => Err(Unanswered::Unreached(ErrorKind::UnexpectedEof.into())),
            Some((b'!', why)) => Err(Unanswered::Refused(
                String::from_utf8_lossy(why).into_owned(),
            )),
            Some(_) => Ok(Some(answer)),
        }
    }
}

/// The test world's certificates in a directory of the test's own: the
/// root, and `forwarded.test`'s certificate and key, P-256.
struct World {
    _directory: tempfile::TempDir,
    root: Vec<u8>,
    certificate: Vec<u8>,
    key: PKey<Private>,
    key_pem: Vec<u8>,
}

impl World {
    fn new() -> Self {
        let directory = directory("forwarding");
        certificates(directory.path(), "forwarded.test");
        let read = |name: &str| std::fs::read(directory.path().join(name)).expect("read");
        let key_pem = read("server.key");
        let key = PKey::private_key_from_pem(&key_pem).expect("the key");
        Self {
            root: read("root.crt"),
            certificate: read("server.crt"),
            key,
            key_pem,
            _directory: directory,
        }
    }

    /// The certificate's public key, DER.
    fn public(&self) -> Vec<u8> {
        X509::from_pem(&self.certificate)
            .and_then(|certificate| certificate.public_key())
            .and_then(|public| public.public_key_to_der())
            .expect("the public key")
    }

    /// A forwarding key of the certificate's for `usage`, its holder
    /// behaving as `behaviour`.
    fn forwarding(&self, usage: Usage, behaviour: Behaviour) -> (ForwardingKey, Arc<Kept>) {
        let holder = Kept::new(self.key.clone(), behaviour);
        let key = ForwardingKey::new(
            &self.public(),
            usage,
            Arc::clone(&holder) as Arc<dyn Holder>,
            NonZeroUsize::MIN,
        )
        .expect("a forwarding key");
        (key, holder)
    }
}

/// A server of `acceptor` and a client trusting `root` shaking hands over a
/// socket pair, the server's steps waited for as a reactor waits: the
/// server's outcome and the client's.
fn shaken(acceptor: &Acceptor, root: &[u8]) -> (Result<(), String>, Result<(), String>) {
    let client = Client::trusting_only(
        root,
        crate::tls::revocation::Authority::Project,
        crate::tls::revocation::tests::unchecked(),
    )
    .expect("a client");
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let connecting = std::thread::spawn(move || {
        client
            .connect("forwarded.test", ours)
            .map(drop)
            .map_err(|error| atomos_error::said(&error))
    });
    let mut session = acceptor.session(theirs).expect("a session");
    let served = loop {
        match session.handshake() {
            Ok(Step::Done(())) => break Ok(()),
            Ok(Step::Wants(Want::Holder)) => {
                assert!(
                    one_readable(&session.holder_descriptors()),
                    "the holder's descriptors within the test's bound"
                );
            }
            Ok(Step::Wants(want)) => panic!("a blocking socket waits for nothing: {want:?}"),
            Err(error) => break Err(atomos_error::said(&error)),
        }
    };
    drop(session);
    (served, connecting.join().expect("the client"))
}

/// Verifies: REQ-CRYPTO-286, REQ-CRYPTO-287. Technique: scenario. Oracle:
/// specification (RFC 8446 section 4.4.3; decision 0261's amendment of
/// 2026-12-31: a signature reaches less than half of its job's stack) and
/// OpenSSL's client, which verifies the signature the holder made.
#[test]
fn a_server_s_handshake_is_signed_by_its_holder_asked_with_its_role_and_transcript_hash() {
    let world = World::new();
    let (key, holder) = world.forwarding(Usage::Tls13(Role::Server), Behaviour::Signs);
    let acceptor = Acceptor::forwarding(&world.certificate, &key, &[]).expect("an acceptor");
    assert_eq!(holder_stack_reached(), Some(0), "no job ran here yet");
    let (served, connected) = shaken(&acceptor, &world.root);
    let reached = holder_stack_reached().expect("measured between steps");
    assert!(
        reached > 0 && reached < HOLDER_STACK / 2,
        "{reached} bytes of the job's stack"
    );
    served.expect("served");
    connected.expect("the client verified the holder's signature");
    let asked = holder.asked();
    assert_eq!(asked.len(), 1);
    assert!(
        matches!(
            asked[0],
            Signing::CertificateVerify {
                role: Role::Server,
                transcript: TranscriptHash::Sha384(_)
            }
        ),
        "{asked:?}"
    );
}

/// Verifies: REQ-CRYPTO-286. Technique: scenario. Oracle: OpenSSL's
/// server, which verifies the client's signature against the root.
#[test]
fn a_client_presents_a_certificate_whose_signature_its_holder_makes() {
    let world = World::new();
    let (key, holder) = world.forwarding(Usage::Tls13(Role::Client), Behaviour::Signs);
    let certified = Certified::forwarding(&world.certificate, key).expect("certified");
    let server = Server::presenting_and_asking(
        &world.certificate,
        &world.key_pem,
        &world.root,
        crate::tls::revocation::tests::unchecked(),
    )
    .expect("a server that asks");
    let client = Client::trusting_only_presenting(
        &world.root,
        &certified,
        crate::tls::revocation::Authority::Project,
        crate::tls::revocation::tests::unchecked(),
    )
    .expect("a client");
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let accepting = std::thread::spawn(move || server.accept(theirs).map(drop));
    client
        .connect("forwarded.test", ours)
        .expect("the server took the client's certificate");
    accepting.join().expect("served").expect("accepted");
    assert!(
        matches!(
            holder.asked()[..],
            [Signing::CertificateVerify {
                role: Role::Client,
                ..
            }]
        ),
        "{:?}",
        holder.asked()
    );
}

/// Verifies: REQ-CRYPTO-286. Technique: partition. Oracle: specification.
/// A key of the server's role is no client's, and a certificate of
/// another key is refused.
#[test]
fn a_client_presents_only_a_client_s_key_of_its_own_certificate() {
    let world = World::new();
    let (server_key, _) = world.forwarding(Usage::Tls13(Role::Server), Behaviour::Signs);
    assert!(matches!(
        Certified::forwarding(&world.certificate, server_key),
        Err(crate::tls::Error::Mismatched)
    ));
    let other = World::new();
    let (other_key, _) = other.forwarding(Usage::Tls13(Role::Client), Behaviour::Signs);
    assert!(matches!(
        Certified::forwarding(&world.certificate, other_key),
        Err(crate::tls::Error::Mismatched)
    ));
}

/// Verifies: REQ-CRYPTO-286. Technique: partition. Oracle: specification.
/// A key of the client's role, or an EAP-TLS client's, is no server's: the
/// acceptor is refused when it is made, naming why, and the holder is never
/// asked -- though the certificate is the key's.
#[test]
fn a_server_accepts_only_with_a_server_s_key() {
    let world = World::new();
    for usage in [
        Usage::Tls13(Role::Client),
        Usage::EapTlsClient12 {
            server: "radius.test".to_owned(),
        },
    ] {
        let (key, holder) = world.forwarding(usage.clone(), Behaviour::Signs);
        let refused = Acceptor::forwarding(&world.certificate, &key, &[]).expect_err("refused");
        assert!(
            matches!(refused, crate::tls::nonblocking::Error::Unmade { .. }),
            "{usage:?}: {refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "OpenSSL's TLS: a forwarded key whose use is no TLS 1.3 server's",
            "{usage:?}"
        );
        assert_eq!(holder.asked(), Vec::<Signing>::new(), "{usage:?}");
    }
    let (key, _) = world.forwarding(Usage::Tls13(Role::Server), Behaviour::Signs);
    let chained = [world.certificate.clone(), world.root.clone()].concat();
    Acceptor::forwarding(&chained, &key, &[])
        .expect("a server's key is taken, the chain above its certificate with it");
}

/// Verifies: REQ-CRYPTO-288. Technique: fault-injection. Oracle:
/// specification. A holder that is gone, closes or refuses fails the
/// handshake at once, its error naming the holder; nothing is retried.
#[test]
fn a_holder_gone_closing_or_refusing_fails_the_handshake_at_once_naming_it() {
    let world = World::new();
    for (behaviour, said) in [
        (Behaviour::Gone, "the test's holder: could not be reached"),
        (Behaviour::Closes, "the test's holder: could not be reached"),
        (
            Behaviour::Refuses,
            "the test's holder: refused: no key of that use is held here",
        ),
    ] {
        let (key, holder) = world.forwarding(Usage::Tls13(Role::Server), behaviour);
        let acceptor = Acceptor::forwarding(&world.certificate, &key, &[]).expect("an acceptor");
        let started = Instant::now();
        let (served, connected) = shaken(&acceptor, &world.root);
        assert!(
            started.elapsed() < HOLDER_DEADLINE,
            "{behaviour:?}: at once"
        );
        let why = served.expect_err("refused");
        assert!(why.contains(said), "{behaviour:?}: {why}");
        assert!(connected.is_err());
        assert_eq!(
            holder.asked().len(),
            1,
            "{behaviour:?}: asked once, never again"
        );
    }
}

/// Verifies: REQ-CRYPTO-287. Technique: state-transition. Oracle:
/// specification. A step made again before the holder answered -- none of
/// its descriptors readable -- finds no answer and waits for the holder
/// again, without asking it twice.
#[test]
fn a_step_made_before_the_holder_answered_waits_for_it_again() {
    let world = World::new();
    let (key, holder) = world.forwarding(Usage::Tls13(Role::Server), Behaviour::Silent);
    let acceptor = Acceptor::forwarding(&world.certificate, &key, &[]).expect("an acceptor");
    let client = Client::trusting_only(
        &world.root,
        crate::tls::revocation::Authority::Project,
        crate::tls::revocation::tests::unchecked(),
    )
    .expect("a client");
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let connecting = std::thread::spawn(move || client.connect("forwarded.test", ours).map(drop));
    let mut session = acceptor.session(theirs).expect("a session");
    let first = session.handshake().expect("a step");
    let again = session.handshake().expect("a step");
    drop(session);
    assert!(matches!(first, Step::Wants(Want::Holder)), "{first:?}");
    assert!(matches!(again, Step::Wants(Want::Holder)), "{again:?}");
    assert_eq!(holder.asked().len(), 1, "asked once");
    assert!(connecting.join().expect("the client").is_err());
}

/// Verifies: REQ-CRYPTO-288. Technique: fault-injection, boundary.
/// Oracle: specification. A holder that never answers fails the handshake
/// at the deadline, not sooner and not much later -- the deadline's
/// breaker: without it, the handshake waits past the test's own bound.
#[test]
fn a_silent_holder_fails_the_handshake_at_its_deadline() {
    let world = World::new();
    let (key, _holder) = world.forwarding(Usage::Tls13(Role::Server), Behaviour::Silent);
    let acceptor = Acceptor::forwarding(&world.certificate, &key, &[]).expect("an acceptor");
    let started = Instant::now();
    let (served, _) = shaken(&acceptor, &world.root);
    let waited = started.elapsed();
    let why = served.expect_err("refused");
    assert!(
        why.contains("the test's holder: did not answer within 2 s"),
        "{why}"
    );
    assert!(waited >= HOLDER_DEADLINE, "{waited:?}");
    assert!(
        waited < HOLDER_DEADLINE + atomos_testkit::timeout::Timeout::Answer.duration(),
        "{waited:?}"
    );
    // Outside an asynchronous job -- a blocking client's handshake -- the
    // holder's own read is bounded by the deadline alike.
    let holder = Kept::new(world.key.clone(), Behaviour::Silent);
    let content = certificate_verify_content(Role::Server, &TranscriptHash::Sha256([7; 32]));
    let started = Instant::now();
    let Unsigned::Said { why } = forwarder(Usage::Tls13(Role::Server), holder, 1)
        .sign(Digest::Sha256, &content)
        .expect_err("refused");
    let waited = started.elapsed();
    assert!(
        why.contains("the test's holder: did not answer within 2 s"),
        "{why}"
    );
    assert!(waited >= HOLDER_DEADLINE, "{waited:?}");
}

/// Verifies: REQ-CRYPTO-287. Technique: scenario. Oracle: specification.
/// A session let go while its handshake waits for the holder ends the
/// wait at once: no wait is left behind for the deadline.
#[test]
fn a_session_let_go_while_its_holder_is_silent_ends_its_wait() {
    let world = World::new();
    let (key, _holder) = world.forwarding(Usage::Tls13(Role::Server), Behaviour::Silent);
    let acceptor = Acceptor::forwarding(&world.certificate, &key, &[]).expect("an acceptor");
    let client = Client::trusting_only(
        &world.root,
        crate::tls::revocation::Authority::Project,
        crate::tls::revocation::tests::unchecked(),
    )
    .expect("a client");
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let connecting =
        std::thread::spawn(move || client.connect("forwarded.test", ours).map(drop).is_err());
    let mut session = acceptor.session(theirs).expect("a session");
    let started = Instant::now();
    loop {
        match session.handshake().expect("no failure yet") {
            Step::Wants(Want::Holder) => break,
            Step::Wants(_) | Step::Done(()) => {}
        }
    }
    assert_eq!(
        session.holder_descriptors().len(),
        2,
        "the connection and the deadline"
    );
    drop(session);
    assert!(started.elapsed() < HOLDER_DEADLINE);
    assert!(
        connecting.join().expect("the client"),
        "the client is refused"
    );
}

/// Verifies: REQ-CRYPTO-288. Technique: boundary. Oracle: specification.
/// An alarm does not ring before its deadline, and rings once it passed;
/// one let go before its deadline has its other end let go at once, so
/// that no descriptor stays open for a signature that was answered.
#[test]
fn an_alarm_rings_once_its_deadline_passed_and_one_let_go_is_closed_at_once() {
    /// Whether `socket` became readable within the test's bound.
    fn readable(socket: &UnixStream) -> bool {
        atomos_testkit::peers::readable(socket, atomos_testkit::timeout::Timeout::Answer)
    }
    let alarm = Alarm::set(Instant::now() + HOLDER_DEADLINE * 100).expect("set");
    assert!(!alarm.rang(), "not before its deadline");
    let socket = alarm.socket.try_clone().expect("its socket");
    drop(alarm);
    assert!(readable(&socket), "its other end let go");
    assert_eq!((&socket).read(&mut [0]).expect("its end"), 0);

    let alarm = Alarm::set(Instant::now()).expect("set");
    assert!(readable(&alarm.socket), "rang");
    assert!(alarm.rang());
}

/// The forwarder of a key of `usage` over `holder`, P-256, at most `most`
/// at once.
fn forwarder(usage: Usage, holder: Arc<Kept>, most: usize) -> Forwarder {
    Forwarder {
        usage,
        holder,
        curve_digest: SignatureDigest::Sha256,
        in_flight: std::sync::atomic::AtomicUsize::new(0),
        most: NonZeroUsize::new(most).expect("at least one"),
    }
}

/// Verifies: REQ-CRYPTO-288. Technique: boundary. Oracle: specification.
/// Past the most signatures in flight, one more is refused before the
/// holder is asked, and the count is the same after.
#[test]
fn past_the_most_in_flight_a_signature_is_refused_before_the_holder_is_asked() {
    let world = World::new();
    let holder = Kept::new(world.key.clone(), Behaviour::Signs);
    let forwarder = forwarder(Usage::Tls13(Role::Server), Arc::clone(&holder), 2);
    let content = certificate_verify_content(Role::Server, &TranscriptHash::Sha256([7; 32]));
    forwarder
        .in_flight
        .store(2, std::sync::atomic::Ordering::SeqCst);
    let Unsigned::Said { why } = forwarder
        .sign(Digest::Sha256, &content)
        .expect_err("refused");
    assert!(
        why.contains("2 signatures of this key are in flight"),
        "{why}"
    );
    assert_eq!(holder.asked(), Vec::<Signing>::new());
    assert_eq!(
        forwarder
            .in_flight
            .load(std::sync::atomic::Ordering::SeqCst),
        2
    );
    forwarder
        .in_flight
        .store(1, std::sync::atomic::Ordering::SeqCst);
    forwarder
        .sign(Digest::Sha256, &content)
        .expect("one below the most");
    assert_eq!(
        forwarder
            .in_flight
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}

/// Verifies: REQ-TPM-35. Technique: partition. Oracle: specification (RFC
/// 8446 section 4.4.3). The key object refuses OpenSSL's input that is not
/// the form of its role, before the holder is asked: 63 or 65 spaces, the
/// other role's context string, no nought, a hash of no suite's length.
#[test]
fn the_key_object_refuses_an_input_that_is_not_its_role_s_certificate_verify() {
    let world = World::new();
    let holder = Kept::new(world.key.clone(), Behaviour::Signs);
    let forwarder = forwarder(Usage::Tls13(Role::Server), Arc::clone(&holder), 1);
    let formed = certificate_verify_content(Role::Server, &TranscriptHash::Sha256([1; 32]));
    let mut fewer = formed.clone();
    fewer.remove(0);
    let mut more = formed.clone();
    more.insert(0, 0x20);
    let client = certificate_verify_content(Role::Client, &TranscriptHash::Sha256([1; 32]));
    let mut unended = formed.clone();
    unended[64 + Role::Server.context().len()] = 1;
    let mut long = formed.clone();
    long.extend_from_slice(&[0; 8]);
    for content in [fewer, more, client, unended] {
        let Unsigned::Said { why } = forwarder
            .sign(Digest::Sha256, &content)
            .expect_err("refused");
        assert!(
            why.contains("no TLS 1.3 CertificateVerify of a server"),
            "{why}"
        );
    }
    let Unsigned::Said { why } = forwarder.sign(Digest::Sha256, &long).expect_err("refused");
    assert!(why.contains("a transcript hash of 40 bytes"), "{why}");
    assert_eq!(
        holder.asked(),
        Vec::<Signing>::new(),
        "the holder is never asked"
    );
}

/// Verifies: REQ-TPM-35. Technique: exhaustive. Oracle: specification
/// (RFC 8446 section 4.4.3; section 4.2.3's digests bound to the curve).
#[test]
fn a_tls_1_3_key_signs_with_its_curve_s_digest_and_an_eap_tls_key_with_either() {
    let world = World::new();
    let holder = Kept::new(world.key.clone(), Behaviour::Signs);
    let server = forwarder(Usage::Tls13(Role::Server), Arc::clone(&holder), 1);
    assert!(server.signs_with(Digest::Sha256));
    assert!(!server.signs_with(Digest::Sha384));
    let eap = forwarder(
        Usage::EapTlsClient12 {
            server: "radius.example".to_owned(),
        },
        holder,
        1,
    );
    assert!(eap.signs_with(Digest::Sha256) && eap.signs_with(Digest::Sha384));
    assert_eq!(Role::Server.context(), b"TLS 1.3, server CertificateVerify");
    assert_eq!(Role::Client.context(), b"TLS 1.3, client CertificateVerify");
}

/// Verifies: REQ-CRYPTO-286. Technique: partition. Oracle: specification
/// (RFC 8446 section 4.2.3) and OpenSSL's verifier. A key a holder keeps in
/// software is of P-256 or P-384, its digest its curve's, and signs what it
/// is handed, verified by its public key, which a forwarding key is made
/// of; one of another curve, and text that holds no key, are refused, as
/// is a forwarding key of bytes that are no public key.
#[test]
fn a_held_key_is_of_p_256_or_p_384_alone() {
    let world = World::new();
    let holder = Kept::new(world.key.clone(), Behaviour::Signs) as Arc<dyn Holder>;
    let server = || Usage::Tls13(Role::Server);
    for (small, digest) in [
        (true, SignatureDigest::Sha256),
        (false, SignatureDigest::Sha384),
    ] {
        let key = HeldKey::generate(small).expect("made");
        assert_eq!(key.curve_digest(), digest);
        let public = key.public().expect("its public key");
        assert!(format!("{key:?}").starts_with("HeldKey"));
        let signature = key.sign(digest, b"the content").expect("signed");
        let verifying = PKey::public_key_from_der(&public).expect("the public key");
        let verified =
            atomos_openssl::sign::Verifier::new(digest.policy().message_digest(), &verifying)
                .and_then(|mut verifier| verifier.verify_oneshot(&signature, b"the content"))
                .expect("verified");
        assert!(verified, "{digest:?}");
        let forwarding =
            ForwardingKey::new(&public, server(), Arc::clone(&holder), NonZeroUsize::MIN)
                .expect("a forwarding key of it");
        assert!(format!("{forwarding:?}").starts_with("ForwardingKey"));
    }
    let read = HeldKey::read_pem(&atomos_secret::Bytes::from(world.key_pem.clone()))
        .expect("the world's key read");
    assert_eq!(read.public().expect("its public key"), world.public());
    assert!(matches!(
        ForwardingKey::new(b"no key", server(), holder, NonZeroUsize::MIN),
        Err(Unmade::Key(_))
    ));
    let group = atomos_openssl::ec::EcGroup::from_curve_name(atomos_openssl::nid::Nid::SECP521R1)
        .expect("P-521");
    let other = PKey::generate_ec(&group).expect("a key");
    assert!(matches!(HeldKey::of(other), Err(Unmade::Key(_))));
    let text = atomos_secret::Bytes::from(b"no key".to_vec());
    assert!(matches!(HeldKey::read_pem(&text), Err(Unmade::Key(_))));
}

/// Verifies: REQ-TPM-36, REQ-CRYPTO-286. Technique: partition. Oracle:
/// specification (RFC 5246 section 7.4.8). An EAP-TLS client's key asks its
/// holder for TLS 1.2's form alone: the messages OpenSSL hands it, framed
/// as a client's handshake, the server its exception names and the digest
/// of the scheme, either; messages framed otherwise are refused before the
/// holder is asked.
#[test]
fn an_eap_tls_key_asks_its_holder_for_tls_1_2_s_client_form_alone() {
    let world = World::new();
    let holder = Kept::new(world.key.clone(), Behaviour::Signs);
    let usage = Usage::EapTlsClient12 {
        server: "radius.example".to_owned(),
    };
    let forwarder = forwarder(usage, Arc::clone(&holder), 1);
    let handshake = messages(&[1, 2, 11, 12, 13, 14, 11, 16]);
    for (asked, digest) in [
        (Digest::Sha256, SignatureDigest::Sha256),
        (Digest::Sha384, SignatureDigest::Sha384),
    ] {
        let signature = forwarder.sign(asked, &handshake).expect("signed");
        let public = PKey::public_key_from_der(&world.public()).expect("the public key");
        let mut verifier =
            atomos_openssl::sign::Verifier::new(digest.policy().message_digest(), &public)
                .expect("a verifier");
        assert!(
            verifier
                .verify_oneshot(&signature, &handshake)
                .expect("verified")
        );
        assert_eq!(
            holder.asked().last(),
            Some(&Signing::ClientCertificateVerify12 {
                server: "radius.example".to_owned(),
                digest,
                messages: handshake.clone(),
            })
        );
    }
    let mut unframed = handshake.clone();
    unframed.extend(message(20, 1));
    let Unsigned::Said { why } = forwarder
        .sign(Digest::Sha256, &unframed)
        .expect_err("refused");
    assert!(
        why.contains("a message after the ClientKeyExchange"),
        "{why}"
    );
    assert_eq!(holder.asked().len(), 2, "the holder is not asked again");
}

/// A handshake message of `kind` with `length` bytes of body.
fn message(kind: u8, length: usize) -> Vec<u8> {
    let mut message = vec![kind];
    let length32 = u32::try_from(length).expect("short");
    message.extend_from_slice(&length32.to_be_bytes()[1..]);
    message.resize(4 + length, 0xaa);
    message
}

/// The messages of `kinds`, each of a few bytes.
fn messages(kinds: &[u8]) -> Vec<u8> {
    kinds.iter().flat_map(|kind| message(*kind, 5)).collect()
}

/// Verifies: REQ-TPM-36. Technique: partition. Oracle: specification (RFC
/// 5246 section 7.3; RFC 6066 section 8). A client's handshake up to its
/// `CertificateVerify`, its optional messages there or not, and every other
/// framing refused naming what is out of place.
#[test]
fn a_tls_1_2_client_s_handshake_is_its_framing_and_nothing_else() {
    for kinds in [
        &[1, 2, 11, 12, 13, 14, 11, 16][..],
        &[1, 2, 11, 22, 12, 13, 14, 11, 16],
        &[1, 2, 13, 14, 11, 16],
    ] {
        client_handshake_framing(&messages(kinds)).expect("a client's handshake");
    }
    for (kinds, said) in [
        (&[][..], "a ClientHello first"),
        (&[2, 1, 13, 14, 11, 16], "a ClientHello first"),
        (
            &[1, 2, 11, 12, 14, 11, 16],
            "a CertificateRequest: the server asks for the client's certificate",
        ),
        (
            &[1, 2, 11, 12, 13, 14, 16],
            "the client's Certificate after the ServerHelloDone",
        ),
        (&[1, 2, 11, 12, 13, 14, 11], "a ClientKeyExchange last"),
        (
            &[1, 2, 11, 12, 13, 14, 11, 16, 20],
            "a message after the ClientKeyExchange",
        ),
        (
            &[1, 2, 11, 12, 13, 14, 11, 15, 16],
            "a ClientKeyExchange last",
        ),
    ] {
        assert_eq!(
            client_handshake_framing(&messages(kinds)),
            Err(Unformed::Framing(said)),
            "{kinds:?}"
        );
    }
    let mut cut = messages(&[1, 2, 13, 14, 11, 16]);
    cut.truncate(cut.len() - 1);
    assert_eq!(
        client_handshake_framing(&cut),
        Err(Unformed::Framing("a message longer than what follows it"))
    );
    assert_eq!(
        client_handshake_framing(&[1, 0, 0]),
        Err(Unformed::Framing("a message whose length is cut short"))
    );
}

/// `bytes` after their 24-bit length.
fn lengthed(bytes: &[u8]) -> Vec<u8> {
    let length = u32::try_from(bytes.len()).expect("short").to_be_bytes();
    [&length[1..], bytes].concat()
}

/// Verifies: REQ-TPM-36. Technique: partition. Oracle: specification (RFC
/// 5246 section 7.4.2). The server's certificate a client's handshake
/// carries is the first of the server's `Certificate`, never the client's;
/// a handshake with none, an empty list or a list framed otherwise than its
/// length says names none.
#[test]
fn the_server_s_certificate_is_the_first_of_its_certificate_message() {
    let server = [lengthed(&[0x30, 1, 2]), lengthed(&[0x30, 3, 4])].concat();
    let with = |list: &[u8]| {
        [
            messages(&[1, 2]),
            [&[11_u8][..], &lengthed(list)].concat(),
            messages(&[13, 14]),
            [&[11_u8][..], &lengthed(&lengthed(&lengthed(&[0x30, 9])))].concat(),
            messages(&[16]),
        ]
        .concat()
    };
    let handshake = with(&lengthed(&server));
    assert_eq!(server_certificate(&handshake), Ok(&[0x30, 1, 2][..]));
    assert_eq!(
        server_certificate(&messages(&[1, 2, 13, 14, 11, 16])),
        Err(Unformed::Framing(
            "no Certificate of the server's before its ServerHelloDone"
        ))
    );
    assert_eq!(
        server_certificate(&with(&lengthed(&[]))),
        Err(Unformed::Framing("a length cut short"))
    );
    assert_eq!(
        server_certificate(&with(&lengthed(&lengthed(&[])))),
        Err(Unformed::Framing("the server's Certificate names none"))
    );
    assert_eq!(
        server_certificate(&with(&[lengthed(&server), vec![0]].concat())),
        Err(Unformed::Framing(
            "the server's certificate list is shorter than its Certificate"
        ))
    );
    assert_eq!(
        server_certificate(&with(&[0, 0, 9, 0, 0, 1])),
        Err(Unformed::Framing("an item longer than what follows it"))
    );
    assert_eq!(
        server_certificate(&messages(&[2])),
        Err(Unformed::Framing("a ClientHello first"))
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-TPM-35. Technique: property. Oracle: relation. The
    /// content of every role and transcript hash reads back as that hash,
    /// and as the other role's never.
    #[test]
    fn a_certificate_verify_s_content_reads_back_for_its_role_alone(
        server in any::<bool>(),
        long in any::<bool>(),
        bytes in proptest::collection::vec(any::<u8>(), 48),
    ) {
        let (role, other) = if server { (Role::Server, Role::Client) } else { (Role::Client, Role::Server) };
        let transcript = TranscriptHash::of(&bytes[..if long { 48 } else { 32 }]).expect("a hash");
        let content = certificate_verify_content(role, &transcript);
        prop_assert_eq!(&content[..64], &[0x20; 64][..]);
        prop_assert_eq!(read_certificate_verify(role, &content), Ok(transcript));
        prop_assert!(read_certificate_verify(other, &content).is_err());
    }

    /// Verifies: REQ-TPM-36. Technique: property. Oracle: invariant. Any
    /// bytes taken as a client's handshake begin with its `ClientHello` and
    /// hold its six messages at least.
    #[test]
    fn any_bytes_are_a_client_s_handshake_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..96)) {
        if client_handshake_framing(&bytes).is_ok() {
            prop_assert_eq!(bytes.first(), Some(&1), "a ClientHello first");
            prop_assert!(bytes.len() >= 4 * 6, "six messages at least");
        }
    }
}
