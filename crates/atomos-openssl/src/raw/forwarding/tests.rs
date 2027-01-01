// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The forwarded key in a TLS 1.3 handshake of this crate's own, over a pair
//! of connected sockets: what its holder is handed, its signature verified
//! by the client, a refusal and a panic of the holder's, a key that is not
//! the certificate's, a curve it does not take, the asynchronous job a
//! holder that has not answered pauses, and the thread it is resumed on.

use core::ffi::{CStr, c_char, c_int, c_void};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use super::{
    Curve, Digest, Forward, ForwardedKey, JOB_STACK, Job, Paused, Unsigned, abandoning,
    deepest_job_stack,
};
use crate::asn1::Asn1Time;
use crate::bn::BigNum;
use crate::ec::EcGroup;
use crate::error::{ErrorStack, Refusal};
use crate::hash::MessageDigest;
use crate::nid::Nid;
use crate::pkey::{PKey, Private};
use crate::raw::sys as ffi;
use crate::sign::Signer;
use crate::ssl::{Error, Ssl, SslContextBuilder, SslMethod, SslStream, SslVerifyMode};
use crate::x509::store::X509StoreBuilder;
use crate::x509::{X509, X509NameBuilder};

/// What a holder of the test does when it is asked.
enum Answer {
    /// Signs with its key.
    Sign,
    /// Refuses, saying why.
    Refuse(&'static str),
    /// Panics.
    Panic,
    /// Waits for a byte on its gate, pausing the job while none came.
    Gated(UnixStream),
    /// Asks its job to pause on no descriptor and on three, then signs.
    Unpaused(UnixStream),
}

/// A holder of the test's own: a key in this process, standing in for one
/// that is elsewhere, which keeps what it was asked to sign.
struct Holder {
    key: PKey<Private>,
    answer: Answer,
    asked: Mutex<Vec<(Digest, Vec<u8>)>>,
    paused: Mutex<Vec<Paused>>,
    /// Of each pause [`Answer::Unpaused`] asked: whether it was refused as
    /// too long, before OpenSSL was asked.
    unpaused: Mutex<Vec<bool>>,
    /// Of each time it was asked: what [`deepest_job_stack`] answered
    /// there.
    measured: Mutex<Vec<Option<usize>>>,
}

impl Holder {
    fn new(key: PKey<Private>, answer: Answer) -> Arc<Self> {
        Arc::new(Self {
            key,
            answer,
            asked: Mutex::new(Vec::new()),
            paused: Mutex::new(Vec::new()),
            unpaused: Mutex::new(Vec::new()),
            measured: Mutex::new(Vec::new()),
        })
    }

    fn asked(&self) -> Vec<(Digest, Vec<u8>)> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn paused(&self) -> Vec<Paused> {
        self.paused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn measured(&self) -> Vec<Option<usize>> {
        self.measured
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn unpaused(&self) -> Vec<bool> {
        self.unpaused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Asks the job to pause on no descriptor and on three, keeping whether
    /// each was refused as too long.
    fn unpaused_on(&self, stream: &UnixStream) -> Result<(), String> {
        let job = Job::current().ok_or("no job to pause")?;
        let one = stream.as_fd();
        for descriptors in [&[][..], &[one, one, one][..]] {
            let refused = job.pause_until_readable(descriptors);
            self.unpaused
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(matches!(
                    refused.map_err(|error| error.refusal()),
                    Err(Some(Refusal::TooLong(_)))
                ));
        }
        Ok(())
    }

    /// Waits for the gate's byte, pausing the job while none came.
    fn opened(&self, gate: &UnixStream) -> Result<(), String> {
        gate.set_nonblocking(true)
            .map_err(|error| atomos_error::said(&error))?;
        loop {
            match (&*gate).read(&mut [0]) {
                Ok(_) => return Ok(()),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => return Err(atomos_error::said(&error)),
            }
            let job = Job::current().ok_or("no job to pause")?;
            let paused = job
                .pause_until_readable(&[gate.as_fd()])
                .map_err(|error| atomos_error::said(&error))?;
            self.paused
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(paused);
            if paused == Paused::Abandoned {
                return Err("the session gave its job up".to_owned());
            }
        }
    }
}

impl Forward for Holder {
    fn signs_with(&self, digest: Digest) -> bool {
        digest == Digest::Sha384
    }

    fn sign(&self, digest: Digest, content: &[u8]) -> Result<Vec<u8>, Unsigned> {
        self.signed(digest, content)
            .map_err(|why| Unsigned::Said { why })
    }
}

impl Holder {
    /// The holder's signature, as it answers it: signed, refused, a panic,
    /// or after its gate opened.
    fn signed(&self, digest: Digest, content: &[u8]) -> Result<Vec<u8>, String> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((digest, content.to_vec()));
        self.measured
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(deepest_job_stack());
        match &self.answer {
            Answer::Sign => {}
            Answer::Refuse(why) => return Err((*why).to_owned()),
            Answer::Panic => panic!("the holder's own panic"),
            Answer::Gated(gate) => self.opened(gate)?,
            Answer::Unpaused(stream) => self.unpaused_on(stream)?,
        }
        let mut signer = Signer::new(MessageDigest::sha384(), &self.key)
            .map_err(|error| atomos_error::said(&error))?;
        signer
            .sign_oneshot_to_vec(content)
            .map_err(|error| atomos_error::said(&error))
    }
}

/// A key of P-384, made here.
fn generated() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("the curve");
    PKey::generate_ec(&group).expect("a key")
}

/// A certificate of `key`'s, signed by it, for a day.
fn certified(key: &PKey<Private>) -> X509 {
    let mut name = X509NameBuilder::new().expect("a name");
    name.append_entry_by_nid(Nid::COMMONNAME, "forwarded.test")
        .expect("its common name");
    let name = name.build().expect("the name");
    let mut builder = X509::builder().expect("a certificate");
    builder.set_version(2).expect("version 3");
    builder
        .set_serial_number(
            &BigNum::from_u32(1)
                .and_then(|serial| serial.to_asn1_integer())
                .expect("a serial"),
        )
        .expect("its serial");
    builder.set_subject_name(&name).expect("its subject");
    builder.set_issuer_name(&name).expect("its issuer");
    builder.set_pubkey(key).expect("its key");
    builder
        .set_not_before(&Asn1Time::days_from_now(0).expect("now"))
        .expect("its start");
    builder
        .set_not_after(&Asn1Time::days_from_now(1).expect("tomorrow"))
        .expect("its end");
    builder
        .sign(key, MessageDigest::sha384())
        .expect("signed by itself");
    builder.build()
}

/// A server's context presenting `certificate` under `forwarded`.
fn serving(certificate: &X509, forwarded: &ForwardedKey) -> SslContextBuilder {
    let mut context = SslContextBuilder::new(SslMethod::tls_server()).expect("a server's context");
    context
        .set_certificate(certificate)
        .expect("its certificate");
    context.set_forwarded_key(forwarded).expect("its key");
    context
}

/// A client that trusts `certificate` alone and verifies the server by it,
/// connected over `stream`: its handshake's outcome.
fn connected(certificate: &X509, stream: UnixStream) -> Result<(), Error> {
    let mut context = SslContextBuilder::new(SslMethod::tls_client()).expect("a client's context");
    let mut store = X509StoreBuilder::new().expect("a store");
    store
        .add_cert(certificate)
        .expect("the certificate trusted");
    context
        .set_verify_cert_store(store.build())
        .expect("the store");
    context.set_verify(SslVerifyMode::PEER);
    let context = context.build();
    let mut client = SslStream::new(Ssl::new(&context).expect("a session"), stream)
        .expect("the client's stream");
    client.connect()
}

/// RFC 8446 section 4.4.3: what a server's `CertificateVerify` signs, for a
/// transcript hash of `length` bytes.
fn server_verify_form(content: &[u8], length: usize) -> bool {
    let label = b"TLS 1.3, server CertificateVerify";
    content.len() == 64 + label.len() + 1 + length
        && content[..64].iter().all(|byte| *byte == 0x20)
        && &content[64..64 + label.len()] == label
        && content[64 + label.len()] == 0
}

/// Verifies: REQ-CRYPTO-286. Technique: scenario. Oracle: specification
/// (RFC 8446 section 4.4.3) and OpenSSL's client, which verifies the
/// signature.
#[test]
fn a_forwarded_key_s_holder_is_handed_the_whole_content_and_its_signature_is_verified() {
    let key = generated();
    let certificate = certified(&key);
    let holder = Holder::new(key, Answer::Sign);
    let forwarded = ForwardedKey::new(
        &certificate.public_key().expect("its key"),
        Arc::clone(&holder) as Arc<dyn Forward>,
    )
    .expect("forwarded");
    assert_eq!(forwarded.curve(), Curve::P384);
    let context = serving(&certificate, &forwarded).build();
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let server = thread::spawn(move || {
        let mut server =
            SslStream::new(Ssl::new(&context).expect("a session"), theirs).expect("a stream");
        server.accept().map(|()| server.ssl().version_str())
    });
    connected(&certificate, ours).expect("the client verified the server's signature");
    assert_eq!(server.join().expect("served").expect("accepted"), "TLSv1.3");
    let asked = holder.asked();
    assert_eq!(asked.len(), 1, "one signature per handshake");
    let (digest, handed) = &asked[0];
    assert_eq!(*digest, Digest::Sha384);
    assert!(
        server_verify_form(handed, 48) || server_verify_form(handed, 32),
        "{handed:02x?}"
    );
}

/// Verifies: REQ-CRYPTO-286. Technique: fault-injection. Oracle:
/// specification. A holder's refusal fails the handshake, and OpenSSL's
/// errors say the holder's reason.
#[test]
fn a_holder_s_refusal_fails_the_handshake_and_is_said() {
    let key = generated();
    let certificate = certified(&key);
    let holder = Holder::new(key, Answer::Refuse("the holder at /run/test is gone"));
    let forwarded =
        ForwardedKey::new(&certificate.public_key().expect("its key"), holder).expect("forwarded");
    let context = serving(&certificate, &forwarded).build();
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let server = thread::spawn(move || {
        let mut server =
            SslStream::new(Ssl::new(&context).expect("a session"), theirs).expect("a stream");
        server.accept()
    });
    assert!(connected(&certificate, ours).is_err());
    let refused = server.join().expect("served").expect_err("refused");
    let Error::Refused(stack) = &refused else {
        panic!("{refused:?}");
    };
    assert!(
        stack
            .to_string()
            .contains("the holder at /run/test is gone"),
        "{stack}"
    );
}

/// Verifies: OS-13, REQ-BINDING-1, REQ-CRYPTO-286. Technique:
/// fault-injection. Oracle: specification (decision 0422 section 5.1). A
/// panic on the holder's side never reaches OpenSSL: the handshake fails,
/// and the panic is resumed in the server's call, on the thread that made
/// it, once OpenSSL has returned.
#[test]
fn a_holder_s_panic_ends_the_handshake_and_resumes_in_the_server() {
    let key = generated();
    let certificate = certified(&key);
    let forwarded = ForwardedKey::new(
        &certificate.public_key().expect("its key"),
        Holder::new(key, Answer::Panic),
    )
    .expect("forwarded");
    let context = serving(&certificate, &forwarded).build();
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let server = thread::spawn(move || {
        let mut server =
            SslStream::new(Ssl::new(&context).expect("a session"), theirs).expect("a stream");
        catch_unwind(AssertUnwindSafe(|| server.accept()))
    });
    assert!(connected(&certificate, ours).is_err());
    let panic = server
        .join()
        .expect("served")
        .expect_err("the panic resumed");
    assert_eq!(
        panic.downcast_ref::<&str>(),
        Some(&"the holder's own panic")
    );
}

/// Verifies: REQ-CRYPTO-286. Technique: partition. Oracle: specification.
/// A forwarded key of another key than the certificate's is refused by the
/// context, as a private key of another is.
#[test]
fn a_forwarded_key_that_is_not_the_certificate_s_is_refused() {
    let key = generated();
    let certificate = certified(&key);
    let other = generated();
    let forwarded =
        ForwardedKey::new(&other, Holder::new(other.clone(), Answer::Sign)).expect("forwarded");
    let mut context = SslContextBuilder::new(SslMethod::tls_server()).expect("a context");
    context
        .set_certificate(&certificate)
        .expect("its certificate");
    assert!(context.set_forwarded_key(&forwarded).is_err());
    let own = ForwardedKey::new(&key, Holder::new(key.clone(), Answer::Sign)).expect("forwarded");
    context
        .set_forwarded_key(&own)
        .expect("the certificate's own key");
}

/// Verifies: REQ-CRYPTO-286. Technique: partition. Oracle: specification
/// (RFC 8446 section 4.2.3: ECDSA on P-256 and P-384 alone binds its
/// digest).
#[test]
fn a_forwarded_key_is_of_p_256_or_p_384_and_answers_its_curve_point_and_size() {
    for (nid, curve, bits, largest) in [
        (Nid::X9_62_PRIME256V1, Curve::P256, 256, 72),
        (Nid::SECP384R1, Curve::P384, 384, 104),
    ] {
        let group = EcGroup::from_curve_name(nid).expect("the curve");
        let key = PKey::generate_ec(&group).expect("a key");
        let forwarded =
            ForwardedKey::new(&key, Holder::new(key.clone(), Answer::Sign)).expect("forwarded");
        assert_eq!(forwarded.curve(), curve);
        assert_eq!(curve.largest_signature(), largest);
        assert_eq!(forwarded.key().bits(), bits);
        assert_eq!(forwarded.key().ec_curve(), Some(nid));
        assert_eq!(
            forwarded.key().ec_public_point().expect("its point"),
            key.ec_public_point().expect("the point")
        );
    }
    let group = EcGroup::from_curve_name(Nid::SECP521R1).expect("the curve");
    let key = PKey::generate_ec(&group).expect("a key");
    let refused =
        ForwardedKey::new(&key, Holder::new(key.clone(), Answer::Sign)).expect_err("refused");
    assert!(matches!(refused.refusal(), Some(Refusal::Unsupported(_))));
    let edwards = PKey::generate_ed25519().expect("a key");
    assert!(ForwardedKey::new(&edwards, Holder::new(generated(), Answer::Sign)).is_err());
}

/// Verifies: OS-14, REQ-CRYPTO-287. Technique: scenario. Oracle:
/// specification (`SSL_MODE_ASYNC`, `SSL_get_all_async_fds(3)`). A holder
/// that has not answered pauses the session's job: the step answers that
/// it waits, names the holder's descriptor -- held open, the very one the
/// holder's gate is -- and goes on once that is readable.
#[test]
fn a_holder_that_has_not_answered_pauses_the_job_on_its_descriptor() {
    let key = generated();
    let certificate = certified(&key);
    let (gate, opener) = UnixStream::pair().expect("a gate");
    let descriptor = gate.as_raw_fd();
    let holder = Holder::new(key, Answer::Gated(gate));
    let forwarded = ForwardedKey::new(
        &certificate.public_key().expect("its key"),
        Arc::clone(&holder) as Arc<dyn Forward>,
    )
    .expect("forwarded");
    let mut context = serving(&certificate, &forwarded);
    context.set_asynchronous().expect("asynchronous");
    let context = context.build();
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let client = {
        let certificate = certificate.clone();
        thread::spawn(move || connected(&certificate, ours))
    };
    let mut server =
        SslStream::new(Ssl::new(&context).expect("a session"), theirs).expect("a stream");
    let waiting = server.accept().expect_err("it waits for the holder");
    assert!(matches!(waiting, Error::WantAsync), "{waiting:?}");
    assert_eq!(
        server
            .ssl()
            .asynchronous_descriptors()
            .iter()
            .map(AsRawFd::as_raw_fd)
            .collect::<Vec<_>>(),
        [descriptor]
    );
    assert!(
        matches!(server.accept(), Err(Error::WantAsync)),
        "resumed, unopened: paused again"
    );
    (&opener).write_all(&[1]).expect("opened");
    server.accept().expect("accepted once the holder answered");
    client.join().expect("connected").expect("verified");
    assert_eq!(holder.paused(), [Paused::Resumed, Paused::Resumed]);
}

/// Verifies: REQ-CRYPTO-287. Technique: scenario. Oracle: specification.
/// A session given up while its job waits for the holder ends the job at
/// once: the holder's wait is told, and the step fails.
#[test]
fn a_session_given_up_while_its_holder_waits_ends_its_job() {
    let key = generated();
    let certificate = certified(&key);
    let (gate, _opener) = UnixStream::pair().expect("a gate");
    let holder = Holder::new(key, Answer::Gated(gate));
    let forwarded = ForwardedKey::new(
        &certificate.public_key().expect("its key"),
        Arc::clone(&holder) as Arc<dyn Forward>,
    )
    .expect("forwarded");
    let mut context = serving(&certificate, &forwarded);
    context.set_asynchronous().expect("asynchronous");
    let context = context.build();
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let client = {
        let certificate = certificate.clone();
        thread::spawn(move || connected(&certificate, ours))
    };
    let mut server =
        SslStream::new(Ssl::new(&context).expect("a session"), theirs).expect("a stream");
    assert!(matches!(server.accept(), Err(Error::WantAsync)));
    let given_up = abandoning(|| server.accept()).expect_err("given up");
    let Error::Refused(stack) = &given_up else {
        panic!("{given_up:?}");
    };
    assert!(stack.to_string().contains("gave its job up"), "{stack}");
    assert_eq!(holder.paused(), [Paused::Abandoned]);
    drop(server);
    assert!(client.join().expect("connected").is_err());
}

/// A server's session of `context` over `theirs`, whose handshake with a
/// client trusting `certificate` over `ours` waits for a holder that has not
/// answered: the client's thread, and the session.
fn waiting(
    certificate: &X509,
    context: &crate::ssl::SslContext,
    (theirs, ours): (UnixStream, UnixStream),
) -> (thread::JoinHandle<Result<(), Error>>, SslStream<UnixStream>) {
    let client = {
        let certificate = certificate.clone();
        thread::spawn(move || connected(&certificate, ours))
    };
    let mut server =
        SslStream::new(Ssl::new(context).expect("a session"), theirs).expect("a stream");
    assert!(matches!(server.accept(), Err(Error::WantAsync)));
    (client, server)
}

/// A gated holder's key for `certificate`'s key, its server's context in
/// asynchronous mode.
fn gated(key: PKey<Private>, certificate: &X509, gate: UnixStream) -> (Arc<Holder>, ForwardedKey) {
    let holder = Holder::new(key, Answer::Gated(gate));
    let forwarded = ForwardedKey::new(
        &certificate.public_key().expect("its key"),
        Arc::clone(&holder) as Arc<dyn Forward>,
    )
    .expect("forwarded");
    (holder, forwarded)
}

/// Verifies: OS-5, REQ-CRYPTO-287. Technique: state-transition. Oracle:
/// specification (`openssl/async.h`: a stack's functions). A stack is
/// listed for its thread from its making, of [`JOB_STACK`] bytes and none
/// of them written, to its freeing; null is freed as nothing; and a setting
/// of the stacks OpenSSL refuses as too late is said as the crate's own
/// refusal, since OpenSSL says nothing of it.
#[test]
fn a_stack_is_listed_from_its_making_to_its_freeing() {
    let mut size = 0;
    // SAFETY: OS-8: as OpenSSL calls it, `size` writable; freed below.
    let stack = unsafe { super::stack_alloc(&raw mut size) };
    let listed = || {
        super::stacks_made()
            .iter()
            .filter(|&&(on, lowest)| on == thread::current().id() && lowest == stack.addr())
            .count()
    };
    assert_eq!((size, listed()), (JOB_STACK, 1));
    assert_eq!(deepest_job_stack(), Some(0), "none of it written");
    // SAFETY: OS-8: the stack `stack_alloc` made above, freed once.
    unsafe { super::stack_free(stack) };
    assert_eq!(listed(), 0);
    // SAFETY: OS-8: null, as OpenSSL may hand it.
    unsafe { super::stack_free(ptr::null_mut()) };
    assert!(matches!(
        super::late(ErrorStack::get()).refusal(),
        Some(Refusal::Unsupported(why)) if why == super::LATE
    ));
}

/// Verifies: OS-8, REQ-CRYPTO-286. Technique: partition. Oracle:
/// specification (`core_dispatch.h`, `core.h`). The provider's algorithm
/// and parameter descriptions are what their constructors make of their
/// parts; a forwarded key says its curve alone, and matches the public key
/// it holds and no other.
#[test]
fn the_provider_s_tables_and_a_forwarded_key_say_what_they_were_made_of() {
    let made = super::algorithm(super::SIGNATURE_NAME, &super::SIGNATURE_FUNCTIONS);
    assert_eq!(
        (
            made.algorithm_names,
            made.property_definition,
            made.implementation
        ),
        (
            super::SIGNATURE_NAME.as_ptr(),
            super::PROPERTIES.as_ptr(),
            super::SIGNATURE_FUNCTIONS.0.as_ptr()
        )
    );
    let name = c"default-digest";
    let described = super::described(name, super::UTF8);
    assert_eq!(
        (described.key, described.data_type, described.data_size),
        (name.as_ptr(), super::UTF8, 0)
    );
    let key = generated();
    let certificate = certified(&key);
    let public = certificate.public_key().expect("its key");
    let forwarded = ForwardedKey::new(&public, Holder::new(key, Answer::Sign)).expect("forwarded");
    assert!(format!("{forwarded:?}").starts_with("ForwardedKey"));
    let other = generated();
    assert_eq!(
        (forwarded.public_eq(&public), forwarded.public_eq(&other)),
        (true, false)
    );
}

/// Verifies: REQ-CRYPTO-287. Technique: state-transition. Oracle:
/// specification. A session that waits for nothing has no asynchronous
/// descriptors; one let go while its thread unwinds a panic ends its
/// paused job there, without resuming a holder's panic into the unwinding.
#[test]
fn a_session_let_go_while_its_thread_unwinds_ends_its_job() {
    let key = generated();
    let certificate = certified(&key);
    let (gate, _opener) = UnixStream::pair().expect("a gate");
    let (holder, forwarded) = gated(key, &certificate, gate);
    let mut context = serving(&certificate, &forwarded);
    context.set_asynchronous().expect("asynchronous");
    let context = context.build();
    let (idle_end, _other_end) = UnixStream::pair().expect("a pair");
    let idle = SslStream::new(Ssl::new(&context).expect("a session"), idle_end).expect("a stream");
    let none: Vec<i32> = (idle.ssl().asynchronous_descriptors().iter())
        .map(AsRawFd::as_raw_fd)
        .collect();
    assert_eq!(none, Vec::<i32>::new());
    let (_client, server) = waiting(&certificate, &context, UnixStream::pair().expect("a pair"));
    let unwound = catch_unwind(AssertUnwindSafe(move || {
        let _held = server;
        panic!("the test's own panic");
    }));
    assert_eq!(
        unwound.expect_err("unwound").downcast_ref::<&str>(),
        Some(&"the test's own panic")
    );
    assert_eq!(holder.paused(), [Paused::Abandoned]);
}

/// Verifies: REQ-CRYPTO-287. Technique: boundary. Oracle: specification
/// (decision 0261's amendment of 2026-12-31: a signature uses less than half
/// of its job's stack). A thread that ran no job has reached none of a
/// stack; inside a job the measure is refused, its stack in use; between
/// steps it reads how deep the job's calls reached, more than none and less
/// than half of [`JOB_STACK`].
#[test]
fn a_job_s_stack_is_measured_between_steps_alone() {
    let key = generated();
    let certificate = certified(&key);
    let holder = Holder::new(key, Answer::Sign);
    let forwarded = ForwardedKey::new(
        &certificate.public_key().expect("its key"),
        Arc::clone(&holder) as Arc<dyn Forward>,
    )
    .expect("forwarded");
    let mut context = serving(&certificate, &forwarded);
    context.set_asynchronous().expect("asynchronous");
    let context = context.build();
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let server = thread::spawn(move || {
        let before = deepest_job_stack();
        let mut server =
            SslStream::new(Ssl::new(&context).expect("a session"), theirs).expect("a stream");
        let accepted = server.accept().map(drop);
        (before, accepted, deepest_job_stack())
    });
    connected(&certificate, ours).expect("verified");
    let (before, accepted, after) = server.join().expect("served");
    accepted.expect("accepted");
    assert_eq!(before, Some(0), "no job ran on the thread yet");
    assert_eq!(holder.measured(), [None], "refused inside the job");
    let reached = after.expect("measured between steps");
    assert!(reached > 0 && reached < JOB_STACK / 2, "{reached} bytes");
}

/// Verifies: OS-13, REQ-CRYPTO-287. Technique: scenario. Oracle:
/// specification (`crypto/async/async.c`: a job ends on the thread it
/// started on). A session whose job is paused refuses each step on another
/// thread, without resuming the job; let go there, it leaves the job as it
/// is; on its own thread its steps go on.
#[test]
fn a_session_s_paused_job_is_resumed_on_its_own_thread_alone() {
    let key = generated();
    let certificate = certified(&key);
    let (gate, opener) = UnixStream::pair().expect("a gate");
    let (holder, forwarded) = gated(key.clone(), &certificate, gate);
    let mut context = serving(&certificate, &forwarded);
    context.set_asynchronous().expect("asynchronous");
    let context = context.build();
    let (client, mut server) = waiting(&certificate, &context, UnixStream::pair().expect("a pair"));
    thread::scope(|scope| {
        scope
            .spawn(|| {
                assert!(matches!(server.accept(), Err(Error::Moved)));
                assert!(matches!(server.ssl_read(&mut [0; 8]), Err(Error::Moved)));
                assert!(matches!(server.ssl_write(b"moved"), Err(Error::Moved)));
                assert!(matches!(server.shutdown(), Err(Error::Moved)));
            })
            .join()
            .expect("refused there");
    });
    assert_eq!(holder.paused(), Vec::<Paused>::new(), "never resumed there");
    (&opener).write_all(&[1]).expect("opened");
    server.accept().expect("accepted on its own thread");
    client.join().expect("connected").expect("verified");
    assert_eq!(holder.paused(), [Paused::Resumed]);

    let (gate, _opener) = UnixStream::pair().expect("a gate");
    let (holder, forwarded) = gated(key, &certificate, gate);
    let mut context = serving(&certificate, &forwarded);
    context.set_asynchronous().expect("asynchronous");
    let context = context.build();
    let (_client, server) = waiting(&certificate, &context, UnixStream::pair().expect("a pair"));
    thread::spawn(move || drop(server))
        .join()
        .expect("let go there");
    assert_eq!(
        holder.paused(),
        Vec::<Paused>::new(),
        "left paused, not resumed there"
    );
}

/// Verifies: REQ-CRYPTO-287. Technique: scenario. Oracle: specification
/// (`ssl/ssl_lib.c`, `ssl_start_async_job`: a paused job keeps its step's
/// arguments). A read while the handshake waits for the holder makes the
/// handshake, not a read that would leave its buffer with the job; once the
/// holder answers, the same call reads the client's data.
#[test]
fn a_read_while_the_holder_waits_makes_the_handshake_first() {
    let key = generated();
    let certificate = certified(&key);
    let (gate, opener) = UnixStream::pair().expect("a gate");
    let (holder, forwarded) = gated(key, &certificate, gate);
    let mut context = serving(&certificate, &forwarded);
    context.set_asynchronous().expect("asynchronous");
    let context = context.build();
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let client = {
        let certificate = certificate.clone();
        thread::spawn(move || {
            let mut context =
                SslContextBuilder::new(SslMethod::tls_client()).expect("a client's context");
            let mut store = X509StoreBuilder::new().expect("a store");
            store.add_cert(&certificate).expect("trusted");
            context
                .set_verify_cert_store(store.build())
                .expect("the store");
            context.set_verify(SslVerifyMode::PEER);
            let context = context.build();
            let mut client = SslStream::new(Ssl::new(&context).expect("a session"), ours)
                .expect("the client's stream");
            client.connect()?;
            client.ssl_write(b"hello")?;
            let mut answer = [0; 8];
            client.ssl_read(&mut answer)
        })
    };
    let mut server =
        SslStream::new(Ssl::new(&context).expect("a session"), theirs).expect("a stream");
    assert!(matches!(server.accept(), Err(Error::WantAsync)));
    let mut read = [0; 16];
    assert!(matches!(server.ssl_read(&mut read), Err(Error::WantAsync)));
    assert!(matches!(server.ssl_write(b"early"), Err(Error::WantAsync)));
    (&opener).write_all(&[1]).expect("opened");
    assert_eq!(server.ssl_read(&mut read).expect("read"), 5);
    assert_eq!(&read[..5], b"hello");
    assert_eq!(server.ssl_write(b"ok").expect("written"), 2);
    assert_eq!(client.join().expect("connected").expect("answered"), 2);
    assert_eq!(
        holder.paused(),
        [Paused::Resumed, Paused::Resumed, Paused::Resumed]
    );
}

/// Verifies: REQ-CRYPTO-287. Technique: scenario. Oracle: specification.
/// A session let go while its job waits for the holder ends the job first,
/// on its thread: the holder's wait is told the session gave it up.
#[test]
fn a_session_let_go_while_its_holder_waits_ends_its_job() {
    let key = generated();
    let certificate = certified(&key);
    let (gate, _opener) = UnixStream::pair().expect("a gate");
    let (holder, forwarded) = gated(key, &certificate, gate);
    let mut context = serving(&certificate, &forwarded);
    context.set_asynchronous().expect("asynchronous");
    let context = context.build();
    let (client, server) = waiting(&certificate, &context, UnixStream::pair().expect("a pair"));
    drop(server);
    assert_eq!(holder.paused(), [Paused::Abandoned]);
    assert!(client.join().expect("connected").is_err());
}

/// Verifies: REQ-CRYPTO-287. Technique: partition. Oracle: specification.
/// Outside a job there is none to pause; inside one, a pause on no
/// descriptor -- which nothing would resume -- or on more than two is
/// refused before OpenSSL is asked, and the signature goes on.
#[test]
fn outside_a_job_there_is_none_and_a_pause_on_none_or_three_is_refused() {
    assert!(Job::current().is_none());
    let key = generated();
    let certificate = certified(&key);
    let (stream, _other) = UnixStream::pair().expect("a pair");
    let holder = Holder::new(key, Answer::Unpaused(stream));
    let forwarded = ForwardedKey::new(
        &certificate.public_key().expect("its key"),
        Arc::clone(&holder) as Arc<dyn Forward>,
    )
    .expect("forwarded");
    let mut context = serving(&certificate, &forwarded);
    context.set_asynchronous().expect("asynchronous");
    let context = context.build();
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let client = {
        let certificate = certificate.clone();
        thread::spawn(move || connected(&certificate, ours))
    };
    let mut server =
        SslStream::new(Ssl::new(&context).expect("a session"), theirs).expect("a stream");
    server.accept().expect("accepted");
    client.join().expect("connected").expect("verified");
    assert_eq!(holder.unpaused(), [true, true]);
    drop(ErrorStack::get());
}

/// Verifies: REQ-CRYPTO-286. Technique: exhaustive. Oracle: specification
/// (`providers/implementations/include/prov/names.h`). Each name OpenSSL
/// gives SHA-256 and SHA-384 is read as that digest, and no other digest.
#[test]
fn a_digest_is_read_by_each_of_its_names_and_another_is_none() {
    for name in ["SHA2-256", "SHA-256", "SHA256", "2.16.840.1.101.3.4.2.1"] {
        assert_eq!(Digest::named(name.as_bytes()), Some(Digest::Sha256));
    }
    for name in ["SHA2-384", "SHA-384", "SHA384", "2.16.840.1.101.3.4.2.2"] {
        assert_eq!(Digest::named(name.as_bytes()), Some(Digest::Sha384));
    }
    for name in ["SHA2-512", "SHA1", "SHA3-384", ""] {
        assert_eq!(Digest::named(name.as_bytes()), None);
    }
    for name in ["prime256v1", "secp256r1", "P-256"] {
        assert_eq!(super::Curve::named(name.as_bytes()), Some(Curve::P256));
    }
    for name in ["secp384r1", "P-384"] {
        assert_eq!(super::Curve::named(name.as_bytes()), Some(Curve::P384));
    }
    assert_eq!(super::Curve::named(b"secp521r1"), None);
}

/// A parameter of `name`, the UTF-8 string `value`.
fn utf8_param(name: &'static CStr, value: &'static CStr) -> ffi::OSSL_PARAM {
    let (name, text, length) = (
        name.as_ptr(),
        value.as_ptr().cast_mut(),
        value.count_bytes(),
    );
    // SAFETY: OS-7: static C strings, which outlive the parameter, read
    // alone. OS-6: the value with its length.
    unsafe { ffi::OSSL_PARAM_construct_utf8_string(name, text, length) }
}

/// A parameter of `name`, the octets `value`, which the caller keeps for
/// as long as it uses the parameter.
fn octet_param(name: &'static CStr, value: &[u8]) -> ffi::OSSL_PARAM {
    let (name, bytes, length) = (name.as_ptr(), value.as_ptr().cast_mut().cast(), value.len());
    // SAFETY: OS-7: a static C string. OS-6: the bytes with their length,
    // read alone.
    unsafe { ffi::OSSL_PARAM_construct_octet_string(name, bytes, length) }
}

/// The end of an array of parameters.
fn end_param() -> ffi::OSSL_PARAM {
    // SAFETY: OS-1: the call takes nothing.
    unsafe { ffi::OSSL_PARAM_construct_end() }
}

/// Verifies: OS-8, REQ-CRYPTO-286. Technique: partition. Oracle:
/// specification (`provider-keymgmt(7)`). The key management's import, as
/// OpenSSL may call it: a null key, no part selected, a parameter absent or
/// of another type, a curve of neither, a point of another length, a
/// holder's number of another length or not handed are refused; a key
/// without a holder holds no private part, and matches itself alone.
#[test]
fn the_key_management_imports_a_forwarded_key_s_parts_alone() {
    use super::{key_free, key_has, key_import, key_match, key_new};
    let point = generated().ec_public_point().expect("a point");
    let (seven, unhanded) = ([0; 7], u64::MAX.to_be_bytes());
    let (group, end) = (utf8_param(c"group", c"P-384"), end_param());
    let public = octet_param(c"pub", &point);
    // SAFETY: OS-8: as OpenSSL calls it; each freed below by `key_free`.
    let made = || unsafe { key_new(ptr::null_mut()) };
    let (key, empty) = (made(), made());
    let imported = |data: *mut c_void, selection, params: &[ffi::OSSL_PARAM]| {
        // SAFETY: OS-8: a key `key_new` made, or null, and an array ended
        // by its empty parameter.
        unsafe { key_import(data, selection, params.as_ptr()) }
    };
    assert_eq!(
        imported(ptr::null_mut(), DOMAIN, &[group, end]),
        0,
        "no key"
    );
    assert_eq!(imported(key, 0, &[group, end]), 0, "no part");
    assert_eq!(imported(key, DOMAIN, &[end]), 0, "no curve");
    let neither = utf8_param(c"group", c"secp521r1");
    assert_eq!(
        imported(key, DOMAIN, &[neither, end]),
        0,
        "a curve of neither"
    );
    let mistyped = octet_param(c"group", b"P-384");
    assert_eq!(
        imported(key, DOMAIN, &[mistyped, end]),
        0,
        "a curve not as text"
    );
    assert_eq!(imported(key, DOMAIN, &[group, end]), 1, "the curve");
    for (params, why) in [
        ([group, end, end], "no point"),
        ([group, utf8_param(c"pub", c"04"), end], "a point as text"),
        (
            [group, octet_param(c"pub", &point[..10]), end],
            "a point cut short",
        ),
        (
            [group, octet_param(c"pub", &[]), end],
            "no octet of a point",
        ),
    ] {
        assert_eq!(imported(key, PUBLIC, &params), 0, "{why}");
    }
    assert_eq!(imported(key, PUBLIC, &[group, public, end]), 1, "the point");
    for (params, why) in [
        ([group, public, end, end], "no holder"),
        (
            [group, public, octet_param(c"atomos-holder", &seven), end],
            "a number cut short",
        ),
        (
            [group, public, octet_param(c"atomos-holder", &unhanded), end],
            "a number not handed",
        ),
    ] {
        assert_eq!(imported(key, PUBLIC | PRIVATE, &params), 0, "{why}");
    }

    // SAFETY: OS-8: keys `key_new` made, or null.
    let has = |data: *const c_void, selection| unsafe { key_has(data, selection) };
    assert_eq!(has(ptr::null(), DOMAIN), 0);
    assert_eq!(has(key, DOMAIN | PUBLIC), 1);
    assert_eq!(has(key, PRIVATE), 0, "no holder, no private part");
    assert_eq!(has(empty, DOMAIN), 0);
    assert_eq!(has(empty, PUBLIC), 0);
    // SAFETY: OS-8: keys `key_new` made, or null.
    let matched = |one: *const c_void, other: *const c_void, selection| unsafe {
        key_match(one, other, selection)
    };
    assert_eq!(matched(ptr::null(), key, DOMAIN), 0);
    assert_eq!(matched(key, key, DOMAIN | PUBLIC), 1);
    assert_eq!(matched(key, empty, DOMAIN), 0);
    assert_eq!(matched(key, empty, PUBLIC), 0);
    for data in [key, empty, ptr::null_mut()] {
        // SAFETY: OS-8: keys `key_new` made, each freed once, and null.
        unsafe { key_free(data) };
    }
    drop(ErrorStack::get());
}

/// The selections of a key's parts (`openssl/core_dispatch.h`).
const DOMAIN: c_int = ffi::OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS;
/// As [`DOMAIN`], the public key.
const PUBLIC: c_int = ffi::OSSL_KEYMGMT_SELECT_PUBLIC_KEY;
/// As [`DOMAIN`], the private key.
const PRIVATE: c_int = ffi::OSSL_KEYMGMT_SELECT_PRIVATE_KEY;

/// Verifies: OS-8, REQ-CRYPTO-286. Technique: partition. Oracle:
/// specification (`provider-keymgmt(7)`). The key management's answers,
/// as OpenSSL may ask them: a null key and a key of no curve are refused;
/// a key answers its curve, its size and its default digest, and a number
/// asked as text is refused; its tables are static, and another operation
/// has none. No key is exported: the key management has no export, so
/// that nothing of a forwarded key leaves it but what it answers.
#[test]
fn the_key_management_answers_a_key_s_curve_size_and_digest_alone() {
    use super::{
        key_free, key_get_params, key_gettable_params, key_import, key_import_types, key_new,
        key_operation_name, query_operation,
    };
    let point = generated().ec_public_point().expect("a point");
    let params = [
        utf8_param(c"group", c"P-384"),
        octet_param(c"pub", &point),
        end_param(),
    ];
    let end = end_param();
    // SAFETY: OS-8: as OpenSSL calls it; each freed below by `key_free`.
    let made = || unsafe { key_new(ptr::null_mut()) };
    let (key, empty) = (made(), made());
    // SAFETY: OS-8: a key `key_new` made, and an array ended by its empty
    // parameter.
    let imported = unsafe { key_import(key, DOMAIN | PUBLIC, params.as_ptr()) };
    assert_eq!(imported, 1);

    let mut bits: c_int = 0;
    let (mut text, mut digest): ([c_char; 32], [c_char; 32]) = ([0; 32], [0; 32]);
    let (bits_at, text_at, room) = (&raw mut bits, text.as_mut_ptr(), text.len());
    // SAFETY: OS-7: static names. OS-6: places writable for their sizes,
    // which outlive the parameters.
    let integer = unsafe { ffi::OSSL_PARAM_construct_int(c"bits".as_ptr(), bits_at) };
    // SAFETY: OS-7: a static name. OS-6: the buffer with its size.
    let curve = unsafe { ffi::OSSL_PARAM_construct_utf8_string(c"group".as_ptr(), text_at, room) };
    let (digest_at, digest_room) = (digest.as_mut_ptr(), digest.len());
    // SAFETY: OS-7: a static name. OS-6: the buffer with its size.
    let named = unsafe {
        ffi::OSSL_PARAM_construct_utf8_string(c"default-digest".as_ptr(), digest_at, digest_room)
    };
    let mut asked = [integer, curve, named, end];
    let got = |data: *mut c_void, params: &mut [ffi::OSSL_PARAM]| {
        // SAFETY: OS-8: a key `key_new` made, or null; an array ended by
        // its empty parameter, writable for the call.
        unsafe { key_get_params(data, params.as_mut_ptr()) }
    };
    assert_eq!(got(ptr::null_mut(), &mut asked), 0, "no key");
    assert_eq!(got(empty, &mut asked), 0, "no curve");
    assert_eq!(got(key, &mut asked), 1);
    assert_eq!(bits, 384);
    // SAFETY: OS-7: OpenSSL wrote a C string within the buffer.
    assert_eq!(unsafe { CStr::from_ptr(text.as_ptr()) }, c"secp384r1");
    // SAFETY: OS-7: OpenSSL wrote a C string within the buffer.
    assert_eq!(unsafe { CStr::from_ptr(digest.as_ptr()) }, c"SHA2-384");
    let mut mistyped = [utf8_param(c"bits", c"384"), end];
    assert_eq!(got(key, &mut mistyped), 0, "a number asked as text");

    // SAFETY: OS-8: as OpenSSL calls it; the answer is static.
    assert!(!unsafe { key_import_types(DOMAIN) }.is_null());
    // SAFETY: OS-8: as OpenSSL calls it; the answer is static.
    assert!(!unsafe { key_gettable_params(ptr::null_mut()) }.is_null());
    // SAFETY: OS-8: as OpenSSL calls it.
    assert!(unsafe { key_operation_name(ffi::OSSL_OP_KEYMGMT) }.is_null());
    let mut stored = 1;
    // SAFETY: OS-8: as OpenSSL calls it, `no_store` writable or null.
    let other = unsafe { query_operation(ptr::null_mut(), 0, &raw mut stored) };
    assert!(other.is_null());
    assert_eq!(stored, 0);
    // SAFETY: OS-8: as OpenSSL calls it, `no_store` null.
    let tables = unsafe { query_operation(ptr::null_mut(), ffi::OSSL_OP_KEYMGMT, ptr::null_mut()) };
    assert!(!tables.is_null());
    for data in [key, empty, ptr::null_mut()] {
        // SAFETY: OS-8: keys `key_new` made, each freed once, and null.
        unsafe { key_free(data) };
    }
    drop(ErrorStack::get());
}

/// Verifies: REQ-CRYPTO-286. Technique: partition. Oracle: OpenSSL's own
/// reading (`EVP_PKEY_get_default_digest_name`, `crypto/evp/keymgmt_lib.c`).
/// A forwarded key's default digest, as OpenSSL reads it from the key
/// management, is its curve's by the digest's first name: SHA2-256 for
/// P-256's, SHA2-384 for P-384's, a default and no mandatory one.
#[test]
fn openssl_reads_a_forwarded_key_s_default_digest_as_its_curve_s() {
    for (curve, expected) in [
        (Nid::X9_62_PRIME256V1, c"SHA2-256"),
        (Nid::SECP384R1, c"SHA2-384"),
    ] {
        let group = EcGroup::from_curve_name(curve).expect("the curve");
        let key = PKey::generate_ec(&group).expect("a key");
        let public = PKey::public_key_from_der(&key.public_key_to_der().expect("its public key"))
            .expect("the public key");
        let forwarded =
            ForwardedKey::new(&public, Holder::new(key, Answer::Sign)).expect("forwarded");
        let mut name: [c_char; 32] = [0; 32];
        let (name_at, room) = (name.as_mut_ptr(), name.len());
        // SAFETY: OS-3: the forwarded key is live. OS-6: the buffer with its
        // size.
        let read = unsafe {
            ffi::EVP_PKEY_get_default_digest_name(
                crate::raw::foreign::ForeignType::as_ptr(&forwarded.key),
                name_at,
                room,
            )
        };
        // SAFETY: OS-7: OpenSSL wrote a C string within the buffer.
        let said = unsafe { CStr::from_ptr(name.as_ptr()) };
        assert_eq!((read, said), (1, expected), "{curve:?}");
    }
}

/// Verifies: OS-8, REQ-CRYPTO-286. Technique: partition. Oracle:
/// specification (`provider-signature(7)`). The signature, called as
/// OpenSSL may call it: no context, no key, no digest, a digest of
/// neither, a key without a holder and a digest its holder does not sign
/// with are refused at its start; a signature not begun, no place for its
/// length, content missing, a buffer shorter than the holder's signature
/// and the holder's refusal fail it, the last two said on OpenSSL's
/// errors; no buffer is answered the longest signature's length, and no
/// content is signed as empty.
#[test]
fn the_signature_refuses_a_key_without_its_holder_and_what_it_cannot_sign() {
    use super::{KeyData, digest_sign, digest_sign_init, key_free, signing_free, signing_new};
    let key = generated();
    let holder = Holder::new(key.clone(), Answer::Sign);
    let kept = |forward: Option<Arc<dyn Forward>>| {
        let data = KeyData {
            curve: Some(Curve::P384),
            point: Vec::new(),
            forward,
        };
        Box::into_raw(Box::new(data)).cast::<c_void>()
    };
    let signs = kept(Some(Arc::clone(&holder) as Arc<dyn Forward>));
    let refusing_key = kept(Some(Holder::new(key, Answer::Refuse("refusing here"))));
    let unheld = kept(None);
    // SAFETY: OS-8: as OpenSSL calls it; each freed below by `signing_free`.
    let fresh = || unsafe { signing_new(ptr::null_mut(), ptr::null()) };
    let begun = |signing: *mut c_void, digest: *const c_char, data: *mut c_void| {
        // SAFETY: OS-8: a context `signing_new` made, or null; a key of the
        // key management, or null; a C string, or null.
        unsafe { digest_sign_init(signing, digest, data, ptr::null()) }
    };
    let (signing, sha384) = (fresh(), c"SHA384".as_ptr());
    assert_eq!(begun(ptr::null_mut(), sha384, signs), 0, "no context");
    assert_eq!(begun(signing, sha384, ptr::null_mut()), 0, "no key");
    assert_eq!(begun(signing, ptr::null(), signs), 0, "no digest");
    assert_eq!(
        begun(signing, c"MD5".as_ptr(), signs),
        0,
        "a digest of neither"
    );
    assert_eq!(begun(signing, sha384, unheld), 0, "no holder");
    assert_eq!(
        begun(signing, c"SHA256".as_ptr(), signs),
        0,
        "not its holder's digest"
    );

    let mut length = 0;
    let mut signature = [0; 104];
    let (place, content) = (signature.as_mut_ptr(), b"content");
    let signed =
        |signing: *mut c_void, place: *mut u8, length: *mut usize, size, content: &[u8]| {
            let (bytes, count) = (content.as_ptr(), content.len());
            // SAFETY: OS-8: a context `signing_new` made, or null; places
            // writable for their sizes, or null; the content with its length.
            unsafe { digest_sign(signing, place, length, size, bytes, count) }
        };
    assert_eq!(
        signed(ptr::null_mut(), place, &raw mut length, 104, content),
        0,
        "no context"
    );
    assert_eq!(
        signed(signing, place, &raw mut length, 104, content),
        0,
        "not begun"
    );
    assert_eq!(begun(signing, sha384, signs), 1);
    assert_eq!(
        signed(signing, place, ptr::null_mut(), 104, content),
        0,
        "no length's place"
    );
    assert_eq!(signed(signing, ptr::null_mut(), &raw mut length, 0, &[]), 1);
    assert_eq!(length, 104, "the longest signature of P-384");
    // SAFETY: OS-8: a begun context; content missing where its length says
    // seven bytes.
    let missing = unsafe { digest_sign(signing, place, &raw mut length, 104, ptr::null(), 7) };
    assert_eq!(missing, 0, "content missing");
    assert_eq!(
        signed(signing, place, &raw mut length, 104, &[]),
        1,
        "no content"
    );
    assert_eq!(holder.asked().last(), Some(&(Digest::Sha384, Vec::new())));
    assert_eq!(
        signed(signing, place, &raw mut length, 8, content),
        0,
        "a short buffer"
    );
    let said = ErrorStack::get().to_string();
    assert!(
        said.contains("longer than the 8 the key's curve allows"),
        "{said}"
    );
    let refusing = fresh();
    assert_eq!(begun(refusing, sha384, refusing_key), 1);
    assert_eq!(
        signed(refusing, place, &raw mut length, 104, content),
        0,
        "refusing"
    );
    let said = ErrorStack::get().to_string();
    assert!(said.contains("refusing here"), "{said}");
    for made in [signing, refusing, ptr::null_mut()] {
        // SAFETY: OS-8: contexts `signing_new` made, each freed once, and
        // null.
        unsafe { signing_free(made) };
    }
    for data in [signs, refusing_key, unheld] {
        // SAFETY: OS-8: keys of the key management's form, each freed once.
        unsafe { key_free(data) };
    }
}
