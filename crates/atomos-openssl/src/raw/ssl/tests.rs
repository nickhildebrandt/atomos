// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/ssl/test/mod.rs`, `src/ssl/test/server.rs`; over a
//! pair of connected sockets.
//!
//! The tests of TLS: a context's settings, each refused where OpenSSL
//! refuses it; handshakes between a client and a server of this crate over
//! a pair of connected sockets, the peer's certificate and name verified or
//! refused; and the BIO over a scripted stream, whose every failure --
//! an error, a stall, an end, a count beyond its buffer, a panic -- comes
//! back to the caller as what it was.

#![cfg(test)]

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};

use crate::error::ErrorStack;
use crate::ex_data::Index;
use crate::pkey::{PKey, Private};
use crate::raw::foreign::ForeignType;
use crate::raw::sys as ffi;
use crate::ssl::{
    Error, MidHandshakeSslStream, ShutdownResult, Ssl, SslAcceptor, SslAcceptorBuilder,
    SslConnector, SslContext, SslContextBuilder, SslMethod, SslOptions, SslSessionCacheMode,
    SslStream, SslVerifyMode, SslVersion, Unagreed, Unfinished, callbacks, new_index,
};
use crate::x509::X509;
use crate::x509::store::X509StoreBuilder;

/// The certificate a server presents: `foobar.com`'s, by the root below.
const CERTIFICATE: &[u8] = include_bytes!("../../../tests/fixtures/tls/cert.pem");
/// The certificate's private key, RSA of 2048 bits.
const KEY: &[u8] = include_bytes!("../../../tests/fixtures/tls/key.pem");
/// The root that issued the certificate.
const ROOT: &[u8] = include_bytes!("../../../tests/fixtures/tls/root-ca.pem");
/// The root's file, as a context loads it.
const ROOT_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/tls/root-ca.pem"
);

fn certificate() -> X509 {
    X509::from_pem(CERTIFICATE).expect("the fixture certificate")
}

fn key() -> PKey<Private> {
    PKey::private_key_from_pem(KEY).expect("the fixture key")
}

fn root() -> X509 {
    X509::from_pem(ROOT).expect("the fixture root")
}

/// A server's context presenting the fixture certificate.
fn presenting() -> SslContextBuilder {
    let mut context = SslContextBuilder::new(SslMethod::tls_server()).expect("a server's context");
    context
        .set_certificate(&certificate())
        .expect("its certificate");
    context.set_private_key(&key()).expect("its key");
    context
}

/// A client's context that trusts the fixture root and verifies the peer.
fn trusting() -> SslContextBuilder {
    let mut context = SslContextBuilder::new(SslMethod::tls_client()).expect("a client's context");
    context.set_ca_file(ROOT_FILE).expect("the root");
    context.set_verify(SslVerifyMode::PEER);
    context
}

/// A pair of connected sockets.
fn pair() -> (UnixStream, UnixStream) {
    UnixStream::pair().expect("a pair of sockets")
}

/// The session a handshake left and whether it waits for its stream; or,
/// where the session was never set up, OpenSSL's errors.
fn midway<S>(unfinished: Unfinished<S>) -> Result<(bool, MidHandshakeSslStream<S>), ErrorStack> {
    match unfinished {
        Unfinished::WouldBlock(midway) => Ok((true, midway)),
        Unfinished::Failure(midway) => Ok((false, midway)),
        Unfinished::SetupFailure(stack) => Err(stack),
    }
}

/// The kind of the I/O error under `error`, if one is.
fn kind(error: &Error) -> Option<io::ErrorKind> {
    use std::error::Error as _;
    error
        .source()
        .and_then(|source| source.downcast_ref::<io::Error>())
        .map(io::Error::kind)
}

/// What the serving thread answers: what `serve` answered, or the
/// handshake that did not finish.
type Served<T> = JoinHandle<Result<T, Unfinished<UnixStream>>>;

/// The client's end of a pair of connected sockets; the other end served
/// on a thread by a session of `context`, its handshake and then `serve`.
/// Either side that fails drops its end, so the other sees the end of the
/// stream rather than waiting.
fn serving<T: Send + 'static>(
    context: SslContext,
    serve: impl FnOnce(&mut SslStream<UnixStream>) -> T + Send + 'static,
) -> (UnixStream, Served<T>) {
    let (client, server) = pair();
    let handle = thread::spawn(move || {
        Ssl::new(&context)
            .expect("a server's session")
            .accept(server)
            .map(|mut stream| serve(&mut stream))
    });
    (client, handle)
}

/// What a greeting server answers: whether the greeting was written, and
/// its two shutdowns.
type Greeted = (
    io::Result<()>,
    Result<ShutdownResult, Error>,
    Result<ShutdownResult, Error>,
);

/// A server that says `hello`, closes, and waits for the client's close:
/// it answers its two shutdowns.
fn greeting(context: SslContext) -> (UnixStream, Served<Greeted>) {
    serving(context, |stream| {
        let written = stream.write_all(b"hello");
        (written, stream.shutdown(), stream.shutdown())
    })
}

mod context {
    use super::{
        ErrorStack, Path, ROOT_FILE, SslContextBuilder, SslMethod, SslOptions, SslSessionCacheMode,
        SslVersion, certificate, key,
    };
    use crate::ec::EcGroup;
    use crate::error::Refusal;
    use crate::nid::Nid;
    use crate::pkey::PKey;

    fn client() -> SslContextBuilder {
        SslContextBuilder::new(SslMethod::tls_client()).expect("a client's context")
    }

    /// The error OpenSSL queued, its text.
    fn said(stack: &ErrorStack) -> String {
        stack.to_string()
    }

    /// Verifies: REQ-CRYPTO-278. Technique: state-transition. Oracle: specification.
    #[test]
    fn an_option_is_added_and_the_options_now_set_are_answered() {
        let mut context = client();
        let set = context.set_options(SslOptions::NO_TICKET);
        assert!(set.contains(SslOptions::NO_TICKET));
        let set = context.set_options(SslOptions::NO_COMPRESSION);
        assert!(
            set.contains(SslOptions::NO_TICKET | SslOptions::NO_COMPRESSION),
            "none is cleared"
        );
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn a_list_naming_nothing_openssl_has_is_refused() {
        let mut context = client();
        assert!(context.set_cipher_list("NO-SUCH-CIPHER").is_err());
        assert!(context.set_ciphersuites("TLS_NO_SUCH_SUITE").is_err());
        assert!(context.set_groups_list("no-such-group").is_err());
        assert!(
            context
                .set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256")
                .is_ok()
        );
        assert!(context.set_ciphersuites("TLS_AES_128_GCM_SHA256").is_ok());
        assert!(context.set_groups_list("X25519:P-256").is_ok());
    }

    /// Verifies: OS-7, REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    ///
    /// A string with a NUL inside, which OpenSSL would read up to the NUL
    /// alone, is refused before OpenSSL reads it.
    #[test]
    fn a_string_holding_a_nul_is_refused_before_openssl_reads_it() {
        let mut context = client();
        let refused = context
            .set_cipher_list("DEFAULT\0:eNULL")
            .expect_err("a NUL");
        assert!(
            matches!(refused.refusal(), Some(Refusal::InteriorNul(_))),
            "{}",
            said(&refused)
        );
        assert!(
            context
                .set_ciphersuites("TLS_AES_128_GCM_SHA256\0")
                .is_err()
        );
        assert!(context.set_groups_list("X25519\0").is_err());
        assert!(context.set_ca_file("root\0.pem").is_err());
        assert!(
            context
                .load_verify_locations(None, Some(Path::new("certs\0")))
                .is_err()
        );
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn trusted_certificates_are_loaded_from_a_file_or_a_directory() {
        let mut context = client();
        assert!(context.set_ca_file(ROOT_FILE).is_ok());
        let missing = context.set_ca_file("/nonexistent/root.pem");
        assert!(missing.is_err(), "a file that is not there is refused");
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls");
        assert!(
            context
                .load_verify_locations(None, Some(&directory))
                .is_ok()
        );
        assert!(
            context
                .load_verify_locations(Some(Path::new(ROOT_FILE)), Some(&directory))
                .is_ok()
        );
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_that_is_not_the_certificate_s_fails_the_check() {
        let mut context = SslContextBuilder::new(SslMethod::tls_server()).expect("a context");
        context
            .set_certificate(&certificate())
            .expect("the certificate");
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        let other = PKey::generate_ec(&group).expect("a key");
        context.set_private_key(&other).expect("a key, whichever");
        assert!(context.check_private_key().is_err(), "another key");
        context
            .set_private_key(&key())
            .expect("the certificate's key");
        assert!(context.check_private_key().is_ok(), "the certificate's key");
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn a_version_bound_takes_a_version_or_none_and_refuses_a_number_that_is_none() {
        let mut context = client();
        assert!(
            context
                .set_min_proto_version(Some(SslVersion::TLS1_2))
                .is_ok()
        );
        assert!(
            context
                .set_max_proto_version(Some(SslVersion::TLS1_3))
                .is_ok()
        );
        assert!(context.set_min_proto_version(None).is_ok());
        assert!(context.set_max_proto_version(None).is_ok());
        assert!(context.set_min_proto_version(Some(SslVersion(1))).is_err());
        assert!(context.set_max_proto_version(Some(SslVersion(1))).is_err());
    }

    /// Verifies: REQ-CRYPTO-278. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_session_cache_mode_set_answers_the_one_before() {
        let mut context = SslContextBuilder::new(SslMethod::tls_server()).expect("a context");
        let before = context.set_session_cache_mode(SslSessionCacheMode::OFF);
        assert_eq!(before.bits(), 2, "OpenSSL's default, SSL_SESS_CACHE_SERVER");
        let before = context.set_session_cache_mode(SslSessionCacheMode::OFF);
        assert_eq!(before, SslSessionCacheMode::OFF);
    }

    /// Verifies: REQ-CRYPTO-278. Technique: boundary. Oracle: specification.
    #[test]
    fn the_security_level_decides_whether_a_key_is_strong_enough() {
        let mut context = SslContextBuilder::new(SslMethod::tls_server()).expect("a context");
        context.set_security_level(5);
        assert!(
            context.set_certificate(&certificate()).is_err(),
            "RSA of 2048 bits is below level 5's 256 bits of security"
        );
        context.set_security_level(0);
        assert!(context.set_certificate(&certificate()).is_ok());
        assert!(context.set_num_tickets(0).is_ok());
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_context_and_a_method_show_what_they_are() {
        let context = client().build();
        assert_eq!(format!("{context:?}"), "SslContext { .. }");
        let borrowed: &crate::ssl::SslContextRef = &context;
        assert_eq!(format!("{borrowed:?}"), "SslContextRef { .. }");
        assert!(format!("{:?}", SslMethod::tls_server()).starts_with("SslMethod("));
        assert!(format!("{:?}", client()).starts_with("SslContextBuilder("));
    }
}

mod handshake {
    use std::error::Error as _;

    use super::{
        Arc, AssertUnwindSafe, AtomicBool, Error, ErrorStack, ForeignType, Ordering, ROOT_FILE,
        Read, ShutdownResult, Ssl, SslAcceptor, SslAcceptorBuilder, SslConnector,
        SslContextBuilder, SslMethod, SslVerifyMode, SslVersion, Unfinished, Write,
        X509StoreBuilder, callbacks, catch_unwind, certificate, ffi, greeting, key, midway, pair,
        presenting, root, serving, trusting,
    };
    use crate::pkey::PKey;
    use crate::sign::tests::openssl;
    use crate::ssl::{SslMode, Unshared};
    use crate::x509::{X509, X509VerifyResult};

    fn connector() -> SslConnector {
        let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a connector");
        builder.set_ca_file(ROOT_FILE).expect("the root");
        builder.build()
    }

    /// Verifies: REQ-CRYPTO-278. Technique: scenario. Oracle: specification.
    #[test]
    fn a_client_trusting_the_root_connects_and_reads_until_the_server_closes() {
        let (socket, server) = greeting(presenting().build());
        let mut stream = connector()
            .connect("foobar.com", socket)
            .expect("a session");
        let mut said = String::new();
        stream
            .read_to_string(&mut said)
            .expect("the greeting, to the close");
        assert_eq!(said, "hello");
        let ssl = stream.ssl();
        assert_eq!(ssl.verify_result(), X509VerifyResult::OK);
        assert_eq!(ssl.version_str(), "TLSv1.3");
        assert!(!ssl.session_reused(), "a first connection resumes nothing");
        let cipher = ssl.current_cipher().expect("a cipher");
        assert!(cipher.name().starts_with("TLS_AES_"), "{}", cipher.name());
        assert_eq!(format!("{cipher:?}"), cipher.name());
        let peer = ssl.peer_certificate().expect("the server's certificate");
        assert_eq!(
            peer.to_der().expect("DER"),
            certificate().to_der().expect("DER")
        );
        let chain = ssl.peer_cert_chain().expect("the server's chain");
        assert_eq!(chain.len(), 1, "the leaf alone");
        assert!(format!("{stream:?}").contains("verify_result"));
        assert_eq!(
            stream.shutdown().expect("the client's close"),
            ShutdownResult::Received
        );
        let (written, first, second) = server.join().expect("the server").expect("its handshake");
        assert!(written.is_ok(), "the greeting was written");
        assert_eq!(first.expect("the server's close"), ShutdownResult::Sent);
        assert_eq!(
            second.expect("the client's close, come"),
            ShutdownResult::Received
        );
    }

    /// Verifies: REQ-CRYPTO-276. Technique: fault-injection. Oracle: specification.
    ///
    /// An error another call left on the thread's queue is not the next
    /// session call's: the server's close is read as the close, not as a
    /// refusal the stale error would make of it -- and a refusal of the
    /// peer is read as one, never as the stream's end.
    #[test]
    fn an_error_left_on_the_queue_is_not_taken_for_a_session_s() {
        let (socket, server) = greeting(presenting().build());
        let mut stream = connector()
            .connect("foobar.com", socket)
            .expect("a session");
        let junk = b"no certificate";
        let mut at = junk.as_ptr();
        // SAFETY: OS-3, OS-6: `at` points to the 14 bytes of `junk`, which
        // `d2i_X509` reads no further than the length given; it answers
        // null for them, and queues its errors, which are left there.
        let read = unsafe { ffi::d2i_X509(std::ptr::null_mut(), &raw mut at, 14) };
        assert!(read.is_null(), "junk is no certificate");
        let mut said = String::new();
        stream
            .read_to_string(&mut said)
            .expect("the greeting, to the close");
        assert_eq!(said, "hello");
        assert_eq!(
            stream.shutdown().expect("the client's close"),
            ShutdownResult::Received
        );
        drop(server.join().expect("the server"));
    }

    /// The records a client of `read_ahead` holds after its first read of
    /// a server that wrote `one` and `two` in a record each before the
    /// read, and what its two reads handed over: whether it held more
    /// after each.
    fn read_after_two_records(read_ahead: bool) -> Vec<(String, bool)> {
        let (written, writing) = std::sync::mpsc::channel();
        let (done, ending) = std::sync::mpsc::channel::<()>();
        // Nothing after the two records, not its close, until the client
        // has read them.
        let (socket, server) = serving(presenting().build(), move |stream| {
            stream.write_all(b"one").expect("the first record");
            stream.write_all(b"two").expect("the second record");
            let _ = written.send(());
            let _ = ending.recv();
        });
        let mut context = trusting();
        context.set_read_ahead(read_ahead);
        let mut session = Ssl::new(&context.build()).expect("a session");
        session.set_hostname("foobar.com").expect("the name");
        let mut stream = session.connect(socket).expect("a session");
        writing.recv().expect("both records written");
        let read = (0..2)
            .map(|_| {
                let mut room = [0; 16];
                let count = stream.read(&mut room).expect("a record");
                let said = String::from_utf8_lossy(&room[..count]).into_owned();
                (said, stream.ssl().has_pending())
            })
            .collect();
        drop((done, stream));
        let _ = server.join().expect("the server");
        read
    }

    /// Verifies: decision 0381 §6 (a TLS record a read), REQ-CRYPTO-278.
    /// Technique: metamorphic, the same records read with and without
    /// read-ahead. Oracle: specification (`SSL_CTX_set_read_ahead(3)`,
    /// `SSL_has_pending(3)`).
    ///
    /// A session that reads ahead hands over one record a read and holds
    /// the next, read with the first, which it says it holds; one that does
    /// not reads the next from its stream, and holds nothing between.
    #[test]
    fn a_session_reading_ahead_holds_the_next_record_and_says_so() {
        let one = |held| (String::from("one"), held);
        let two = |held| (String::from("two"), held);
        assert_eq!(read_after_two_records(true), [one(true), two(false)]);
        assert_eq!(read_after_two_records(false), [one(false), two(false)]);
    }

    /// Verifies: REQ-CRYPTO-278. Technique: scenario. Oracle: relation.
    #[test]
    fn a_read_without_automatic_retry_goes_on_past_the_session_tickets() {
        let (socket, server) = greeting(presenting().build());
        let context = trusting();
        // SAFETY: OS-3: the context is live and ours; the control reads no
        // pointer.
        unsafe {
            ffi::SSL_CTX_ctrl(
                context.as_ptr(),
                // ssl.h's `SSL_CTRL_CLEAR_MODE`, which the binding sends
                // nowhere else.
                78,
                SslMode::AUTO_RETRY.bits(),
                std::ptr::null_mut(),
            );
        }
        let mut session = Ssl::new(&context.build()).expect("a session");
        session.set_hostname("foobar.com").expect("the name");
        let mut stream = session.connect(socket).expect("a session");
        let mut said = String::new();
        stream
            .read_to_string(&mut said)
            .expect("the greeting, past the tickets");
        assert_eq!(said, "hello");
        stream.write_all(b"bye").expect("written past the tickets");
        drop(stream);
        let _ = server.join().expect("the server");
    }

    /// Verifies: REQ-CRYPTO-278. Technique: scenario. Oracle: specification.
    #[test]
    fn a_server_presents_its_chain_after_its_certificate() {
        let mut context = presenting();
        context
            .add_extra_chain_cert(root())
            .expect("the root in the chain");
        let (socket, server) = greeting(context.build());
        let stream = connector()
            .connect("foobar.com", socket)
            .expect("a session");
        let chain = stream.ssl().peer_cert_chain().expect("the chain");
        assert_eq!(chain.len(), 2, "the leaf and the root");
        drop(stream);
        let _ = server.join().expect("the server");
    }

    /// Verifies: REQ-CRYPTO-278, REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_client_that_does_not_trust_the_server_fails_with_the_verdict() {
        let (socket, server) = greeting(presenting().build());
        let mut context = SslContextBuilder::new(SslMethod::tls_client()).expect("a context");
        context.set_verify(SslVerifyMode::PEER);
        let session = Ssl::new(&context.build()).expect("a session");
        let unfinished = session.connect(socket).expect_err("an untrusted server");
        assert_eq!(unfinished.to_string(), "the TLS handshake failed");
        let (waits, midway) = midway(unfinished).expect("the session, failed");
        assert!(!waits);
        assert_ne!(midway.ssl().verify_result(), X509VerifyResult::OK);
        let stopped = midway.to_string();
        assert!(stopped.starts_with("the TLS handshake stopped in the state \""));
        assert!(
            stopped.ends_with(": unable to get local issuer certificate"),
            "the verdict follows: {stopped}"
        );
        assert!(matches!(midway.error(), Error::Refused(_)));
        assert!(midway.source().is_some(), "OpenSSL's refusal is the cause");
        assert!(matches!(midway.into_error(), Error::Refused(_)));
        assert!(
            server.join().expect("the server").is_err(),
            "the server's handshake fails too"
        );
    }

    /// Verifies: REQ-CRYPTO-278. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_name_the_certificate_does_not_have_is_refused_unless_unchecked() {
        let (socket, server) = greeting(presenting().build());
        assert!(
            connector().connect("bogus.com", socket).is_err(),
            "another name"
        );
        assert!(server.join().expect("the server").is_err());
        let (socket, server) = greeting(presenting().build());
        let mut configured = connector().configure().expect("a session");
        configured.set_verify_hostname(false);
        configured.set_use_server_name_indication(false);
        assert_eq!(
            configured.verify_result(),
            X509VerifyResult::OK,
            "read through it"
        );
        let accepted = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&accepted);
        configured.set_verify_callback(SslVerifyMode::PEER, move |preverified, _| {
            seen.store(preverified, Ordering::SeqCst);
            preverified
        });
        assert!(
            configured.connect("bogus.com", socket).is_ok(),
            "the name unchecked"
        );
        assert!(
            accepted.load(Ordering::SeqCst),
            "the callback, set through it, ran"
        );
        drop(server);
    }

    /// In `at`, made by OpenSSL's own command: a root, `root.crt`, and two
    /// leaves of one key, `leaf.key`, that it signs for `localhost` --
    /// `named.crt`, which carries the name as a DNS name among its subject
    /// alternative names, and `common.crt`, which carries it as its
    /// subject's Common Name alone, as both do.
    fn leaves(at: &std::path::Path) {
        openssl(
            at,
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                "root.key",
                "-out",
                "root.crt",
                "-days",
                "2",
                "-subj",
                "/CN=a test's root",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign",
            ],
        );
        openssl(
            at,
            &[
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                "leaf.key",
                "-out",
                "leaf.csr",
                "-subj",
                "/CN=localhost",
            ],
        );
        std::fs::write(at.join("named.ext"), "subjectAltName=DNS:localhost\n").expect("written");
        for (leaf, more) in [
            ("named.crt", &["-extfile", "named.ext"][..]),
            ("common.crt", &[]),
        ] {
            let mut arguments = vec![
                "x509",
                "-req",
                "-in",
                "leaf.csr",
                "-CA",
                "root.crt",
                "-CAkey",
                "root.key",
                "-CAcreateserial",
                "-days",
                "2",
                "-out",
                leaf,
            ];
            arguments.extend_from_slice(more);
            openssl(at, &arguments);
        }
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: reference.
    ///
    /// A leaf that names the server among its subject alternative names and one of the same key and
    /// root that names it in its Common Name alone, both made by OpenSSL's own command: the second
    /// refused, as RFC 9525 has a client never seek a match in the Common Name (section 2 and
    /// Appendix A).
    #[test]
    fn a_server_named_by_its_common_name_alone_is_refused() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        leaves(at);
        let read = |file: &str| std::fs::read(at.join(file)).expect("made");
        for (leaf, named) in [("named.crt", true), ("common.crt", false)] {
            let mut context =
                SslContextBuilder::new(SslMethod::tls_server()).expect("a server's context");
            context
                .set_certificate(&X509::from_pem(&read(leaf)).expect("the leaf"))
                .expect("its certificate");
            context
                .set_private_key(&PKey::private_key_from_pem(&read("leaf.key")).expect("its key"))
                .expect("its key");
            let (socket, server) = greeting(context.build());
            let mut client = SslConnector::builder(SslMethod::tls_client()).expect("a connector");
            client.set_ca_file(at.join("root.crt")).expect("the root");
            let connected = client.build().connect("localhost", socket);
            if named {
                drop(connected.expect("a server its root names"));
            } else {
                let (_, midway) =
                    midway(connected.expect_err("refused")).expect("the session, failed");
                assert_eq!(
                    midway.ssl().verify_result().error_string(),
                    "hostname mismatch",
                    "{leaf}"
                );
            }
            drop(server.join().expect("the server"));
        }
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn an_address_is_checked_against_the_certificate_and_never_sent_as_a_name() {
        let (socket, server) = greeting(presenting().build());
        let refused = connector()
            .connect("127.0.0.1", socket)
            .expect_err("no address in it");
        let (_, midway) = midway(refused).expect("the session, failed");
        let verdict = midway.ssl().verify_result().error_string();
        assert_eq!(verdict, "IP address mismatch");
        assert!(server.join().expect("the server").is_err());
        let (socket, server) = greeting(presenting().build());
        let mut configured = connector().configure().expect("a session");
        configured.set_verify_hostname(false);
        assert!(
            configured.connect("127.0.0.1", socket).is_ok(),
            "the address unchecked"
        );
        drop(server);
    }

    /// Verifies: OS-7, REQ-CRYPTO-275. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_name_that_cannot_be_set_fails_the_setup() {
        let (socket, _server) = greeting(presenting().build());
        let unfinished = connector().connect("foo\0bar", socket).expect_err("a NUL");
        assert!(matches!(unfinished, Unfinished::SetupFailure(_)));
        assert_eq!(
            unfinished.to_string(),
            "the TLS session could not be set up"
        );
        let stack = unfinished
            .source()
            .and_then(|source| source.downcast_ref::<ErrorStack>());
        assert!(stack.is_some(), "OpenSSL's errors are the cause");
        assert!(midway(unfinished).is_err(), "no session was left");
        let long = "a".repeat(300);
        let (socket, _server) = greeting(presenting().build());
        let mut configured = connector().configure().expect("a session");
        configured.set_verify_hostname(false);
        let refused = configured
            .connect(&long, socket)
            .expect_err("a name over 255 bytes");
        assert!(matches!(refused, Unfinished::SetupFailure(_)));
    }

    /// A server of Mozilla's configuration `of`, and whether a client that
    /// speaks TLS 1.2 at the most connects to it, by which cipher.
    fn twelve(of: fn(SslMethod) -> Result<SslAcceptorBuilder, ErrorStack>) -> Option<String> {
        let mut acceptor = of(SslMethod::tls_server()).expect("an acceptor");
        acceptor.set_private_key(&key()).expect("its key");
        acceptor
            .set_certificate(&certificate())
            .expect("its certificate");
        let acceptor = acceptor.build();
        let (socket, server) = pair();
        let serving = std::thread::spawn(move || acceptor.accept(server).map(drop).is_ok());
        let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a connector");
        builder.set_ca_file(ROOT_FILE).expect("the root");
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .expect("TLS 1.2");
        let connected = builder.build().connect("foobar.com", socket).ok();
        let cipher = connected
            .as_ref()
            .and_then(|stream| stream.ssl().current_cipher())
            .map(|cipher| cipher.name().to_owned());
        drop(connected);
        let _ = serving.join().expect("the server");
        cipher
    }

    /// The modern acceptor narrowed to TLS 1.2 and a key agreed by ECDHE:
    /// how a server that must speak TLS 1.2 is made, with no group of
    /// finite-field Diffie-Hellman to load.
    fn narrowed(method: SslMethod) -> Result<SslAcceptorBuilder, ErrorStack> {
        let mut acceptor = SslAcceptor::mozilla_modern_v5(method)?;
        acceptor.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        acceptor.set_cipher_list("ECDHE+AESGCM")?;
        Ok(acceptor)
    }

    /// Verifies: REQ-CRYPTO-278. Technique: scenario. Oracle: specification.
    #[test]
    fn a_modern_server_narrowed_to_tls_1_2_speaks_it_with_ecdhe() {
        let cipher = twelve(narrowed).expect("TLS 1.2 is spoken");
        assert!(cipher.starts_with("ECDHE-RSA-"), "{cipher}");
    }

    /// The group a client that offers `groups` and `ciphers` alone, at
    /// `newest` at the most, agrees with a server of the fixture's, as the
    /// client's session names it.
    fn agreed(groups: &str, ciphers: &str, newest: SslVersion) -> Option<String> {
        let (socket, server) = serving(presenting().build(), |_| ());
        let mut client = trusting();
        client.set_groups_list(groups).expect("the groups");
        client.set_cipher_list(ciphers).expect("the ciphers");
        client
            .set_max_proto_version(Some(newest))
            .expect("the version");
        let stream = Ssl::new(&client.build())
            .expect("a session")
            .connect(socket)
            .expect("a handshake");
        let group = stream.ssl().group_name().map(str::to_owned);
        drop(stream);
        server.join().expect("the server").expect("its handshake");
        group
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn the_group_a_key_was_agreed_in_is_named_by_the_session() {
        // Decided by: RFC 9846 4.3.7 and 4.3.8, RFC 8422 5.1.1 (TLS 1.2) --
        // a client that offers one group agrees in that one -- by the names
        // OpenSSL's table of groups gives (`openssl list -tls-groups`).
        for (groups, ciphers, newest, named) in [
            (
                "X25519MLKEM768",
                "DEFAULT",
                SslVersion::TLS1_3,
                Some("X25519MLKEM768"),
            ),
            ("X25519", "DEFAULT", SslVersion::TLS1_3, Some("x25519")),
            ("P-384", "DEFAULT", SslVersion::TLS1_3, Some("secp384r1")),
            // TLS 1.2's ephemeral exchange agrees in a curve too.
            (
                "P-256",
                "ECDHE+AESGCM",
                SslVersion::TLS1_2,
                Some("secp256r1"),
            ),
            // TLS 1.2's key transport by RSA agrees in none.
            ("P-256", "AES128-GCM-SHA256", SslVersion::TLS1_2, None),
        ] {
            assert_eq!(
                agreed(groups, ciphers, newest).as_deref(),
                named,
                "{groups} {ciphers} {newest:?}"
            );
        }
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn the_modern_server_refuses_a_client_of_tls_1_2() {
        assert_eq!(twelve(SslAcceptor::mozilla_modern_v5), None);
    }

    /// What each end of a handshake that failed says the two did not
    /// share: a client of `groups` at TLS 1.3 at the least meeting a server
    /// of the fixture's of `server_groups` at `server_newest` at the most.
    fn unshared(
        groups: &str,
        server_groups: &str,
        server_newest: SslVersion,
    ) -> (Option<Unshared>, Option<Unshared>) {
        let mut server = presenting();
        server.set_groups_list(server_groups).expect("its groups");
        server
            .set_max_proto_version(Some(server_newest))
            .expect("its version");
        let (socket, serving_thread) = serving(server.build(), |_| ());
        let mut client = trusting();
        client.set_groups_list(groups).expect("the groups");
        client
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .expect("the version");
        let refused = Ssl::new(&client.build())
            .expect("a session")
            .connect(socket)
            .expect_err("nothing in common");
        let (_, client) = midway(refused).expect("the session was set up");
        let Err(refused) = serving_thread.join().expect("the server") else {
            panic!("the server's handshake completed");
        };
        let (_, server) = midway(refused).expect("the server's session was set up");
        (client.error().unshared(), server.error().unshared())
    }

    /// Verifies: REQ-CRYPTO-275, M4.15. Technique: partition. Oracle: specification.
    #[test]
    fn each_end_of_a_failed_handshake_says_what_the_two_did_not_share() {
        // Oracle: RFC 9846 section 4.2.1 -- a server that finds no group in
        // common ends with handshake_failure (40); and appendix E -- one that
        // finds no version in common with protocol_version (70). The server
        // says what it found missing, the client the alert it was sent.
        assert_eq!(
            unshared("X25519MLKEM768", "X25519", SslVersion::TLS1_3),
            (Some(Unshared::Alert(40)), Some(Unshared::Group))
        );
        assert_eq!(
            unshared("X25519MLKEM768:X25519", "X25519", SslVersion::TLS1_2),
            (Some(Unshared::Alert(70)), Some(Unshared::Version))
        );
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_failure_that_is_no_refusal_of_the_peer_s_offer_says_nothing_unshared() {
        let (socket, server) = pair();
        drop(server);
        let refused = Ssl::new(&trusting().build())
            .expect("a session")
            .connect(socket)
            .expect_err("the server is gone");
        let (_, midway) = midway(refused).expect("the session was set up");
        assert_eq!(midway.error().unshared(), None);
        assert_eq!(Error::Closed.unshared(), None);
    }

    /// Verifies: REQ-CRYPTO-278. Technique: scenario. Oracle: relation.
    #[test]
    fn an_acceptor_accepts_a_client_and_names_its_context() {
        let mut acceptor =
            SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).expect("an acceptor");
        acceptor.set_private_key(&key()).expect("its key");
        acceptor
            .set_certificate(&certificate())
            .expect("its certificate");
        assert!(
            acceptor.check_private_key().is_ok(),
            "read through the builder"
        );
        let acceptor = acceptor.build();
        let session = Ssl::new(acceptor.context());
        assert!(session.is_ok(), "a session of the acceptor's context");
        let (socket, server) = pair();
        let serving = std::thread::spawn(move || {
            acceptor
                .accept(server)
                .is_ok_and(|mut stream| stream.write_all(b"hi").is_ok())
        });
        let unpresenting = SslConnector::builder(SslMethod::tls_client()).expect("a connector");
        assert!(
            unpresenting.check_private_key().is_err(),
            "no key, no certificate"
        );
        let connector = connector();
        assert!(Ssl::new(connector.context()).is_ok());
        let mut stream = connector.connect("foobar.com", socket).expect("a session");
        let mut said = [0; 2];
        stream.read_exact(&mut said).expect("its word");
        assert_eq!(&said, b"hi");
        assert!(serving.join().expect("the server"));
    }

    /// Verifies: REQ-CRYPTO-278. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_verification_callback_decides_over_openssl_s_checks() {
        let doubted = Arc::new(AtomicBool::new(false));
        let (socket, server) = greeting(presenting().build());
        let mut session = Ssl::new(
            &SslContextBuilder::new(SslMethod::tls_client())
                .expect("a context")
                .build(),
        )
        .expect("a session");
        let seen = Arc::clone(&doubted);
        session.set_verify_callback(SslVerifyMode::PEER, move |preverified, context| {
            seen.fetch_or(!preverified, Ordering::SeqCst);
            context.current_cert().is_some()
        });
        assert!(
            session.connect(socket).is_ok(),
            "the callback accepts the untrusted"
        );
        assert!(
            doubted.load(Ordering::SeqCst),
            "OpenSSL's own checks failed the untrusted root"
        );
        drop(server);
        let (socket, server) = greeting(presenting().build());
        let mut session = Ssl::new(&trusting().build()).expect("a session");
        session.set_verify_callback(SslVerifyMode::PEER, |preverified, _| !preverified);
        session.set_verify_callback(SslVerifyMode::PEER, |_, _| false);
        assert!(
            session.connect(socket).is_err(),
            "the callback refuses the trusted"
        );
        assert!(server.join().expect("the server").is_err());
    }

    /// Verifies: REQ-CRYPTO-278, OS-8. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_session_whose_callback_was_not_kept_refuses_every_certificate() {
        let (socket, server) = greeting(presenting().build());
        let session = Ssl::new(&trusting().build()).expect("a session");
        // SAFETY: OS-3, OS-8: the session is live and ours, and the callback
        // the crate's; no closure is kept for it, which is what is tested.
        unsafe {
            ffi::SSL_set_verify(
                session.as_ptr(),
                SslVerifyMode::PEER.bits(),
                Some(callbacks::verify),
            );
        }
        assert!(
            session.connect(socket).is_err(),
            "refused though the root is trusted"
        );
        assert!(server.join().expect("the server").is_err());
    }

    /// Verifies: OS-4. Technique: partition. Oracle: observation.
    ///
    /// A callback reads, once OpenSSL found the peer's certificate valid,
    /// the chain it built -- the peer's own first, the trusted root last --
    /// and refuses it by the result it sets: the handshake ends with that
    /// result, and the peer hears TLS's `certificate_revoked` alert.
    #[test]
    fn a_callback_refuses_a_verified_chain_as_revoked_and_the_peer_hears_it() {
        let (socket, server) = greeting(presenting().build());
        let mut session = Ssl::new(&trusting().build()).expect("a session");
        let read = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&read);
        session.set_verify_callback(SslVerifyMode::PEER, move |preverified, context| {
            if !preverified || context.error_depth() != 0 {
                return preverified;
            }
            let chain = context.chain().expect("the chain built");
            seen.lock().expect("the chain's names").extend(
                chain
                    .iter()
                    .map(|certificate| certificate.subject_name().to_der().expect("a name")),
            );
            context.set_error(X509VerifyResult::CERT_REVOKED);
            false
        });
        let refused = session.connect(socket).map(|_| ()).expect_err("refused");
        let (_, asked) = midway(refused).expect("a handshake begun");
        assert_eq!(asked.ssl().verify_result(), X509VerifyResult::CERT_REVOKED);
        let names = read.lock().expect("the chain's names").clone();
        assert_eq!(
            names,
            [
                certificate().subject_name().to_der().expect("a name"),
                root().subject_name().to_der().expect("a name"),
            ]
        );
        let heard = server
            .join()
            .expect("the server")
            .map(|_| ())
            .expect_err("refused");
        let (_, server_side) = midway(heard).expect("a handshake begun");
        let alert = match server_side.error() {
            Error::Refused(stack) => stack.to_string(),
            other => panic!("refused by the alert, not {other}"),
        };
        assert!(alert.contains("certificate revoked"), "{alert}");
    }

    /// Verifies: OS-8, REQ-CRYPTO-276. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_verification_callback_s_panic_refuses_and_resumes_in_the_caller() {
        let (socket, server) = greeting(presenting().build());
        let mut session = Ssl::new(&trusting().build()).expect("a session");
        session.set_verify_callback(SslVerifyMode::PEER, |_, _| panic!("the callback panics"));
        let caught = catch_unwind(AssertUnwindSafe(move || session.connect(socket).is_ok()));
        let panic = caught.expect_err("the panic resumed");
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"the callback panics"));
        assert!(
            server.join().expect("the server").is_err(),
            "the certificate was refused"
        );
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn a_verify_store_or_the_context_s_own_store_decides_what_is_trusted() {
        let mut roots = X509StoreBuilder::new().expect("a store");
        roots.add_cert(root()).expect("the root");
        let mut context = SslContextBuilder::new(SslMethod::tls_client()).expect("a context");
        context.set_verify(SslVerifyMode::PEER);
        context
            .set_verify_cert_store(roots.build())
            .expect("the verify store");
        let (socket, server) = greeting(presenting().build());
        assert!(
            Ssl::new(&context.build())
                .expect("a session")
                .connect(socket)
                .is_ok()
        );
        drop(server);
        // The root a file holds goes into the context's own store.
        let context = trusting().build();
        let trusted = context
            .cert_store()
            .all_certificates()
            .expect("the store's certificates");
        assert_eq!(
            trusted.len(),
            1,
            "the file's root is in the context's store"
        );
        let (socket, server) = greeting(presenting().build());
        assert!(
            Ssl::new(&context)
                .expect("a session")
                .connect(socket)
                .is_ok()
        );
        drop(server);
    }
}

mod session {
    use super::{Arc, AtomicUsize, Index, Ordering, Ssl, SslContextBuilder, SslMethod, trusting};

    /// A value that counts its drops.
    struct Counted(Arc<AtomicUsize>);

    impl Drop for Counted {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Verifies: OS-5, OS-8. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_slot_s_value_is_replaced_in_place_and_freed_with_its_session() {
        let drops = Arc::new(AtomicUsize::new(0));
        let index = Ssl::new_ex_index::<Counted>().expect("an index");
        let mut session = Ssl::new(&trusting().build()).expect("a session");
        assert!(session.ex_data(index).is_none(), "empty at first");
        session
            .set_ex_data(index, Counted(Arc::clone(&drops)))
            .expect("kept");
        session
            .set_ex_data(index, Counted(Arc::clone(&drops)))
            .expect("replaced");
        assert_eq!(
            drops.load(Ordering::SeqCst),
            1,
            "the first is dropped when replaced"
        );
        assert!(session.ex_data(index).is_some());
        drop(session);
        assert_eq!(
            drops.load(Ordering::SeqCst),
            2,
            "the second is freed with the session"
        );
    }

    /// Verifies: OS-5. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_value_for_a_slot_no_session_has_is_refused_and_dropped_once() {
        let drops = Arc::new(AtomicUsize::new(0));
        // SAFETY: OS-1: no slot has the index; it is given only to be refused.
        let nowhere = unsafe { Index::<Ssl, Counted>::from_raw(-1) };
        let mut session = Ssl::new(&trusting().build()).expect("a session");
        assert!(session.ex_data(nowhere).is_none());
        assert!(
            session
                .set_ex_data(nowhere, Counted(Arc::clone(&drops)))
                .is_err()
        );
        assert_eq!(drops.load(Ordering::SeqCst), 1, "dropped by the refusal");
        drop(session);
        assert_eq!(drops.load(Ordering::SeqCst), 1, "and never again");
    }

    /// Verifies: REQ-CRYPTO-275, OS-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_session_shows_its_state_and_verdict() {
        let session = Ssl::new(
            &SslContextBuilder::new(SslMethod::tls_client())
                .expect("a context")
                .build(),
        )
        .expect("a session");
        let shown = format!("{session:?}");
        assert!(
            shown.starts_with("Ssl { state: \"before SSL initialization\""),
            "{shown}"
        );
        assert!(shown.contains("verify_result"), "{shown}");
        assert!(
            session.current_cipher().is_none(),
            "no cipher before a handshake"
        );
        assert!(session.peer_certificate().is_none());
        assert!(session.peer_cert_chain().is_none());
        assert!(
            session.group_name().is_none(),
            "no group before a handshake, and no read of the session it has not"
        );
    }
}

mod stream {
    use super::{
        AssertUnwindSafe, Error, Read, Ssl, SslContextBuilder, SslMethod, SslStream, UnixStream,
        Write, catch_unwind, greeting, io, kind, midway, presenting, trusting,
    };

    /// What a call of the scripted stream does.
    #[derive(Debug, Clone, Copy)]
    enum Act {
        /// Moves the whole buffer.
        Whole,
        /// Moves nothing: the end of a read, a write that took nothing.
        Nothing,
        /// Fails with this kind of error.
        Fail(io::ErrorKind),
        /// Reports one byte more than the buffer holds.
        Beyond,
        /// Panics.
        Panic,
    }

    /// What `act` answers for a buffer of `length` bytes.
    fn perform(act: Act, length: usize) -> Result<usize, io::Error> {
        match act {
            Act::Whole => Ok(length),
            Act::Nothing => Ok(0),
            Act::Fail(kind) => Err(kind.into()),
            Act::Beyond => Ok(length + 1),
            Act::Panic => panic!("the stream panics"),
        }
    }

    /// A stream that does what it is told, and counts its flushes.
    #[derive(Debug)]
    struct Scripted {
        reading: Act,
        writing: Act,
        flushing: Act,
        flushed: usize,
    }

    impl Scripted {
        /// A stream that takes every write and flush, and reads as `reading`.
        fn reading(reading: Act) -> Scripted {
            Scripted {
                reading,
                writing: Act::Whole,
                flushing: Act::Whole,
                flushed: 0,
            }
        }
    }

    impl Read for Scripted {
        fn read(&mut self, bytes: &mut [u8]) -> Result<usize, io::Error> {
            perform(self.reading, bytes.len())
        }
    }

    impl Write for Scripted {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            perform(self.writing, bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushed += 1;
            perform(self.flushing, 0).map(drop)
        }
    }

    fn session() -> Ssl {
        let context = SslContextBuilder::new(SslMethod::tls_client()).expect("a context");
        Ssl::new(&context.build()).expect("a session")
    }

    /// The client's handshake over `stream`, unfinished, and its error.
    fn stopped(stream: Scripted) -> (bool, Error) {
        let unfinished = session().connect(stream).expect_err("the handshake stops");
        let (waits, midway) = midway(unfinished).expect("the session was made");
        (waits, midway.into_error())
    }

    /// Verifies: OS-8, REQ-CRYPTO-275. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_write_that_fails_fails_the_handshake_with_the_stream_s_error() {
        let mut stream = Scripted::reading(Act::Nothing);
        stream.writing = Act::Fail(io::ErrorKind::BrokenPipe);
        let (waits, error) = stopped(stream);
        assert!(!waits);
        assert!(matches!(error, Error::Stream(_)));
        assert_eq!(kind(&error), Some(io::ErrorKind::BrokenPipe));
    }

    /// Verifies: REQ-CRYPTO-275. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_handshake_stopped_with_no_verdict_names_only_its_state() {
        let stream = Scripted {
            writing: Act::Fail(io::ErrorKind::BrokenPipe),
            ..Scripted::reading(Act::Nothing)
        };
        let unfinished = session().connect(stream).expect_err("the write fails");
        let (_, midway) = midway(unfinished).expect("the session was made");
        assert_eq!(
            midway.to_string(),
            "the TLS handshake stopped in the state \"SSLv3/TLS write client hello\""
        );
    }

    /// Verifies: REQ-CRYPTO-275. Technique: fault-injection, partition. Oracle: specification.
    #[test]
    fn a_write_that_would_block_interrupts_the_handshake_to_be_resumed() {
        for blocked in [io::ErrorKind::WouldBlock, io::ErrorKind::NotConnected] {
            let mut stream = Scripted::reading(Act::Nothing);
            stream.writing = Act::Fail(blocked);
            let unfinished = session().connect(stream).expect_err("blocked");
            assert_eq!(unfinished.to_string(), "the TLS handshake was interrupted");
            let (waits, error) = stopped(Scripted {
                writing: Act::Fail(blocked),
                ..Scripted::reading(Act::Nothing)
            });
            assert!(waits);
            assert!(matches!(error, Error::WantWrite(_)));
            assert_eq!(kind(&error), Some(blocked));
        }
    }

    /// Verifies: REQ-CRYPTO-275. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_read_that_would_block_interrupts_the_handshake_waiting_to_read() {
        let (waits, error) = stopped(Scripted::reading(Act::Fail(io::ErrorKind::WouldBlock)));
        assert!(waits);
        assert!(matches!(error, Error::WantRead(_)));
        assert_eq!(kind(&error), Some(io::ErrorKind::WouldBlock));
    }

    /// Verifies: REQ-CRYPTO-277, REQ-CRYPTO-275. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_stream_that_ends_midway_fails_the_handshake_as_truncated() {
        let (waits, error) = stopped(Scripted::reading(Act::Nothing));
        assert!(!waits);
        assert!(
            matches!(error, Error::Truncated(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "the stream of the TLS session ended without the peer's close_notify"
        );
    }

    /// Verifies: OS-6. Technique: fault-injection, boundary. Oracle: specification.
    #[test]
    fn a_count_beyond_the_buffer_is_refused_rather_than_read_or_sent() {
        let (_, read) = stopped(Scripted::reading(Act::Beyond));
        assert_eq!(kind(&read), Some(io::ErrorKind::InvalidData));
        let (_, written) = stopped(Scripted {
            writing: Act::Beyond,
            ..Scripted::reading(Act::Nothing)
        });
        assert_eq!(kind(&written), Some(io::ErrorKind::InvalidData));
    }

    /// Verifies: REQ-CRYPTO-275. Technique: fault-injection, boundary. Oracle: specification.
    #[test]
    fn a_write_that_takes_nothing_fails_without_a_cause() {
        let (waits, error) = stopped(Scripted {
            writing: Act::Nothing,
            ..Scripted::reading(Act::Nothing)
        });
        assert!(!waits);
        assert!(matches!(error, Error::Stream(None)));
    }

    /// Verifies: OS-8, REQ-CRYPTO-275. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_flush_that_fails_fails_the_handshake_with_its_error() {
        let (waits, error) = stopped(Scripted {
            flushing: Act::Fail(io::ErrorKind::TimedOut),
            ..Scripted::reading(Act::Nothing)
        });
        assert!(!waits);
        assert_eq!(kind(&error), Some(io::ErrorKind::TimedOut));
    }

    /// Verifies: OS-8, REQ-CRYPTO-276. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_panic_of_the_stream_resumes_in_the_caller_never_in_openssl() {
        let scripts = [
            Scripted::reading(Act::Panic),
            Scripted {
                writing: Act::Panic,
                ..Scripted::reading(Act::Nothing)
            },
            Scripted {
                flushing: Act::Panic,
                ..Scripted::reading(Act::Nothing)
            },
        ];
        for script in scripts {
            let caught = catch_unwind(AssertUnwindSafe(|| session().connect(script).is_ok()));
            let panic = caught.expect_err("the panic resumed");
            assert_eq!(panic.downcast_ref::<&str>(), Some(&"the stream panics"));
        }
    }

    /// Verifies: REQ-CRYPTO-275. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_session_before_its_handshake_refuses_to_shut_down() {
        let mut stream =
            SslStream::new(session(), Scripted::reading(Act::Nothing)).expect("a stream");
        let refused = stream.shutdown().expect_err("no handshake yet");
        assert!(matches!(refused, Error::Refused(_)));
    }

    /// Verifies: OS-6. Technique: boundary. Oracle: specification.
    #[test]
    fn an_empty_buffer_is_read_and_written_without_openssl() {
        let mut stream =
            SslStream::new(session(), Scripted::reading(Act::Panic)).expect("a stream");
        assert_eq!(stream.write(&[]).expect("nothing written"), 0);
        assert_eq!(stream.read(&mut []).expect("nothing read"), 0);
    }

    /// Verifies: REQ-CRYPTO-275. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_session_before_its_handshake_refuses_to_read_or_write() {
        let mut stream =
            SslStream::new(session(), Scripted::reading(Act::Nothing)).expect("a stream");
        let read = stream.read(&mut [0; 4]).expect_err("no handshake yet");
        assert_eq!(read.kind(), io::ErrorKind::Other);
        assert_eq!(read.to_string(), "OpenSSL refused the TLS session");
        let written = stream.write(b"data").expect_err("no handshake yet");
        assert_eq!(written.kind(), io::ErrorKind::Other);
    }

    /// Verifies: OS-8, REQ-CRYPTO-275. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_session_s_stream_failures_come_back_as_its_io_errors() {
        let (socket, server) = greeting(presenting().build());
        let mut session = Ssl::new(&trusting().build()).expect("a session");
        session.set_hostname("foobar.com").expect("the name");
        let mut stream = session
            .connect(Switched {
                socket,
                failing: None,
                flushed: 0,
            })
            .expect("a session");
        stream.get_mut().failing = Some(io::ErrorKind::ConnectionReset);
        let read = stream.read(&mut [0; 4]).expect_err("the stream fails");
        assert_eq!(read.kind(), io::ErrorKind::ConnectionReset);
        stream.get_mut().failing = Some(io::ErrorKind::BrokenPipe);
        let written = stream.write(b"data").expect_err("the stream fails");
        assert_eq!(written.kind(), io::ErrorKind::BrokenPipe);
        let before = stream.get_ref().flushed;
        stream.flush().expect("the stream's flush");
        assert_eq!(
            stream.get_ref().flushed,
            before + 1,
            "one flush, the stream's"
        );
        drop(stream);
        let _ = server.join().expect("the server");
    }

    /// A socket that fails every read and write with `failing`, once set.
    #[derive(Debug)]
    struct Switched {
        socket: UnixStream,
        failing: Option<io::ErrorKind>,
        flushed: usize,
    }

    impl Read for Switched {
        fn read(&mut self, bytes: &mut [u8]) -> Result<usize, io::Error> {
            match self.failing {
                Some(kind) => Err(kind.into()),
                None => self.socket.read(bytes),
            }
        }
    }

    impl Write for Switched {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            match self.failing {
                Some(kind) => Err(kind.into()),
                None => self.socket.write(bytes),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushed += 1;
            self.socket.flush()
        }
    }
}

mod alpn {
    use super::{
        Arc, AssertUnwindSafe, AtomicUsize, ErrorStack, ForeignType, Index, Ordering, Ssl,
        SslContext, Unagreed, Unfinished, callbacks, catch_unwind, ffi, new_index, presenting,
        serving, thread, trusting,
    };

    /// What a client offers: HTTP/1.1, then NTS's key exchange (RFC 8915
    /// section 4), in ALPN's wire form.
    const OFFERED: &[u8] = b"\x08http/1.1\x07ntske/1";

    /// A server whose choice answers `chosen` of the list it is handed.
    fn choosing(
        chosen: impl for<'a> Fn(&'a [u8]) -> Result<&'a [u8], Unagreed> + Send + Sync + 'static,
    ) -> SslContext {
        let mut context = presenting();
        context.set_alpn_select_callback(move |_, offered| chosen(offered));
        context.build()
    }

    /// The protocol the client agreed, then the server's.
    type Agreed = (Option<Vec<u8>>, Option<Vec<u8>>);

    /// The protocol each side agreed, after a handshake of a client
    /// offering `offered`, where one is, with a server of `context`; or
    /// the client's error, said whole.
    fn agreed(context: SslContext, offered: Option<&[u8]>) -> Result<Agreed, String> {
        let (socket, served) = serving(context, |stream| {
            stream.ssl().selected_alpn_protocol().map(<[u8]>::to_vec)
        });
        let mut client = trusting();
        if let Some(offered) = offered {
            client
                .set_alpn_protos(offered)
                .expect("a list of the wire's form");
        }
        let connected = Ssl::new(&client.build())
            .expect("a session")
            .connect(socket);
        let stream = connected.map_err(|unfinished| match unfinished {
            Unfinished::SetupFailure(stack) => stack.to_string(),
            Unfinished::Failure(midway) | Unfinished::WouldBlock(midway) => {
                atomos_error::said(midway.error())
            }
        });
        let answered = served.join().expect("the server");
        let stream = stream?;
        let answered = answered.map_err(|_| "the server's handshake".to_owned())?;
        Ok((
            stream.ssl().selected_alpn_protocol().map(<[u8]>::to_vec),
            answered,
        ))
    }

    /// Verifies: REQ-CRYPTO-278. Technique: scenario. Oracle: specification.
    #[test]
    fn a_protocol_the_client_offered_is_agreed_and_said_on_both_sides() {
        let server = choosing(|offered| Ok(&offered[10..]));
        assert_eq!(
            agreed(server, Some(OFFERED)),
            Ok((Some(b"ntske/1".to_vec()), Some(b"ntske/1".to_vec())))
        );
    }

    /// Verifies: REQ-CRYPTO-278. Technique: boundary. Oracle: specification.
    #[test]
    fn a_client_that_offers_none_is_never_asked_of_and_agrees_none() {
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        let server = choosing(move |offered| {
            counted.fetch_add(1, Ordering::SeqCst);
            Ok(offered)
        });
        assert_eq!(agreed(server, None), Ok((None, None)));
        assert_eq!(asked.load(Ordering::SeqCst), 0);
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
    #[test]
    fn no_choice_or_one_the_client_did_not_offer_ends_the_handshake_with_the_fatal_alert() {
        // RFC 7301 section 3.2: `no_application_protocol`, never a
        // handshake that goes on with none agreed.
        let refused = |server| {
            let why = agreed(server, Some(OFFERED)).expect_err("refused");
            assert!(why.contains("no application protocol"), "{why}");
        };
        refused(choosing(|_| Err(Unagreed::ALERT_FATAL)));
        refused(choosing(|_| Ok(b"h2")));
        refused(choosing(|offered| Ok(&offered[1..5])));
        refused(choosing(|offered| Ok(&offered[..0])));
    }

    /// Verifies: OS-8, REQ-CRYPTO-276. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_choice_s_panic_ends_the_handshake_and_resumes_in_the_server() {
        let mut context = presenting();
        context.set_alpn_select_callback(|_, _| panic!("the choice panics"));
        let context = context.build();
        let (socket, server) = super::pair();
        let serving = thread::spawn(move || {
            catch_unwind(AssertUnwindSafe(|| {
                Ssl::new(&context)
                    .expect("a session")
                    .accept(server)
                    .is_ok()
            }))
        });
        let mut client = trusting();
        client.set_alpn_protos(OFFERED).expect("the list");
        assert!(
            Ssl::new(&client.build())
                .expect("a session")
                .connect(socket)
                .is_err()
        );
        let panic = serving
            .join()
            .expect("the thread")
            .expect_err("the panic resumed");
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"the choice panics"));
    }

    /// Verifies: REQ-CRYPTO-278, OS-8. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_context_whose_choice_was_not_kept_refuses_every_list() {
        let context = presenting().build();
        // SAFETY: OS-3, OS-8: the context is live and ours, the callback the
        // crate's; no selector is its argument, which is what is tested.
        unsafe {
            ffi::SSL_CTX_set_alpn_select_cb(
                context.as_ptr(),
                Some(callbacks::select_alpn),
                std::ptr::null_mut(),
            );
        }
        let why = agreed(context, Some(OFFERED)).expect_err("refused");
        assert!(why.contains("no application protocol"), "{why}");
    }

    /// Verifies: OS-5, OS-8. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_choice_set_again_replaces_the_one_before_which_is_freed() {
        let first = Arc::new(AtomicUsize::new(0));
        let kept = Arc::clone(&first);
        let mut context = presenting();
        context.set_alpn_select_callback(move |_, _| {
            kept.fetch_add(1, Ordering::SeqCst);
            Err(Unagreed::ALERT_FATAL)
        });
        assert_eq!(Arc::strong_count(&first), 2);
        context.set_alpn_select_callback(|_, offered| Ok(&offered[10..]));
        assert_eq!(Arc::strong_count(&first), 1, "the first freed");
        assert_eq!(
            agreed(context.build(), Some(OFFERED)),
            Ok((Some(b"ntske/1".to_vec()), Some(b"ntske/1".to_vec())))
        );
        assert_eq!(first.load(Ordering::SeqCst), 0, "the first never asked");
    }

    /// Verifies: OS-5. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_value_for_a_slot_no_context_has_is_refused_and_dropped() {
        let held = Arc::new(());
        // SAFETY: OS-1: no slot has the index; it is given only to be refused.
        let nowhere = unsafe { Index::<SslContext, Arc<()>>::from_raw(-1) };
        let mut context = presenting();
        assert!(context.set_ex_data(nowhere, Arc::clone(&held)).is_err());
        assert_eq!(Arc::strong_count(&held), 1, "dropped by the refusal");
        let index =
            new_index::<SslContext, Arc<()>>(ffi::CRYPTO_EX_INDEX_SSL_CTX).expect("an index");
        assert!(context.set_ex_data(index, Arc::clone(&held)).is_ok());
        drop(context);
        assert_eq!(Arc::strong_count(&held), 1, "freed with the context");
    }

    /// Verifies: REQ-CRYPTO-278. Technique: syntax. Oracle: specification.
    #[test]
    fn a_list_not_of_the_wire_s_form_is_refused() {
        let mut client = trusting();
        for list in [&b"\x09short"[..], b"\x00", b"\x07ntske/1\x00"] {
            let refused: Result<(), ErrorStack> = client.set_alpn_protos(list);
            assert!(refused.is_err(), "{list:?}");
        }
        assert!(client.set_alpn_protos(OFFERED).is_ok());
    }

    /// Verifies: REQ-CRYPTO-277, OS-6. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_list_is_read_entry_by_entry_up_to_the_first_empty_or_cut_short() {
        let read = |list: &[u8]| -> Vec<(u8, Vec<u8>)> {
            callbacks::protocols(list)
                .map(|(length, name)| (length, name.to_vec()))
                .collect()
        };
        assert_eq!(
            read(OFFERED),
            [(8, b"http/1.1".to_vec()), (7, b"ntske/1".to_vec())]
        );
        assert_eq!(read(b""), []);
        assert_eq!(read(b"\x02h2\x00\x02h3"), [(2, b"h2".to_vec())]);
        assert_eq!(read(b"\x02h2\x05cut"), [(2, b"h2".to_vec())]);
    }
}

mod hello {
    use std::sync::Mutex;

    use super::{
        AssertUnwindSafe, ErrorStack, ForeignType, Ssl, SslContext, SslContextBuilder, Unfinished,
        callbacks, catch_unwind, ffi, pair, presenting, serving, thread, trusting,
    };

    /// A server agreeing X25519MLKEM768 alone, but `P-384` for a client
    /// that asks for `classical.test`, its greeting noting each host name
    /// it read.
    fn greeting(read: &std::sync::Arc<Mutex<Vec<Option<String>>>>) -> SslContextBuilder {
        let mut context = presenting();
        context
            .set_groups_list("X25519MLKEM768")
            .expect("the server's groups");
        let noted = std::sync::Arc::clone(read);
        context.set_client_hello_callback(move |ssl| {
            let name = ssl.client_hello_server_name().map(str::to_owned);
            let classical = name.as_deref() == Some("classical.test");
            noted.lock().expect("the notes").push(name);
            if classical {
                ssl.set_groups_list("P-384")?;
            }
            Ok(())
        });
        context
    }

    /// A client offering `groups` alone, asking for `name` where it is
    /// given one, of a server of `context`: the group agreed and the host
    /// name the server's session reads after its handshake, or the
    /// client's error, said whole.
    fn asked(
        context: SslContext,
        groups: &str,
        name: Option<&str>,
    ) -> Result<(Option<String>, Option<String>), String> {
        let (socket, served) = serving(context, |stream| {
            stream.ssl().client_hello_server_name().map(str::to_owned)
        });
        let mut client = trusting();
        client.set_groups_list(groups).expect("the client's groups");
        let mut ssl = Ssl::new(&client.build()).expect("a session");
        if let Some(name) = name {
            ssl.set_hostname(name).expect("the name");
        }
        let connected = ssl.connect(socket).map_err(|unfinished| match unfinished {
            Unfinished::SetupFailure(stack) => stack.to_string(),
            Unfinished::Failure(midway) | Unfinished::WouldBlock(midway) => {
                atomos_error::said(midway.error())
            }
        });
        let answered = served.join().expect("the server");
        let stream = connected?;
        let read_after = answered.map_err(|_| "the server's handshake".to_owned())?;
        Ok((stream.ssl().group_name().map(str::to_owned), read_after))
    }

    /// Verifies: M4.15. Technique: partition. Oracle: specification.
    #[test]
    fn a_client_s_host_name_is_read_and_its_groups_set_for_it_alone() {
        let read = std::sync::Arc::new(Mutex::new(Vec::new()));
        // The name the exception is for: P-384 agreed, and nothing read
        // once the handshake is over.
        assert_eq!(
            asked(greeting(&read).build(), "P-384", Some("classical.test")),
            Ok((Some("secp384r1".to_owned()), None))
        );
        // Another name, and none: the server's own groups, which P-384 is
        // not among.
        for name in [Some("other.test"), None] {
            let why = asked(greeting(&read).build(), "P-384", name).expect_err("refused");
            assert!(why.contains("handshake failure"), "{name:?}: {why}");
        }
        assert_eq!(
            asked(greeting(&read).build(), "X25519MLKEM768", None),
            Ok((Some("X25519MLKEM768".to_owned()), None))
        );
        assert_eq!(
            *read.lock().expect("the notes"),
            [
                Some("classical.test".to_owned()),
                Some("other.test".to_owned()),
                None,
                None
            ]
        );
    }

    /// Verifies: REQ-CRYPTO-276, M4.15. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_greeting_s_failure_ends_the_handshake_with_internal_error_and_its_note_is_read_after() {
        let index = Ssl::new_ex_index::<String>().expect("an index");
        let mut context = presenting();
        context.set_client_hello_callback(move |ssl| {
            let name = ssl.client_hello_server_name().unwrap_or("none").to_owned();
            ssl.set_ex_data(index, name)?;
            ssl.set_groups_list("no-such-group")
        });
        let context = context.build();
        let (socket, server) = pair();
        let serving = thread::spawn(move || {
            Ssl::new(&context)
                .expect("a session")
                .accept(server)
                .err()
                .and_then(|unfinished| {
                    unfinished
                        .midway()
                        .and_then(|midway| midway.ssl().ex_data(index).cloned())
                })
        });
        let mut ssl = Ssl::new(&trusting().build()).expect("a session");
        ssl.set_hostname("noted.test").expect("the name");
        let refused = ssl
            .connect(socket)
            .map(drop)
            .map_err(|unfinished| match unfinished {
                Unfinished::Failure(midway) => atomos_error::said(midway.error()),
                _ => String::new(),
            });
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.contains("internal error")),
            "{refused:?}"
        );
        assert_eq!(
            serving.join().expect("the server").as_deref(),
            Some("noted.test")
        );
        // A session never set up left none to read.
        let unset: Unfinished<std::os::unix::net::UnixStream> = Unfinished::from(ErrorStack::get());
        assert!(unset.midway().is_none());
    }

    /// Verifies: REQ-CRYPTO-276, OS-8. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_greeting_s_panic_ends_the_handshake_and_resumes_in_the_server() {
        let mut context = presenting();
        context.set_client_hello_callback(|_| panic!("the greeting panics"));
        let context = context.build();
        let (socket, server) = pair();
        let serving = thread::spawn(move || {
            catch_unwind(AssertUnwindSafe(|| {
                Ssl::new(&context)
                    .expect("a session")
                    .accept(server)
                    .is_ok()
            }))
        });
        assert!(
            Ssl::new(&trusting().build())
                .expect("a session")
                .connect(socket)
                .is_err()
        );
        let panic = serving
            .join()
            .expect("the thread")
            .expect_err("the panic resumed");
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"the greeting panics"));
    }

    /// Verifies: REQ-CRYPTO-276. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_context_whose_greeting_was_not_kept_refuses_every_hello() {
        let context = presenting().build();
        // SAFETY: OS-3, OS-8: the context is live and ours, the callback the
        // crate's; no greeter is its argument, which is what is tested.
        unsafe {
            ffi::SSL_CTX_set_client_hello_cb(
                context.as_ptr(),
                Some(callbacks::client_hello),
                std::ptr::null_mut(),
            );
        }
        let why = asked(context, "X25519MLKEM768", None).expect_err("refused");
        assert!(why.contains("internal error"), "{why}");
    }

    /// Verifies: REQ-CRYPTO-276. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_greeting_not_kept_answers_an_error_and_internal_error_where_it_is_given_a_place() {
        // OpenSSL hands a place for the alert; one it does not is left
        // alone. With no greeter, the session is never read.
        let mut alert = 0;
        let answer =
            callbacks::client_hello(std::ptr::null_mut(), &raw mut alert, std::ptr::null_mut());
        assert_eq!(
            (answer, alert),
            (ffi::SSL_CLIENT_HELLO_ERROR, ffi::SSL_AD_INTERNAL_ERROR)
        );
        let answer = callbacks::client_hello(
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        assert_eq!(answer, ffi::SSL_CLIENT_HELLO_ERROR);
    }

    /// Verifies: REQ-CRYPTO-277, M4.15. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn the_extension_s_list_is_read_for_its_first_host_name() {
        let read = callbacks::server_name;
        // RFC 6066 section 3: the list's length, then each entry's type,
        // length and name.
        assert_eq!(read(b"\x00\x09\x00\x00\x06a.test"), Some("a.test"));
        // An entry of another type first is passed over.
        assert_eq!(
            read(b"\x00\x0d\x01\x00\x01x\x00\x00\x06a.test"),
            Some("a.test")
        );
        for malformed in [
            &b""[..],
            b"\x00",
            b"\x00\x0a\x00\x00\x06a.test",
            b"\x00\x08\x00\x00\x06a.tes",
            b"\x00\x03\x00\x00\x00",
            b"\x00\x04\x01\x00\x01x",
            b"\x00\x05\x00\x00\x02\xc3\xa9",
            b"\x00\x01\x00",
        ] {
            assert_eq!(read(malformed), None, "{malformed:?}");
        }
    }
}

mod exporter {
    use std::io::Read as _;
    use std::net::{Ipv4Addr, TcpListener};

    use atomos_testkit::timeout::Timeout;

    use super::{Ssl, presenting, serving, thread, trusting};
    use crate::hash::{MessageDigest, hash};
    use crate::pkey::PKey;
    use crate::sign::Signer;
    use crate::ssl::SslCipherRef;

    /// RFC 8915 section 5.1: the label of NTS's keys, and the context of
    /// the client-to-server key of `AEAD_AES_SIV_CMAC_256` (protocol 0,
    /// algorithm 15, 0) and of the server-to-client key (... 1).
    const LABEL: &str = "EXPORTER-network-time-security";
    const C2S: [u8; 5] = [0, 0, 0, 15, 0];
    const S2C: [u8; 5] = [0, 0, 0, 15, 1];

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: relation.
    #[test]
    fn both_ends_export_the_same_keys_and_another_context_or_label_another() {
        let (socket, served) = serving(presenting().build(), |stream| {
            let mut keys = [[0_u8; 32]; 2];
            for (key, context) in keys.iter_mut().zip([C2S, S2C]) {
                stream
                    .ssl()
                    .export_keying_material(key, LABEL, Some(&context))
                    .expect("exported");
            }
            keys
        });
        let stream = Ssl::new(&trusting().build())
            .expect("a session")
            .connect(socket)
            .expect("connected");
        assert_eq!(stream.ssl().version_str(), "TLSv1.3");
        let exported = |label: &str, context: Option<&[u8]>| {
            let mut key = [0_u8; 32];
            stream
                .ssl()
                .export_keying_material(&mut key, label, context)
                .expect("exported");
            key
        };
        let served = served.join().expect("the server").expect("the handshake");
        assert_eq!(
            served,
            [exported(LABEL, Some(&C2S)), exported(LABEL, Some(&S2C))]
        );
        assert_ne!(served[0], served[1]);
        assert_ne!(exported("EXPORTER-another", Some(&C2S)), served[0]);
        assert_ne!(exported(LABEL, None), [0; 32]);
    }

    /// Verifies: REQ-CRYPTO-278. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_session_before_its_handshake_exports_nothing() {
        let session = Ssl::new(&trusting().build()).expect("a session");
        let mut key = [0_u8; 32];
        assert!(
            session
                .export_keying_material(&mut key, LABEL, None)
                .is_err()
        );
    }

    /// The next connection the test's own server is made: its client's.
    #[expect(clippy::disallowed_methods, reason = "a test's own server accepts")]
    fn accepted(listener: &TcpListener) -> std::net::TcpStream {
        listener.accept().expect("the client").0
    }

    /// HMAC of `data` under `key` over `digest` (RFC 2104).
    fn hmac(digest: MessageDigest, key: &[u8], data: &[u8]) -> Vec<u8> {
        let key = PKey::hmac(key).expect("an HMAC key");
        let mut signer = Signer::new(digest, &key).expect("a signer");
        signer.update(data).expect("fed");
        signer.sign_to_vec().expect("signed")
    }

    /// RFC 9846 section 7.1's `HKDF-Expand-Label` of `secret`, at most one
    /// block of `digest` long: RFC 5869's first block, `T(1)`.
    fn expand_label(
        digest: MessageDigest,
        secret: &[u8],
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Vec<u8> {
        let label = format!("tls13 {label}");
        let mut info = u16::try_from(length).expect("short").to_be_bytes().to_vec();
        info.push(u8::try_from(label.len()).expect("short"));
        info.extend_from_slice(label.as_bytes());
        info.push(u8::try_from(context.len()).expect("short"));
        info.extend_from_slice(context);
        info.push(1);
        let mut block = hmac(digest, secret, &info);
        block.truncate(length);
        block
    }

    /// RFC 9846 section 7.5's `TLS-Exporter(label, context, length)` of the
    /// exporter's secret `secret`.
    fn exporter(
        digest: MessageDigest,
        secret: &[u8],
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Vec<u8> {
        let empty = hash(digest, b"").expect("a digest");
        let derived = expand_label(digest, secret, label, &empty, empty.len());
        let hashed = hash(digest, context).expect("a digest");
        expand_label(digest, &derived, "exporter", &hashed, length)
    }

    /// Verifies: REQ-CRYPTO-278, REQ-CRYPTO-268. Technique: differential. Oracle: reference.
    #[test]
    fn the_keys_are_rfc_9846_s_exporter_of_the_secret_openssl_s_own_client_logged() {
        // An oracle of another implementation: OpenSSL's command-line
        // client logs the session's exporter secret (NSS's key log), from
        // which RFC 9846's derivation makes what the server is to export.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let connect = format!(
            "127.0.0.1:{}",
            listener.local_addr().expect("its address").port()
        );
        let context = presenting().build();
        let server = thread::spawn(move || {
            let socket = accepted(&listener);
            let mut stream = Ssl::new(&context)
                .expect("a session")
                .accept(socket)
                .expect("the handshake");
            let suite = stream
                .ssl()
                .current_cipher()
                .map(SslCipherRef::name)
                .expect("a suite");
            let keys = [C2S, S2C].map(|context| {
                let mut key = [0_u8; 32];
                stream
                    .ssl()
                    .export_keying_material(&mut key, LABEL, Some(&context))
                    .expect("exported");
                key
            });
            let _rest = stream.read_to_end(&mut Vec::new());
            (suite, keys)
        });
        let ran = atomos_testkit::run::Run::new("openssl")
            .args([
                "s_client",
                "-connect",
                &connect,
                "-keylogfile",
                "/dev/stdout",
            ])
            .timeout(Timeout::Answer)
            .output()
            .expect("openssl's client ran");
        let (suite, keys) = server.join().expect("the server");
        let said = String::from_utf8_lossy(&ran.stdout);
        let secret = said
            .lines()
            .find_map(|line| line.strip_prefix("EXPORTER_SECRET "))
            .and_then(|line| line.split(' ').nth(1))
            .and_then(hex)
            .unwrap_or_else(|| panic!("no exporter secret logged: {said}"));
        let digest = if suite.ends_with("SHA384") {
            MessageDigest::sha384()
        } else {
            MessageDigest::sha256()
        };
        for (key, context) in keys.iter().zip([C2S, S2C]) {
            assert_eq!(
                key.to_vec(),
                exporter(digest, &secret, LABEL, &context, 32),
                "{suite}"
            );
        }
    }

    /// The bytes of `text`, hexadecimal digits in pairs.
    fn hex(text: &str) -> Option<Vec<u8>> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
            .collect()
    }
}

/// The end of a TLS stream (decision 0261, amended 2026-12-23; RFC 9846
/// section 6.1): the peer's `close_notify` alone reads as the end; a
/// stream that ends anywhere else -- before a record, inside its header or
/// its body, between the last record and the close, inside the close -- is
/// `UnexpectedEof`, and nothing of a record it cut is read; a reset is the
/// stream's own error. State transition over a session of this crate's
/// server and client on a pair of sockets, the server's bytes after its
/// handshake cut where each row says; decided by: RFC 9846 sections 5.2 and
/// 6.1, and `SSL_get_error(3)` of OpenSSL 3.5.
mod end {
    use std::fmt;

    use super::{
        Error, JoinHandle, Read, Ssl, SslOptions, UnixStream, Write, ffi, io, presenting, thread,
        trusting,
    };

    /// What the server writes: one record of data.
    const GREETING: &[u8] = b"hello";

    /// The bytes a TLS 1.3 record holds beside its content (RFC 9846
    /// section 5.2): its header of 5, the inner content type of 1 and the
    /// AEAD tag of 16 of every suite OpenSSL offers by default (AES-GCM
    /// and ChaCha20-Poly1305).
    const AROUND: usize = 5 + 1 + 16;

    /// The greeting's record.
    const RECORD: usize = GREETING.len() + AROUND;

    /// The close's record: an alert of 2 bytes (RFC 9846 section 6).
    const CLOSE: usize = 2 + AROUND;

    /// The server's socket, passing on of what is written after its
    /// handshake only the first `passing` bytes, where it is set; the rest
    /// is taken and dropped, as a connection cut there drops it.
    #[derive(Debug)]
    struct Cutting {
        socket: UnixStream,
        written: usize,
        passing: Option<usize>,
    }

    impl Read for Cutting {
        fn read(&mut self, bytes: &mut [u8]) -> Result<usize, io::Error> {
            self.socket.read(bytes)
        }
    }

    impl Write for Cutting {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let passed = match &mut self.passing {
                None => bytes.len(),
                Some(left) => {
                    let passed = bytes.len().min(*left);
                    *left -= passed;
                    passed
                }
            };
            self.socket.write_all(&bytes[..passed])?;
            self.written += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.socket.flush()
        }
    }

    /// The client's end of a pair of sockets, whose other end a server
    /// greets over: after its handshake, it writes [`GREETING`] and, where
    /// `close`, its `close_notify`, of which only the first `passing` bytes
    /// reach the client where that is set; then its socket closes. The
    /// thread answers the bytes the server wrote after its handshake.
    fn served(passing: Option<usize>, close: bool) -> (UnixStream, JoinHandle<usize>) {
        let (client, server) = UnixStream::pair().expect("a pair of sockets");
        let handle = thread::spawn(move || {
            let mut context = presenting();
            // No ticket after the handshake: the greeting's record is the
            // first the server writes then.
            context.set_options(SslOptions::NO_TICKET);
            context.set_num_tickets(0).expect("no tickets");
            let socket = Cutting {
                socket: server,
                written: 0,
                passing: None,
            };
            let mut stream = Ssl::new(&context.build())
                .expect("a server's session")
                .accept(socket)
                .expect("the server's handshake");
            let handshake = stream.get_ref().written;
            stream.get_mut().passing = passing;
            stream.write_all(GREETING).expect("the greeting");
            if close {
                stream.shutdown().expect("the server's close");
            }
            stream.get_ref().written - handshake
        });
        (client, handle)
    }

    /// What the client read over `socket` until the end, and how the
    /// reading ended.
    fn read(socket: impl Read + Write + fmt::Debug) -> (Vec<u8>, Result<usize, io::Error>) {
        let mut stream = Ssl::new(&trusting().build())
            .expect("a client's session")
            .connect(socket)
            .expect("the client's handshake");
        let mut read = Vec::new();
        let ended = stream.read_to_end(&mut read);
        (read, ended)
    }

    /// Whether `ended` is the truncation: `UnexpectedEof`, this crate's
    /// [`Error::Truncated`] under it.
    fn truncated(ended: &Result<usize, io::Error>) -> bool {
        ended.as_ref().is_err_and(|error| {
            error.kind() == io::ErrorKind::UnexpectedEof
                && error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<Error>())
                    .is_some_and(|inner| matches!(inner, Error::Truncated(_)))
        })
    }

    /// Verifies: REQ-CRYPTO-277. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_peer_s_close_after_the_whole_greeting_is_the_end() {
        let (socket, server) = served(None, true);
        let (read, ended) = read(socket);
        assert_eq!(read, GREETING);
        assert_eq!(ended.expect("the end, by the close"), GREETING.len());
        let written = server.join().expect("the server");
        assert_eq!(
            written,
            RECORD + CLOSE,
            "the records are as RFC 9846 lays them"
        );
    }

    /// Verifies: REQ-CRYPTO-277, REQ-CRYPTO-275. Technique: state-transition. Oracle:
    /// specification.
    #[test]
    fn a_stream_that_ends_after_the_greeting_without_a_close_is_truncated() {
        let (socket, server) = served(None, false);
        let (read, ended) = read(socket);
        assert_eq!(read, GREETING, "what came whole is read");
        assert!(truncated(&ended), "{ended:?}");
        let error = ended.expect_err("no close came");
        assert_eq!(
            error.to_string(),
            "the stream of the TLS session ended without the peer's close_notify"
        );
        assert_eq!(server.join().expect("the server"), RECORD);
    }

    /// Verifies: REQ-CRYPTO-277. Technique: state-transition, boundary. Oracle: specification.
    #[test]
    fn a_stream_cut_before_or_inside_the_greeting_s_record_reads_none_of_it() {
        for (passing, row) in [
            (0, "before the record"),
            (3, "inside its header"),
            (5, "after its header"),
            (RECORD - 1, "before the last byte of its tag"),
        ] {
            let (socket, server) = served(Some(passing), true);
            let (read, ended) = read(socket);
            assert!(read.is_empty(), "{row}: {read:?}");
            assert!(truncated(&ended), "{row}: {ended:?}");
            assert_eq!(server.join().expect("the server"), RECORD + CLOSE, "{row}");
        }
    }

    /// Verifies: REQ-CRYPTO-277. Technique: state-transition, boundary. Oracle: specification.
    #[test]
    fn a_stream_cut_after_the_greeting_s_record_before_its_close_is_complete_and_truncated() {
        for (passing, row) in [
            (RECORD, "between the record and the close"),
            (RECORD + 3, "inside the close's header"),
            (RECORD + 5, "after the close's header"),
            (RECORD + CLOSE - 1, "before the last byte of the close"),
        ] {
            let (socket, server) = served(Some(passing), true);
            let (read, ended) = read(socket);
            assert_eq!(read, GREETING, "{row}");
            assert!(truncated(&ended), "{row}: {ended:?}");
            assert_eq!(server.join().expect("the server"), RECORD + CLOSE, "{row}");
        }
    }

    /// Set in the test run again under a machine's configuration.
    const AGAIN: &str = "ATOMOS_OPENSSL_TEST_UNEXPECTED_EOF";

    /// A machine's OpenSSL configuration that asks every context to read
    /// an end without `close_notify` as the close.
    const IGNORING: &str = "openssl_conf = init\n\n[init]\nssl_conf = ssl\n\n[ssl]\n\
                            system_default = defaults\n\n[defaults]\n\
                            Options = IgnoreUnexpectedEOF\n";

    /// Verifies: REQ-CRYPTO-277. Technique: fault-injection. Oracle: specification.
    ///
    /// A machine's configuration that has every context ignore an
    /// unexpected end (`Options = IgnoreUnexpectedEOF`) changes nothing:
    /// run again under it, a context OpenSSL makes carries the option --
    /// the control, that the configuration is in force -- and a stream
    /// that ends without the close is truncated still.
    #[test]
    fn a_machine_s_configuration_that_ignores_an_unexpected_end_is_overruled() {
        if std::env::var_os(AGAIN).is_some() {
            // SAFETY: OS-2: OpenSSL is initialised; the method is a static
            // table of libssl's.
            let method = unsafe { ffi::TLS_client_method() };
            // SAFETY: OS-2: OpenSSL is initialised; `method` is that table.
            let context = unsafe { ffi::SSL_CTX_new(method) };
            assert!(!context.is_null(), "a context");
            // SAFETY: OS-3, OS-4: the context is OpenSSL's own, not null,
            // its options read by setting none.
            let configured = unsafe { ffi::SSL_CTX_set_options(context, 0) };
            // SAFETY: OS-5: the context made above, freed once.
            unsafe { ffi::SSL_CTX_free(context) };
            assert_eq!(
                configured & ffi::SSL_OP_IGNORE_UNEXPECTED_EOF,
                ffi::SSL_OP_IGNORE_UNEXPECTED_EOF,
                "the configuration is in force"
            );
            let (socket, server) = served(None, false);
            let (read, ended) = read(socket);
            assert_eq!(read, GREETING);
            assert!(truncated(&ended), "{ended:?}");
            assert_eq!(server.join().expect("the server"), RECORD);
            return;
        }
        let directory = tempfile::Builder::new()
            .prefix("atomos-openssl-configuration-")
            .tempdir()
            .expect("a directory");
        let configuration = directory.path().join("openssl.cnf");
        std::fs::write(&configuration, IGNORING).expect("the configuration written");
        let run = atomos_testkit::run::command(
            std::env::current_exe().expect("the test program"),
        )
        .args([
            "--exact",
            "raw::ssl::tests::end::a_machine_s_configuration_that_ignores_an_unexpected_end_is_overruled",
            "--test-threads=1",
        ])
        .env(AGAIN, "1")
        .env("OPENSSL_CONF", &configuration)
        .output()
        .expect("the test program started again");
        let said = String::from_utf8_lossy(&run.stdout);
        assert!(
            run.status.success() && said.contains("1 passed"),
            "{}\n{said}\n{}",
            run.status,
            String::from_utf8_lossy(&run.stderr)
        );
    }

    /// Verifies: REQ-CRYPTO-277. Technique: fault-injection. Oracle: specification.
    #[test]
    fn an_option_that_would_ignore_an_unexpected_end_is_never_set() {
        // The bit OpenSSL ignores an unexpected end by, carried in options
        // made of raw bits: never set, and a cut stream still truncated.
        let mut context = trusting();
        let carried = SslOptions::from_bits_retain(ffi::SSL_OP_IGNORE_UNEXPECTED_EOF);
        let set = context.set_options(carried | SslOptions::NO_TICKET);
        assert_eq!(set.bits() & ffi::SSL_OP_IGNORE_UNEXPECTED_EOF, 0, "{set:?}");
        assert!(set.contains(SslOptions::NO_TICKET), "the rest is set");
        let (socket, server) = served(None, false);
        let mut stream = Ssl::new(&context.build())
            .expect("a client's session")
            .connect(socket)
            .expect("the client's handshake");
        let mut read = Vec::new();
        let ended = stream.read_to_end(&mut read);
        assert_eq!(read, GREETING);
        assert!(truncated(&ended), "{ended:?}");
        assert_eq!(server.join().expect("the server"), RECORD);
    }

    /// The client's socket, whose end reads as a reset.
    #[derive(Debug)]
    struct Resetting(UnixStream);

    impl Read for Resetting {
        fn read(&mut self, bytes: &mut [u8]) -> Result<usize, io::Error> {
            match self.0.read(bytes)? {
                0 if !bytes.is_empty() => Err(io::ErrorKind::ConnectionReset.into()),
                count => Ok(count),
            }
        }
    }

    impl Write for Resetting {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    /// Verifies: REQ-CRYPTO-275, REQ-CRYPTO-277. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_reset_is_the_stream_s_own_error_and_not_the_truncation() {
        let (socket, server) = served(None, false);
        let (read, ended) = read(Resetting(socket));
        assert_eq!(read, GREETING);
        let error = ended.expect_err("the reset");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(server.join().expect("the server"), RECORD);
    }
}

/// The protocol a server chooses by ALPN from a client's list, and the
/// list a client's connection offers.
mod next_protocol {
    use super::{Arc, Ssl, pair, presenting, thread, trusting};
    use crate::ssl::select_next_proto;

    /// Verifies: REQ-CRYPTO-278, OS-6. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_server_s_first_protocol_the_client_offers_is_chosen_from_the_client_s_list() {
        let offered = b"\x08http/1.1\x02h2";
        assert_eq!(
            select_next_proto(b"\x02h2\x08http/1.1", offered),
            Some(&b"h2"[..])
        );
        let chosen = select_next_proto(b"\x08http/1.1\x02h2", offered).expect("chosen");
        assert_eq!(chosen, b"http/1.1");
        // The client's own bytes.
        assert_eq!(chosen.as_ptr(), offered[1..].as_ptr());
        assert_eq!(select_next_proto(b"\x02h3", offered), None);
        assert_eq!(
            select_next_proto(b"\x02h2", b"\x02h2\x09http"),
            Some(&b"h2"[..])
        );
        assert_eq!(select_next_proto(b"\x08http/1.1", b"\x02h2\x09http"), None);
        assert_eq!(select_next_proto(b"\x02h2", b""), None);
    }

    /// Verifies: REQ-CRYPTO-278. Technique: scenario. Oracle: specification.
    #[test]
    fn a_client_offers_the_protocols_its_connection_was_given() {
        let mut context = presenting();
        context.set_alpn_select_callback(|_, offered| {
            select_next_proto(b"\x02h2", offered).ok_or(crate::ssl::Unagreed::ALERT_FATAL)
        });
        let context = Arc::new(context.build());
        let (ours, theirs) = pair();
        let server = thread::spawn(move || {
            let stream = Ssl::new(&context)
                .expect("a server's session")
                .accept(theirs)
                .expect("accepted");
            stream.ssl().selected_alpn_protocol().map(<[u8]>::to_vec)
        });
        let mut ssl = Ssl::new(&trusting().build()).expect("a client's session");
        ssl.set_alpn_protos(b"\x08http/1.1\x02h2").expect("offered");
        assert!(ssl.set_alpn_protos(b"\x09h2").is_err());
        let stream = ssl.connect(ours).expect("connected");
        assert_eq!(stream.ssl().selected_alpn_protocol(), Some(&b"h2"[..]));
        assert_eq!(
            server.join().expect("the server").as_deref(),
            Some(&b"h2"[..])
        );
    }
}

/// Verifies: REQ-CRYPTO-275. Technique: exhaustive. Oracle: specification.
#[test]
fn a_version_and_a_refusal_show_their_names() {
    for (version, name) in [
        (SslVersion::TLS1, "SslVersion::TLS1"),
        (SslVersion::TLS1_1, "SslVersion::TLS1_1"),
        (SslVersion::TLS1_2, "SslVersion::TLS1_2"),
        (SslVersion::TLS1_3, "SslVersion::TLS1_3"),
    ] {
        assert_eq!(format!("{version:?}"), name);
    }
    assert_eq!(format!("{:?}", SslVersion(1)), "SslVersion(1)");
    assert_eq!(
        format!("{:?}", Unagreed::ALERT_FATAL),
        "Unagreed::ALERT_FATAL"
    );
    assert_eq!(format!("{:?}", Unagreed(0)), "Unagreed(0)");
}

/// What every context starts from, however it is made: no trusted
/// certificate, and no certificate compression (RFC 8879).
mod start {
    use std::io::Read as _;
    use std::thread;

    use super::{SslAcceptor, SslConnector, SslContextBuilder, SslMethod, SslOptions, ffi, pair};
    use crate::ssl::{Ssl, SslContextRef};

    /// RFC 8879's `compress_certificate` extension.
    const COMPRESS_CERTIFICATE: u16 = 27;

    /// Both options that turn certificate compression off.
    const NO_CERTIFICATE_COMPRESSION: u64 =
        ffi::SSL_OP_NO_RX_CERTIFICATE_COMPRESSION | ffi::SSL_OP_NO_TX_CERTIFICATE_COMPRESSION;

    /// Verifies: no context trusts a certificate it was not given -- not
    /// the bundle where OpenSSL's build looks (`/usr/lib/ssl/cert.pem`,
    /// which `SSL_CTX_set_default_verify_paths` reads whole) -- and none
    /// takes a compressed certificate. Technique: partition by the way the
    /// context is made: a connector's, an acceptor's and one by hand.
    /// Oracle: the store's certificates, and `ssl.h`'s two option bits,
    /// read as `set_options` answers them when it adds none.
    #[test]
    fn every_context_starts_with_no_root_and_with_certificate_compression_off() {
        let mut connector = SslConnector::builder(SslMethod::tls_client()).expect("a connector");
        let mut acceptor =
            SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).expect("an acceptor");
        let mut plain = SslContextBuilder::new(SslMethod::tls_client()).expect("a context");
        let set = [
            ("connector", connector.set_options(SslOptions::empty())),
            ("acceptor", acceptor.set_options(SslOptions::empty())),
            ("by hand", plain.set_options(SslOptions::empty())),
        ];
        for (way, options) in set {
            assert_eq!(
                options.bits() & NO_CERTIFICATE_COMPRESSION,
                NO_CERTIFICATE_COMPRESSION,
                "{way}"
            );
        }
        let (connector, acceptor, plain) = (connector.build(), acceptor.build(), plain.build());
        let made: [(&str, &SslContextRef); 3] = [
            ("connector", connector.context()),
            ("acceptor", acceptor.context()),
            ("by hand", &plain),
        ];
        for (way, context) in made {
            let trusted = context
                .cert_store()
                .all_certificates()
                .expect("the store's certificates");
            assert!(trusted.is_empty(), "{way}: {} roots", trusted.len());
        }
    }

    /// The types of the extensions a `ClientHello` (RFC 9846 section
    /// 4.2.2) in its first record offers, in their order.
    fn extensions(record: &[u8]) -> Vec<u16> {
        let byte = |at: usize| usize::from(*record.get(at).expect("within the hello"));
        let two = |at: usize| byte(at) << 8 | byte(at + 1);
        // The record's header (5), the handshake's (4), the version (2) and
        // the random (32); then the session's identifier, the suites and the
        // compression methods, each after its length.
        assert_eq!(byte(0), 22, "a handshake record");
        assert_eq!(byte(5), 1, "a ClientHello");
        let mut at = 5 + 4 + 2 + 32;
        at += 1 + byte(at);
        at += 2 + two(at);
        at += 1 + byte(at);
        let end = at + 2 + two(at);
        at += 2;
        let mut offered = Vec::new();
        while at < end {
            offered.push(u16::try_from(two(at)).expect("two bytes"));
            at += 4 + two(at + 2);
        }
        assert_eq!(at, end, "the extensions end where their length says");
        offered
    }

    /// The extensions the first record of a client of `context` offers,
    /// read off the other end of its socket, which then closes.
    fn offered(context: &SslContextRef) -> Vec<u16> {
        let (client, mut server) = pair();
        let session = Ssl::new(context).expect("a client's session");
        let connecting = thread::spawn(move || session.connect(client).is_ok());
        let mut header = [0_u8; 5];
        server.read_exact(&mut header).expect("a record's header");
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let mut record = header.to_vec();
        record.resize(5 + length, 0);
        server
            .read_exact(&mut record[5..])
            .expect("the record's body");
        drop(server);
        assert!(
            !connecting.join().expect("the client"),
            "no server answered"
        );
        extensions(&record)
    }

    /// Verifies: a client of the binding never offers certificate
    /// compression, so no server sends it a certificate to be inflated
    /// before it is authenticated. Technique: the `ClientHello` read off
    /// the wire, against a control that clears the two bits again -- the
    /// libssl linked was built with a compressor, and then offers it.
    /// Oracle: RFC 8879 section 3 -- a client that does not offer the
    /// extension is never sent a `CompressedCertificate`.
    #[test]
    fn a_client_s_hello_offers_no_certificate_compression() {
        let connector = SslConnector::builder(SslMethod::tls_client())
            .expect("a connector")
            .build();
        let offered_by_connector = offered(connector.context());
        assert!(
            !offered_by_connector.contains(&COMPRESS_CERTIFICATE),
            "{offered_by_connector:?}"
        );
        // Its other extensions are there, so the reading is no empty one:
        // the supported versions, and the key share.
        assert!(
            offered_by_connector.contains(&43) && offered_by_connector.contains(&51),
            "{offered_by_connector:?}"
        );
        let control = SslContextBuilder::new(SslMethod::tls_client()).expect("a context");
        // SAFETY: OS-3: the context is live and ours; the call clears bits.
        unsafe { ffi::SSL_CTX_clear_options(control.as_ptr(), NO_CERTIFICATE_COMPRESSION) };
        let control = control.build();
        let offered_by_control = offered(&control);
        assert!(
            offered_by_control.contains(&COMPRESS_CERTIFICATE),
            "the control: {offered_by_control:?}"
        );
    }
}

mod certificate_verification {
    use super::{
        Arc, AssertUnwindSafe, AtomicUsize, ForeignType, Ordering, Served, Ssl, SslContext,
        SslContextBuilder, SslMethod, SslVerifyMode, callbacks, catch_unwind, certificate, ffi,
        greeting, midway, presenting, trusting,
    };
    use crate::asn1::Asn1Time;
    use crate::ec::EcGroup;
    use crate::hash::MessageDigest;
    use crate::nid::Nid;
    use crate::pkey::{PKey, Private};
    use crate::ssl::Unshared;
    use crate::stack::Stack;
    use crate::x509::extension::BasicConstraints;
    use crate::x509::store::X509StoreBuilder;
    use crate::x509::{
        X509, X509NameBuilder, X509Ref, X509StoreContext, X509StoreContextRef, X509VerifyResult,
    };

    /// How many certificates a peer presents above its own in
    /// [`a_hundred_issuers_above_the_peer_s_own_are_never_looked_at`]: as
    /// many as OpenSSL's default depth lets a chain hold.
    const ISSUERS: usize = 100;

    /// A key of P-256.
    fn p256() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        PKey::generate_ec(&group).expect("a key")
    }

    /// A certificate of `key` named `name`, valid for a day from now, an
    /// authority's: signed by `issuer`'s key and naming its certificate,
    /// by its own key where there is none.
    fn issued(name: &str, key: &PKey<Private>, issuer: Option<(&X509, &PKey<Private>)>) -> X509 {
        let mut subject = X509NameBuilder::new().expect("a name");
        subject
            .append_entry_by_nid(Nid::COMMONNAME, name)
            .expect("its common name");
        let subject = subject.build().expect("the name");
        let mut certificate = X509::builder().expect("a certificate");
        certificate.set_version(2).expect("version 3");
        certificate.set_subject_name(&subject).expect("its name");
        let (named, signer) =
            issuer.map_or((&*subject, key), |(by, signer)| (by.subject_name(), signer));
        certificate.set_issuer_name(named).expect("its issuer");
        certificate.set_pubkey(key).expect("its key");
        let made = Asn1Time::days_from_now(0).expect("now");
        let ends = Asn1Time::days_from_now(1).expect("tomorrow");
        certificate.set_not_before(&made).expect("from now");
        certificate.set_not_after(&ends).expect("until tomorrow");
        let authority = BasicConstraints::new().critical().ca().build();
        certificate
            .append_extension(authority.expect("an authority's"))
            .expect("added");
        certificate
            .sign(signer, MessageDigest::sha256())
            .expect("signed");
        certificate.build()
    }

    /// A client's context that trusts no root and takes its peer by
    /// `verify` alone.
    fn verifying(
        verify: impl Fn(&mut X509StoreContextRef) -> Result<(), X509VerifyResult>
        + Send
        + Sync
        + 'static,
    ) -> SslContextBuilder {
        let mut context = SslContextBuilder::new(SslMethod::tls_client()).expect("a context");
        context.set_verify(SslVerifyMode::PEER);
        context.set_cert_verify_callback(verify);
        context
    }

    /// A session of `context` and the count of the calls OpenSSL's own
    /// verification makes to its callback: one for each certificate of the
    /// chain it verifies at the least, every one accepted, so that a chain
    /// it verifies is walked whole.
    fn counted(context: &SslContext) -> (Ssl, Arc<AtomicUsize>) {
        let mut session = Ssl::new(context).expect("a session");
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        session.set_verify_callback(SslVerifyMode::PEER, move |_, _| {
            seen.fetch_add(1, Ordering::SeqCst);
            true
        });
        (session, count)
    }

    /// The DER of `certificate`.
    fn der(certificate: &X509Ref) -> Vec<u8> {
        certificate.to_der().expect("its DER")
    }

    /// A verification's answer: the peer accepted where `accept`, else
    /// refused as the application's.
    fn accepted(accept: bool) -> Result<(), X509VerifyResult> {
        if accept {
            Ok(())
        } else {
            Err(X509VerifyResult::APPLICATION_VERIFICATION)
        }
    }

    /// Verifies: REQ-CRYPTO-282. Technique: partition. Oracle: specification.
    ///
    /// A context's verification replaces OpenSSL's whole verification of
    /// the peer's chain (`SSL_CTX_set_cert_verify_callback(3)`): it is
    /// handed the peer's own certificate before anything is verified, its
    /// answer alone decides -- over a root trusted and one untrusted -- and
    /// OpenSSL's own never runs, which the session's own verification
    /// callback, never called, shows.
    #[test]
    fn the_context_s_verification_alone_decides_over_the_peer() {
        let (socket, server) = greeting(presenting().build());
        let mut refusing = trusting();
        refusing.set_cert_verify_callback(|_| Err(X509VerifyResult::APPLICATION_VERIFICATION));
        let refused = Ssl::new(&refusing.build())
            .expect("a session")
            .connect(socket)
            .expect_err("refused though its root is trusted");
        let (_, midway) = midway(refused).expect("the session, failed");
        assert_eq!(
            midway.ssl().verify_result(),
            X509VerifyResult::APPLICATION_VERIFICATION
        );
        assert_eq!(
            X509VerifyResult::APPLICATION_VERIFICATION.error_string(),
            "application verification failure"
        );
        assert!(server.join().expect("the server").is_err());
        let asked = Arc::new(AtomicUsize::new(0));
        let shown = Arc::clone(&asked);
        let own = der(&certificate());
        let accepting = verifying(move |context| {
            shown.fetch_add(1, Ordering::SeqCst);
            // The peer's own, and nothing of the chain walked yet.
            let own = context.certificate().map(der).as_ref() == Some(&own)
                && context.current_cert().is_none()
                && context.error() == X509VerifyResult::OK;
            accepted(own)
        });
        let (socket, server) = greeting(presenting().build());
        let (session, verified) = counted(&accepting.build());
        let stream = session
            .connect(socket)
            .expect("accepted though no root is trusted");
        assert_eq!(stream.ssl().verify_result(), X509VerifyResult::OK);
        assert_eq!(asked.load(Ordering::SeqCst), 1, "asked once");
        assert_eq!(verified.load(Ordering::SeqCst), 0, "OpenSSL verified none");
        drop(stream);
        drop(server);
    }

    /// Verifies: REQ-CRYPTO-282. Technique: boundary. Oracle: observation.
    ///
    /// A peer is taken by its own certificate however many it sends above
    /// it, none of which is verified (CVE-2026-120664): a hundred issuers,
    /// OpenSSL's default depth, each signing the one below. The twin, the
    /// same chain asked of OpenSSL's own verification, shows that the
    /// session's own verification callback counts every certificate
    /// OpenSSL verifies.
    #[test]
    fn a_hundred_issuers_above_the_peer_s_own_are_never_looked_at() {
        let mut keys: Vec<PKey<Private>> = (0..=ISSUERS).map(|_| p256()).collect();
        let mut chain: Vec<X509> = Vec::with_capacity(ISSUERS + 1);
        chain.push(issued("top", &keys[ISSUERS], None));
        for depth in (0..ISSUERS).rev() {
            let above = chain.last().expect("the one above");
            let made = issued(
                &format!("depth {depth}"),
                &keys[depth],
                Some((above, &keys[depth + 1])),
            );
            chain.push(made);
        }
        let leaf = chain.pop().expect("the peer's own");
        let key = keys.swap_remove(0);
        let own = der(&leaf);
        let peer = || {
            let mut context = SslContextBuilder::new(SslMethod::tls_server()).expect("a context");
            context.set_certificate(&leaf).expect("its certificate");
            context.set_private_key(&key).expect("its key");
            for issuer in chain.iter().rev() {
                context
                    .add_extra_chain_cert(issuer.clone())
                    .expect("an issuer");
            }
            greeting(context.build())
        };
        let asked = Arc::new(AtomicUsize::new(0));
        let shown = Arc::clone(&asked);
        let taken = verifying(move |context| {
            shown.fetch_add(1, Ordering::SeqCst);
            accepted(context.certificate().map(der).as_ref() == Some(&own))
        })
        .build();
        let (socket, served) = peer();
        let (session, verified) = counted(&taken);
        assert!(session.connect(socket).is_ok(), "taken by its own");
        assert_eq!(asked.load(Ordering::SeqCst), 1, "asked once");
        assert_eq!(verified.load(Ordering::SeqCst), 0, "no issuer verified");
        drop(served);
        // The twin: OpenSSL's own verification walks the chain.
        let mut walking = SslContextBuilder::new(SslMethod::tls_client()).expect("a context");
        walking.set_verify(SslVerifyMode::PEER);
        let (socket, served) = peer();
        let (session, verified) = counted(&walking.build());
        assert!(
            session.connect(socket).is_ok(),
            "every certificate accepted"
        );
        let walked = verified.load(Ordering::SeqCst);
        assert!(walked > ISSUERS, "{walked} calls");
        drop(served);
    }

    /// Verifies: REQ-CRYPTO-82. Technique: fault-injection. Oracle: specification.
    ///
    /// A panic of a context's verification refuses the peer and is resumed
    /// in the caller once the handshake has returned.
    #[test]
    fn a_panic_of_the_context_s_verification_refuses_and_resumes_in_the_caller() {
        let (socket, server) = greeting(presenting().build());
        let mut context = trusting();
        context.set_cert_verify_callback(|_| panic!("the verification panics"));
        let session = Ssl::new(&context.build()).expect("a session");
        let caught = catch_unwind(AssertUnwindSafe(move || session.connect(socket).is_ok()));
        let panic = caught.expect_err("the panic resumed");
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"the verification panics")
        );
        assert!(
            server.join().expect("the server").is_err(),
            "the peer was refused"
        );
    }

    /// Verifies: REQ-CRYPTO-82. Technique: fault-injection. Oracle: specification.
    ///
    /// A verification asked outside a handshake -- no session in the store
    /// context to keep a panic in -- refuses, its panic caught and ended
    /// there, never unwound into the caller of the C function.
    #[test]
    fn a_verification_asked_outside_a_handshake_refuses_and_its_panic_ends_there() {
        let verifier = callbacks::CertVerifier::new(|_| panic!("asked outside a handshake"));
        let store = X509StoreBuilder::new().expect("a store").build();
        let chain = Stack::new().expect("an empty chain");
        let mut context = X509StoreContext::new().expect("a context");
        let (answer, result) = context
            .init(&store, &certificate(), &chain, |context| {
                // No session is in the context's extra data: the panic has
                // no session to be kept in until a handshake resumes it.
                let argument = std::ptr::from_ref(&verifier).cast_mut().cast();
                let answer = callbacks::verify_certificates(context.as_ptr(), argument);
                Ok((answer, context.error()))
            })
            .expect("prepared");
        assert_eq!(answer, 0, "refused");
        assert_eq!(result, X509VerifyResult::APPLICATION_VERIFICATION);
    }

    /// Verifies: REQ-CRYPTO-282. Technique: partition. Oracle: specification.
    ///
    /// A context whose verification OpenSSL did not keep -- the callback's
    /// argument null -- refuses every peer, a trusted one too: a
    /// verification asked for and not made is a refusal.
    #[test]
    fn a_context_whose_verification_was_not_kept_refuses_every_peer() {
        let (socket, server) = greeting(presenting().build());
        let context = trusting().build();
        // SAFETY: OS-3, OS-8: the context is live and ours, the callback the
        // crate's; no verifier is its argument, which is what is tested.
        unsafe {
            ffi::SSL_CTX_set_cert_verify_callback(
                context.as_ptr(),
                Some(callbacks::verify_certificates),
                std::ptr::null_mut(),
            );
        }
        let refused = Ssl::new(&context)
            .expect("a session")
            .connect(socket)
            .expect_err("refused though its root is trusted");
        let (_, midway) = midway(refused).expect("the session, failed");
        assert_eq!(
            midway.ssl().verify_result(),
            X509VerifyResult::APPLICATION_VERIFICATION
        );
        assert!(server.join().expect("the server").is_err());
    }

    /// Verifies: REQ-CRYPTO-282. Technique: partition. Oracle: specification.
    ///
    /// A verification set again replaces the one before, which is freed
    /// and never asked again.
    #[test]
    fn a_verification_set_again_replaces_the_one_before_which_is_freed() {
        let first = Arc::new(AtomicUsize::new(0));
        let kept = Arc::clone(&first);
        let mut context = verifying(move |_| {
            kept.fetch_add(1, Ordering::SeqCst);
            accepted(false)
        });
        assert_eq!(Arc::strong_count(&first), 2);
        context.set_cert_verify_callback(|context| accepted(context.certificate().is_some()));
        assert_eq!(Arc::strong_count(&first), 1, "the first freed");
        let (socket, server) = greeting(presenting().build());
        assert!(
            Ssl::new(&context.build())
                .expect("a session")
                .connect(socket)
                .is_ok()
        );
        assert_eq!(first.load(Ordering::SeqCst), 0, "the first never asked");
        drop(server);
    }

    /// The alert a server was told where its handshake was refused, by its
    /// number (RFC 9846 section 6), or `None` where it was made or ended
    /// without one.
    fn told<T>(server: Served<T>) -> Option<u8> {
        let unfinished = server.join().expect("the server").err()?;
        let (_, midway) = midway(unfinished).ok()?;
        match midway.error().unshared() {
            Some(Unshared::Alert(alert)) => Some(alert),
            _ => None,
        }
    }

    /// `certificate_unknown` (RFC 9846 section 6.2).
    const CERTIFICATE_UNKNOWN: u8 = 46;

    /// `handshake_failure` (RFC 9846 section 6.2).
    const HANDSHAKE_FAILURE: u8 = 40;

    /// `illegal_parameter` (RFC 9846 section 6.2).
    const ILLEGAL_PARAMETER: u8 = 47;

    /// Verifies: REQ-CRYPTO-282. Technique: partition. Oracle: specification.
    ///
    /// A refusal is the session's verify result as the verification said
    /// it, and the peer is told the alert libssl gives that result:
    /// `certificate_unknown` for a key not trusted
    /// ([`X509VerifyResult::RPK_UNTRUSTED`]); its twin, the refusal left as
    /// the application's -- what OpenSSL tells of a verification that
    /// answers no -- is told `handshake_failure`, which no certificate's
    /// refusal means (norms-r17-5). A refusal said as `X509_V_OK` is
    /// recorded as the application's: a refused peer is never left
    /// verified.
    #[test]
    fn a_refusal_is_recorded_and_told_as_the_verification_said_it() {
        for (refusal, recorded, alert) in [
            (
                X509VerifyResult::RPK_UNTRUSTED,
                X509VerifyResult::RPK_UNTRUSTED,
                CERTIFICATE_UNKNOWN,
            ),
            (
                X509VerifyResult::APPLICATION_VERIFICATION,
                X509VerifyResult::APPLICATION_VERIFICATION,
                HANDSHAKE_FAILURE,
            ),
            (
                X509VerifyResult::OK,
                X509VerifyResult::APPLICATION_VERIFICATION,
                HANDSHAKE_FAILURE,
            ),
        ] {
            let (socket, server) = greeting(presenting().build());
            let refusing = verifying(move |_| Err(refusal)).build();
            let refused = Ssl::new(&refusing)
                .expect("a session")
                .connect(socket)
                .expect_err("refused");
            let (_, midway) = midway(refused).expect("the session, failed");
            let code = refusal.as_raw();
            assert_eq!(midway.ssl().verify_result(), recorded, "code {code}");
            drop(midway);
            assert_eq!(told(server), Some(alert), "code {code}");
        }
        assert_eq!(
            X509VerifyResult::RPK_UNTRUSTED.error_string(),
            "Raw public key untrusted, no trusted keys configured"
        );
    }

    /// The bytes of the handshake message that carries a TLS 1.3 server's
    /// one certificate beyond the certificate's DER (RFC 9846 section
    /// 4.5.1): the request context's length (1), the list's (3), the
    /// entry's certificate's (3) and its extensions' (2), none.
    const CERTIFICATE_ENTRY: usize = 1 + 3 + 3 + 2;

    /// Verifies: REQ-CRYPTO-285. Technique: boundary. Oracle: specification.
    ///
    /// A context's bound on its peer's certificates holds the handshake
    /// message that carries them: a message of the bound is read and its
    /// certificate verified; one a byte longer is refused by its header --
    /// the peer told `illegal_parameter`, and the verification, which
    /// would be handed the certificate once decoded, never asked. The
    /// twin, OpenSSL's own bound of 100 KiB, takes the longer one.
    #[test]
    fn a_peer_s_certificates_beyond_the_bound_are_refused_before_they_are_read() {
        let exact = der(&certificate()).len() + CERTIFICATE_ENTRY;
        let bounded = |bound: Option<usize>| {
            let asked = Arc::new(AtomicUsize::new(0));
            let shown = Arc::clone(&asked);
            let mut context = verifying(move |_| {
                shown.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
            if let Some(bound) = bound {
                context.set_max_cert_list(u32::try_from(bound).expect("a bound of u32"));
            }
            let (socket, server) = greeting(presenting().build());
            let made = Ssl::new(&context.build())
                .expect("a session")
                .connect(socket)
                .is_ok();
            (made, asked.load(Ordering::SeqCst), told(server))
        };
        assert_eq!(bounded(Some(exact)), (true, 1, None), "at the bound");
        assert_eq!(
            bounded(Some(exact - 1)),
            (false, 0, Some(ILLEGAL_PARAMETER)),
            "a byte beyond it"
        );
        assert_eq!(bounded(None), (true, 1, None), "OpenSSL's own bound");
    }
}
