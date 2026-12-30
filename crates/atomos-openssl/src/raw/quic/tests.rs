// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The QUIC handshake through OpenSSL's interface for third-party stacks,
//! between two of its sessions, with no packets: each side's bytes handed
//! to the other in the order they were written, as a QUIC stack hands them
//! on once it has decrypted them.

use core::ffi::c_uchar;
use std::any::Any;
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::Arc;

use atomos_foreign::{Caught, contain};
use proptest::prelude::*;

use super::{
    CipherSuite, Direction, Exchange, HandshakeFailed, HeaderProtection, Kept, Level, PANIC_IN_KEY,
    Progress, QuicContext, QuicTls, Role, SecretLevel, borrowed, crypto_receive, crypto_release,
    crypto_send, kept_index, offered_protocol, with_exchange, yield_secret,
};
use crate::error::Refusal;
use crate::pkey::PKey;
use crate::raw::foreign::ForeignTypeRef;
use crate::raw::sys as ffi;
use crate::ssl::SslVerifyMode;
use crate::x509::X509;

/// The groups of the link (contactproof §5.2): the hybrid of P-384 and
/// ML-KEM-1024 alone.
const GROUPS: &str = "SecP384r1MLKEM1024";
const PROTOCOL: &[u8] = b"atomos-link";
const IDENTITY: &[u8] = b"atomos-link";
const KEY: [u8; 48] = [7; 48];

fn context(role: Role, protocol: &[u8], identity: &[u8], key: &[u8]) -> QuicContext {
    QuicContext::new(
        role,
        CipherSuite::Aes256GcmSha384,
        GROUPS,
        protocol,
        identity,
        key,
    )
    .expect("the context is made")
}

fn link(role: Role) -> QuicContext {
    context(role, PROTOCOL, IDENTITY, &KEY)
}

/// What a side wrote, by level, in the order it wrote it.
type Flights = Vec<(Level, Vec<u8>)>;

/// The pieces `tls` wrote, taken.
fn written(tls: &mut QuicTls) -> Flights {
    std::iter::from_fn(|| tls.outgoing()).collect()
}

/// Both handshakes run to their end, each side's pieces handed to the
/// other; what each wrote, and how each ended.
struct Run {
    client: QuicTls,
    server: QuicTls,
    client_wrote: Flights,
    server_wrote: Flights,
    client_end: Result<Progress, HandshakeFailed>,
    server_end: Result<Progress, HandshakeFailed>,
}

fn run(client: &QuicContext, server: &QuicContext) -> Run {
    let mut client = QuicTls::new(client, b"client parameters".to_vec()).expect("a client starts");
    let mut server = QuicTls::new(server, b"server parameters".to_vec()).expect("a server starts");
    let (mut client_wrote, mut server_wrote) = (Flights::new(), Flights::new());
    let mut client_end = Ok(Progress::Handshaking);
    let mut server_end = Ok(Progress::Handshaking);
    for _ in 0..4 {
        let flight = written(&mut client);
        for (_, bytes) in &flight {
            if server_end.is_ok() {
                server_end = server.read(bytes);
            }
        }
        client_wrote.extend(flight);
        let flight = written(&mut server);
        for (_, bytes) in &flight {
            if client_end.is_ok() {
                client_end = client.read(bytes);
            }
        }
        server_wrote.extend(flight);
        if client_end.is_err() || server_end.is_err() {
            break;
        }
    }
    Run {
        client,
        server,
        client_wrote,
        server_wrote,
        client_end,
        server_end,
    }
}

fn secrets(tls: &mut QuicTls) -> Vec<(SecretLevel, Direction, Vec<u8>)> {
    std::iter::from_fn(|| tls.secret())
        .map(|secret| (secret.level, secret.direction, secret.bytes.clone()))
        .collect()
}

fn levels(flights: &Flights) -> Vec<Level> {
    let mut levels: Vec<Level> = flights.iter().map(|(level, _)| *level).collect();
    levels.dedup();
    levels
}

/// Verifies: REQ-CRYPTO-278. Technique: scenario. Oracle: specification.
#[test]
fn the_link_s_handshake_is_psk_dhe_with_the_hybrid_group_and_no_certificate() {
    let run = run(&link(Role::Client), &link(Role::Server));
    assert_eq!(
        run.client_end.expect("the client completes"),
        Progress::Complete
    );
    assert_eq!(
        run.server_end.expect("the server completes"),
        Progress::Complete
    );
    for tls in [&run.client, &run.server] {
        assert!(tls.is_complete());
        assert_eq!(
            tls.ssl().group_name(),
            Some(GROUPS),
            "a fresh hybrid key exchange"
        );
        assert_eq!(
            tls.ssl()
                .current_cipher()
                .map(super::super::ssl::SslCipherRef::name),
            Some("TLS_AES_256_GCM_SHA384")
        );
        assert!(
            tls.ssl().session_reused(),
            "authenticated by the pre-shared key"
        );
        assert!(
            tls.ssl().peer_certificate().is_none(),
            "no certificate either way"
        );
        assert_eq!(tls.ssl().selected_alpn_protocol(), Some(PROTOCOL));
    }
    assert_eq!(
        run.client.peer_parameters(),
        Some(&b"server parameters"[..])
    );
    assert_eq!(
        run.server.peer_parameters(),
        Some(&b"client parameters"[..])
    );
    // The client's hello at Initial, its Finished at Handshake; the server's
    // hello at Initial, the rest of its flight at Handshake; nothing after.
    assert_eq!(
        levels(&run.client_wrote),
        [Level::Initial, Level::Handshake]
    );
    assert_eq!(
        levels(&run.server_wrote),
        [Level::Initial, Level::Handshake]
    );
    let (mut one, mut other) = ([0; 32], [0; 32]);
    run.client
        .export("EXPORTER-atomos-link-evidence", b"", &mut one)
        .expect("exported");
    run.server
        .export("EXPORTER-atomos-link-evidence", b"", &mut other)
        .expect("exported");
    assert_eq!(one, other, "both ends export the same bytes");
    assert_ne!(one, [0; 32]);
}

/// Verifies: REQ-CRYPTO-278. Technique: scenario. Oracle: relation.
#[test]
fn each_side_s_write_secret_is_the_other_s_read_secret_at_each_level() {
    let mut run = run(&link(Role::Client), &link(Role::Server));
    let client = secrets(&mut run.client);
    let server = secrets(&mut run.server);
    assert_eq!(
        client.len(),
        4,
        "a read and a write secret at Handshake and Application"
    );
    assert_eq!(server.len(), 4);
    for (level, direction, bytes) in &client {
        assert_eq!(bytes.len(), 48, "as long as SHA-384's output");
        let other = match direction {
            Direction::Read => Direction::Write,
            Direction::Write => Direction::Read,
        };
        let matching = server
            .iter()
            .find(|(their_level, their_direction, _)| {
                their_level == level && *their_direction == other
            })
            .expect("the server has the matching secret");
        assert_eq!(&matching.2, bytes);
    }
    assert!(run.client.secret().is_none(), "each secret is taken once");
}

/// Verifies: REQ-CRYPTO-278. Technique: state-transition. Oracle: specification.
#[test]
fn a_completed_handshake_reads_on_without_a_change() {
    let mut run = run(&link(Role::Client), &link(Role::Server));
    assert_eq!(
        run.client.read(&[]).expect("nothing to read"),
        Progress::Complete
    );
    assert_eq!(
        run.server.read(&[]).expect("nothing to read"),
        Progress::Complete
    );
    assert!(run.server.outgoing().is_none(), "no session ticket is sent");
}

/// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
#[test]
fn a_key_not_the_server_s_fails_its_binder_with_decrypt_error() {
    let client = context(Role::Client, PROTOCOL, IDENTITY, &[8; 48]);
    let run = run(&client, &link(Role::Server));
    let failed = run.server_end.expect_err("the binder does not verify");
    assert_eq!(
        failed.alert,
        Some(51),
        "decrypt_error (RFC 9846 section 6.2)"
    );
    assert!(
        failed.to_string().contains("alert 51"),
        "{}",
        atomos_error::said(&failed)
    );
    assert!(!run.server.is_complete());
}

/// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
#[test]
fn an_identity_the_server_does_not_know_gets_no_handshake() {
    let client = context(Role::Client, PROTOCOL, b"another", &KEY);
    let run = run(&client, &link(Role::Server));
    let failed = run.server_end.expect_err("no key and no certificate");
    assert!(failed.alert.is_some(), "an alert is sent");
}

/// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
#[test]
fn a_protocol_the_server_does_not_speak_ends_with_no_application_protocol() {
    let client = context(Role::Client, b"h3", IDENTITY, &KEY);
    let run = run(&client, &link(Role::Server));
    let failed = run.server_end.expect_err("no protocol in common");
    assert_eq!(
        failed.alert,
        Some(120),
        "no_application_protocol (RFC 7301)"
    );
}

/// Verifies: REQ-CRYPTO-278. Technique: fault-injection. Oracle: specification.
#[test]
fn a_mode_without_key_exchange_would_show_as_no_group() {
    // The breaker of the group check: ends that allow and prefer `psk_ke`
    // (which a context of this module never does) agree on no group, and
    // `group` says so -- so a check that a group was used tells the modes
    // apart.
    let mut client = link(Role::Client);
    let mut server = link(Role::Server);
    for context in [&mut client, &mut server] {
        // ssl.h: SSL_OP_ALLOW_NO_DHE_KEX is SSL_OP_BIT(10),
        // SSL_OP_PREFER_NO_DHE_KEX SSL_OP_BIT(35).
        // SAFETY: OS-3: the context is live and ours for the call.
        unsafe { ffi::SSL_CTX_set_options(context.context_mut().as_ptr(), (1 << 10) | (1 << 35)) };
    }
    let run = run(&client, &server);
    assert_eq!(run.client_end.expect("completes"), Progress::Complete);
    assert_eq!(run.client.ssl().group_name(), None);
    assert_eq!(run.server.ssl().group_name(), None);
}

/// Verifies: REQ-CRYPTO-271, REQ-CRYPTO-275, REQ-CRYPTO-278. Technique: boundary, partition.
/// Oracle: specification.
#[test]
fn a_context_refuses_a_key_of_another_length_and_an_empty_protocol_or_identity() {
    /// A case: the protocol, the identity and the key a context is made
    /// with, and what its refusal is held to, its kind.
    type Case<'a> = (
        &'a [u8],
        &'a [u8],
        &'a [u8],
        &'a dyn Fn(Option<Refusal>) -> bool,
    );
    let wrong_length = |r: Option<Refusal>| matches!(r, Some(Refusal::WrongLength(_)));
    let out_of_range = |r: Option<Refusal>| matches!(r, Some(Refusal::OutOfRange(_)));
    let malformed = |r: Option<Refusal>| matches!(r, Some(Refusal::Malformed(_)));
    let cases: [Case<'_>; 4] = [
        (PROTOCOL, IDENTITY, &[7; 32][..], &wrong_length),
        (&b""[..], IDENTITY, &KEY[..], &out_of_range),
        (&[b'a'; 256][..], IDENTITY, &KEY[..], &out_of_range),
        (PROTOCOL, &b""[..], &KEY[..], &malformed),
    ];
    for (protocol, identity, key, kind) in cases {
        let refused = QuicContext::new(
            Role::Server,
            CipherSuite::Aes256GcmSha384,
            GROUPS,
            protocol,
            identity,
            key,
        )
        .expect_err("refused");
        assert!(kind(refused.refusal()), "{}", atomos_error::said(&refused));
    }
    assert!(
        QuicContext::new(
            Role::Client,
            CipherSuite::Aes256GcmSha384,
            "NoSuchGroup",
            PROTOCOL,
            IDENTITY,
            &KEY
        )
        .is_err(),
        "a group OpenSSL does not have"
    );
    assert!(format!("{:?}", link(Role::Client)).contains("Client"));
}

/// Verifies: REQ-CRYPTO-274. Technique: partition. Oracle: specification.
#[test]
fn a_secret_is_never_printed() {
    let mut run = run(&link(Role::Client), &link(Role::Server));
    let secret = run.client.secret().expect("a secret");
    let printed = format!("{secret:?}");
    assert!(printed.contains("length: 48"), "{printed}");
    assert!(
        !printed.contains(&format!("{:?}", secret.bytes)),
        "{printed}"
    );
    assert!(format!("{:?}", run.client).contains("complete: true"));
}

/// The exchange of a test, and its pointer as OpenSSL is given it.
fn exchange() -> Box<Exchange> {
    Box::new(Exchange::new(Role::Client, Vec::new()))
}

fn argument(exchange: &mut Exchange) -> *mut c_void {
    ptr::from_mut(exchange).cast()
}

/// The panic `caught` resumes, caught again: its payload.
fn resumed(caught: &Caught) -> Box<dyn Any + Send> {
    catch_unwind(AssertUnwindSafe(|| caught.resume())).expect_err("a panic resumed")
}

/// Verifies: OS-8, REQ-CRYPTO-278. Technique: state-transition. Oracle: specification.
#[test]
fn bytes_sent_go_to_the_level_of_the_newest_write_secret() {
    let mut exchange = exchange();
    let mut consumed = 0;
    // SAFETY: OS-8: a live exchange, reached by nothing else during the
    // call; a buffer of its length; OpenSSL's out-parameter, ours here.
    let sent = unsafe {
        crypto_send(
            ptr::null_mut(),
            b"hello".as_ptr(),
            5,
            &raw mut consumed,
            argument(&mut exchange),
        )
    };
    assert_eq!((sent, consumed), (1, 5), "all taken");
    let secret = [1; 48];
    // SAFETY: OS-8: as above; a secret of its length.
    let yielded = unsafe {
        yield_secret(
            ptr::null_mut(),
            2,
            1,
            secret.as_ptr(),
            secret.len(),
            argument(&mut exchange),
        )
    };
    assert_eq!(yielded, 1);
    // SAFETY: OS-8: as above.
    unsafe {
        crypto_send(
            ptr::null_mut(),
            b"done".as_ptr(),
            4,
            &raw mut consumed,
            argument(&mut exchange),
        )
    };
    assert_eq!(exchange.outgoing[0], b"hello");
    assert_eq!(exchange.outgoing[1], b"done");
    assert_eq!(exchange.write_level, Some(Level::Handshake));
}

/// Verifies: REQ-CRYPTO-278, OS-8. Technique: partition. Oracle: specification.
#[test]
fn a_secret_of_no_level_or_of_early_data_is_refused() {
    let mut exchange = exchange();
    let secret = [1; 48];
    // ssl.h's `OSSL_RECORD_PROTECTION_LEVEL_NONE` and `_EARLY`, levels the
    // binding names nowhere else, and one past the last.
    let refused = [0, 1, ffi::OSSL_RECORD_PROTECTION_LEVEL_APPLICATION + 1];
    for level in refused.map(|level| u32::try_from(level).expect("a level")) {
        // SAFETY: OS-8: a live exchange; a secret of its length.
        let yielded = unsafe {
            yield_secret(
                ptr::null_mut(),
                level,
                0,
                secret.as_ptr(),
                secret.len(),
                argument(&mut exchange),
            )
        };
        assert_eq!(yielded, 0, "level {level}");
    }
    assert!(exchange.secrets.is_empty());
}

/// Verifies: OS-6, OS-8. Technique: state-transition. Oracle: specification.
#[test]
fn one_record_is_lent_at_a_time_and_released_whole() {
    let mut exchange = exchange();
    exchange.received = b"abc".to_vec();
    let (mut buffer, mut read): (*const c_uchar, usize) = (ptr::null(), 0);
    // SAFETY: OS-8: a live exchange; the out-parameters ours.
    let answer = unsafe {
        crypto_receive(
            ptr::null_mut(),
            &raw mut buffer,
            &raw mut read,
            argument(&mut exchange),
        )
    };
    assert_eq!(answer, 1);
    assert_eq!(read, 3);
    // SAFETY: OS-6: the lent bytes, three, live in the exchange.
    let lent = unsafe { std::slice::from_raw_parts(buffer, read) };
    assert_eq!(lent, b"abc");
    exchange.received = b"d".to_vec();
    // SAFETY: OS-8: as above.
    let answer = unsafe {
        crypto_receive(
            ptr::null_mut(),
            &raw mut buffer,
            &raw mut read,
            argument(&mut exchange),
        )
    };
    assert_eq!(answer, 0, "a second record before the first was released");
    // SAFETY: OS-8: as above.
    let released = unsafe { crypto_release(ptr::null_mut(), 2, argument(&mut exchange)) };
    assert_eq!(released, 0, "a part of it");
    assert!(exchange.lent.is_some(), "still lent");
    // SAFETY: OS-8: as above.
    let released = unsafe { crypto_release(ptr::null_mut(), 3, argument(&mut exchange)) };
    assert_eq!(released, 1);
    assert!(exchange.lent.is_none());
    // SAFETY: OS-8: as above.
    let released = unsafe { crypto_release(ptr::null_mut(), 0, argument(&mut exchange)) };
    assert_eq!(released, 0, "nothing lent");
    // SAFETY: OS-8: as above.
    unsafe {
        crypto_receive(
            ptr::null_mut(),
            &raw mut buffer,
            &raw mut read,
            argument(&mut exchange),
        )
    };
    assert_eq!(read, 1, "the next record: what came since");
    // SAFETY: OS-8: as above.
    let released = unsafe { crypto_release(ptr::null_mut(), 1, argument(&mut exchange)) };
    assert_eq!(released, 1);
    // SAFETY: OS-8: as above.
    let answered = unsafe {
        crypto_receive(
            ptr::null_mut(),
            &raw mut buffer,
            &raw mut read,
            argument(&mut exchange),
        )
    };
    assert_eq!((answered, read), (1, 0), "nothing received: no record");
    assert!(
        exchange.lent.is_none(),
        "and nothing lent, so the next is not refused"
    );
}

/// Verifies: OS-8, REQ-CRYPTO-276, REQ-BINDING-1. Technique: error guessing, a callback's body
/// that panics. Oracle: decision 0422 section 5.1 -- the callback answers
/// OpenSSL its failure, 0, and the exchange's slot resumes the panic's own
/// payload.
#[test]
fn a_panic_in_a_callback_answers_zero_and_is_kept_for_the_caller() {
    let mut exchange = exchange();
    // SAFETY: OS-8: a live exchange.
    let answer = unsafe { with_exchange(argument(&mut exchange), |_| panic!("a callback's own")) };
    assert_eq!(answer, 0);
    assert_eq!(
        resumed(&exchange.caught).downcast_ref::<&str>(),
        Some(&"a callback's own")
    );
}

/// Verifies: OS-8, REQ-CRYPTO-276, REQ-BINDING-1. Technique: a worked example, a panic kept in
/// the client's slot before a read. Oracle: decision 0422 section 5.1 --
/// the read resumes it on the caller's thread once OpenSSL has returned,
/// with its payload, and the slot then holds nothing.
#[test]
fn a_kept_panic_is_resumed_once_openssl_returned() {
    let mut run = run(&link(Role::Client), &link(Role::Server));
    // SAFETY: OS-3: the exchange is live, and nothing else reaches it here.
    let caught = Arc::clone(&unsafe { run.client.exchange.0.as_ref() }.caught);
    contain(&caught, (), || panic!("kept"));
    let resumed = catch_unwind(AssertUnwindSafe(|| run.client.read(&[]))).expect_err("resumed");
    assert_eq!(resumed.downcast_ref::<&str>(), Some(&"kept"));
    assert!(!caught.holds(), "resumed once");
}

/// Verifies: REQ-BINDING-1. Technique: a worked example, a server's
/// session. Oracle: decision 0422 section 5.1 -- the session's extra data
/// keeps the very slot its exchange resumes, and the context's profile.
#[test]
fn the_context_s_callbacks_keep_their_panics_in_the_slot_of_the_session_s_exchange() {
    let context = link(Role::Server);
    let tls = QuicTls::new(&context, b"server".to_vec()).expect("a server starts");
    // SAFETY: OS-3: the session is live and ours.
    let kept = unsafe { super::kept(tls.ssl.as_ptr()) }.expect("kept");
    // SAFETY: OS-3: the exchange is live, and nothing else reaches it here.
    let exchange = unsafe { tls.exchange.0.as_ref() };
    assert!(Arc::ptr_eq(&kept.caught, &exchange.caught));
    assert!(Arc::ptr_eq(&kept.profile, &context.profile));
}

/// Verifies: REQ-CRYPTO-277, REQ-CRYPTO-278. Technique: syntax, boundary. Oracle: specification.
#[test]
fn the_offered_protocol_is_found_by_its_length_byte() {
    assert_eq!(
        offered_protocol(b"\x02h3\x0batomos-link", PROTOCOL),
        Some(PROTOCOL)
    );
    assert_eq!(
        offered_protocol(b"\x0batomos-link", PROTOCOL),
        Some(PROTOCOL)
    );
    assert_eq!(offered_protocol(b"\x02h3", PROTOCOL), None);
    assert_eq!(
        offered_protocol(b"\x0catomos-link", PROTOCOL),
        None,
        "cut short"
    );
    assert_eq!(offered_protocol(b"", PROTOCOL), None);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CRYPTO-277. Technique: property. Oracle: invariant.
    #[test]
    fn any_list_of_protocols_is_read_without_a_panic(list in proptest::collection::vec(any::<u8>(), 0..64)) {
        if let Some(name) = offered_protocol(&list, PROTOCOL) {
            prop_assert_eq!(name, PROTOCOL);
        }
    }
}

/// Verifies: REQ-CRYPTO-268, REQ-CRYPTO-271. Technique: partition. Oracle: specification.
#[test]
fn the_header_mask_is_aes_of_the_sample() {
    // RFC 9001 appendix A.2 and A.3: the client's and the server's Initial
    // header protection keys, the samples and the masks' first five bytes.
    let hex = |text: &str| atomos_hexadecimal::decode::<Vec<u8>>(text).expect("hex");
    let aes = HeaderProtection::aes_128().expect("AES-128");
    assert_eq!(aes.key_length(), 16);
    for (key, sample, mask) in [
        (
            "9f50449e04a0e810283a1e9933adedd2",
            "d1b1c98dd7689fb8ec11d242b123dc9b",
            "437b9aec36",
        ),
        (
            "c206b8d9b9f0f37644430b490eeaa314",
            "2cd0991cd25b0aac406a5816b6394100",
            "2ec0d8356a",
        ),
    ] {
        let sample: [u8; 16] = hex(sample).try_into().expect("a block");
        let found = aes.mask(&hex(key), &sample).expect("masked");
        assert_eq!(found[..5], hex(mask)[..]);
    }
    // FIPS 197 appendix C.1 and C.3: AES-128 and AES-256 of one block.
    let block: [u8; 16] = hex("00112233445566778899aabbccddeeff")
        .try_into()
        .expect("a block");
    let key = hex("000102030405060708090a0b0c0d0e0f");
    assert_eq!(
        aes.mask(&key, &block).expect("masked")[..],
        hex("69c4e0d86a7b0430d8cdb78070b4c55a")[..]
    );
    let aes = HeaderProtection::aes_256().expect("AES-256");
    assert_eq!(aes.key_length(), 32);
    let key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    assert_eq!(
        aes.mask(&key, &block).expect("masked")[..],
        hex("8ea2b7ca516745bfeafc49904b496089")[..]
    );
    assert!(
        matches!(
            aes.mask(&key[..16], &block)
                .map_err(|error| error.refusal()),
            Err(Some(Refusal::WrongLength(_)))
        ),
        "a key of the other cipher's length"
    );
}

/// Verifies: OS-8, REQ-BINDING-1. Technique: a worked example, the index asked
/// twice. Oracle: `SSL_get_ex_new_index(3)` -- one index for the program,
/// so that every session keeps its slot, the one its callbacks' panics are
/// kept in, at the same place.
#[test]
fn the_kept_index_is_made_once() {
    let one = kept_index().expect("made");
    let other = kept_index().expect("found");
    assert_eq!(one.as_raw(), other.as_raw());
}

/// Verifies: REQ-CRYPTO-278. Technique: scenario. Oracle: specification.
#[test]
fn a_hello_retried_for_the_hybrid_group_keeps_the_pre_shared_key() {
    // A client whose first key share is P-384's: the server, of the hybrid
    // alone, asks again (HelloRetryRequest), and the client's second hello
    // binds its key under the suite's hash, which OpenSSL now names.
    let client = QuicContext::new(
        Role::Client,
        CipherSuite::Aes256GcmSha384,
        "P-384:SecP384r1MLKEM1024",
        PROTOCOL,
        IDENTITY,
        &KEY,
    )
    .expect("the context is made");
    let run = run(&client, &link(Role::Server));
    assert_eq!(run.client_end.expect("completes"), Progress::Complete);
    assert_eq!(run.client.ssl().group_name(), Some(GROUPS));
    assert!(run.client.ssl().session_reused());
}

/// A session of `context` that keeps no profile.
fn bare(context: &QuicContext) -> crate::ssl::Ssl {
    crate::ssl::Ssl::new(&context.context).expect("a session")
}

/// `ssl` keeping `context`'s profile and a slot of its own; the slot.
fn keeping(ssl: &mut crate::ssl::Ssl, context: &QuicContext) -> Arc<Caught> {
    let caught = Arc::new(Caught::new());
    ssl.set_ex_data(
        kept_index().expect("an index"),
        Kept {
            profile: Arc::clone(&context.profile),
            caught: Arc::clone(&caught),
        },
    )
    .expect("kept");
    caught
}

/// Verifies: OS-8, REQ-CRYPTO-278. Technique: fault-injection. Oracle: specification.
#[test]
fn a_session_without_its_profile_offers_and_finds_no_key() {
    let context = link(Role::Server);
    let ssl = bare(&context);
    let mut session = ptr::NonNull::<ffi::SSL_SESSION>::dangling().as_ptr();
    // SAFETY: OS-8: a live session; the identity's bytes; the out-parameter
    // ours.
    let found = unsafe {
        super::find_session(
            ssl.as_ptr(),
            IDENTITY.as_ptr(),
            IDENTITY.len(),
            &raw mut session,
        )
    };
    assert_eq!((found, session), (1, ptr::null_mut()));
    let (mut identity, mut length) = (ptr::null(), 0);
    session = ptr::NonNull::<ffi::SSL_SESSION>::dangling().as_ptr();
    // SAFETY: OS-3, OS-8: as above.
    let used = unsafe {
        super::use_session(
            ssl.as_ptr(),
            ptr::null(),
            &raw mut identity,
            &raw mut length,
            &raw mut session,
        )
    };
    assert_eq!((used, session), (1, ptr::null_mut()));
}

/// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
#[test]
fn a_hash_not_the_suite_s_gets_no_key() {
    let context = link(Role::Client);
    let mut ssl = bare(&context);
    keeping(&mut ssl, &context);
    let (mut identity, mut length) = (ptr::null(), 0);
    let mut session = ptr::NonNull::<ffi::SSL_SESSION>::dangling().as_ptr();
    // SAFETY: OS-8: a live session with its profile; SHA-256, a live hash;
    // the out-parameters ours.
    let used = unsafe {
        super::use_session(
            ssl.as_ptr(),
            crate::md::Algorithm::Sha256.offered(),
            &raw mut identity,
            &raw mut length,
            &raw mut session,
        )
    };
    assert_eq!((used, session), (1, ptr::null_mut()));
}

/// Verifies: REQ-CRYPTO-271. Technique: boundary. Oracle: specification.
#[test]
fn a_key_longer_than_a_master_key_makes_no_session() {
    let context = link(Role::Client);
    let ssl = bare(&context);
    let profile = |key: &[u8]| super::Profile {
        role: Role::Client,
        suite: CipherSuite::Aes256GcmSha384,
        identity: IDENTITY.to_vec(),
        key: key.to_vec(),
    };
    // SAFETY: OS-3: a live session.
    assert!(unsafe { super::psk_session(ssl.as_ptr(), &profile(&[7; 600])) }.is_null());
    let profile = profile(&KEY);
    // SAFETY: OS-3: a live session.
    let made = unsafe { super::psk_session(ssl.as_ptr(), &profile) };
    assert!(!made.is_null());
    // SAFETY: OS-5: the session the call made is ours here, freed once.
    unsafe { ffi::SSL_SESSION_free(made) };
}

/// Verifies: OS-8, REQ-CRYPTO-276, REQ-BINDING-1. Technique: equivalence
/// partitioning, fault-injection -- the server's and the client's callback
/// of the context's, each panicking. Oracle: decision 0422 section 5.1 and
/// OS-8 -- each answers OpenSSL its refusal, 0, and keeps its panic in the
/// session's slot, which resumes it.
#[test]
fn a_panic_of_a_context_s_callback_is_its_refusal_and_kept_for_the_session() {
    for role in [Role::Server, Role::Client] {
        let context = link(role);
        let mut ssl = bare(&context);
        let caught = keeping(&mut ssl, &context);
        let mut session = ptr::NonNull::<ffi::SSL_SESSION>::dangling().as_ptr();
        let (mut identity, mut length) = (ptr::null(), 0);
        PANIC_IN_KEY.set(true);
        let answer = match role {
            // SAFETY: OS-8: a live session keeping its profile; the
            // identity's bytes; the out-parameter ours.
            Role::Server => unsafe {
                super::find_session(
                    ssl.as_ptr(),
                    IDENTITY.as_ptr(),
                    IDENTITY.len(),
                    &raw mut session,
                )
            },
            // SAFETY: OS-8: a live session keeping its profile; no hash
            // asked for; the out-parameters ours.
            Role::Client => unsafe {
                super::use_session(
                    ssl.as_ptr(),
                    ptr::null(),
                    &raw mut identity,
                    &raw mut length,
                    &raw mut session,
                )
            },
        };
        PANIC_IN_KEY.set(false);
        assert_eq!(answer, 0, "{role:?}: refused");
        assert_eq!(
            resumed(&caught).downcast_ref::<&str>(),
            Some(&"a pre-shared key's panic inside OpenSSL"),
            "{role:?}"
        );
    }
}

/// Verifies: REQ-CRYPTO-278, OS-4. Technique: state-transition. Oracle: specification.
#[test]
fn before_its_handshake_a_session_has_no_protocol_group_or_peer_parameters() {
    let server = QuicTls::new(&link(Role::Server), Vec::new()).expect("a server");
    assert_eq!(server.ssl().selected_alpn_protocol(), None);
    assert_eq!(server.ssl().group_name(), None);
    assert_eq!(server.peer_parameters(), None);
    assert!(!server.is_complete());
}

/// A link's server that also has a certificate to offer, to a client whose
/// identity it does not know.
fn presenting() -> QuicContext {
    let mut server = link(Role::Server);
    let certificate = X509::from_pem(include_bytes!("../../../tests/fixtures/tls/cert.pem"))
        .expect("the fixture certificate");
    let key = PKey::private_key_from_pem(include_bytes!("../../../tests/fixtures/tls/key.pem"))
        .expect("the fixture key");
    let context = server.context_mut().as_ptr();
    // SAFETY: OS-3: the context and the certificate are live; the context
    // takes a reference of its own.
    let certified = unsafe { ffi::SSL_CTX_use_certificate(context, certificate.as_ptr()) };
    // SAFETY: OS-3: the context and the key are live; the context takes a
    // reference of its own.
    let with_key = unsafe { ffi::SSL_CTX_use_PrivateKey(context, key.as_ptr()) };
    let used = certified + with_key;
    assert_eq!(used, 2, "the server has its certificate");
    server
}

/// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: specification.
#[test]
fn a_server_that_answers_with_a_certificate_is_refused_by_the_client() {
    // A server that does not know the client's identity, and has a
    // certificate to offer in place of the key; the control, a client told
    // to verify nothing, completes with it -- so the refusal is the
    // verification's, the one the link's client asks for.
    let server = presenting();
    let refused = run(&context(Role::Client, PROTOCOL, b"another", &KEY), &server);
    let failed = refused.client_end.expect_err("the certificate is refused");
    assert!(failed.alert.is_some(), "an alert is sent");
    assert!(!refused.client.is_complete());
    assert!(
        refused
            .client
            .export("EXPORTER-atomos", b"", &mut [0; 32])
            .is_err()
    );
    let mut unverified = context(Role::Client, PROTOCOL, b"another", &KEY);
    // SAFETY: OS-3: the context is live and ours; no callback is given.
    unsafe { ffi::SSL_CTX_set_verify(unverified.context_mut().as_ptr(), 0, None) };
    let control = run(&unverified, &server);
    assert_eq!(control.client_end.expect("completes"), Progress::Complete);
    assert!(control.client.ssl().peer_certificate().is_some());
}

/// Verifies: OS-8, REQ-CRYPTO-276. Technique: fault-injection. Oracle: specification.
#[test]
fn a_panic_inside_a_handshake_is_contained_and_resumed_after_it() {
    let (client, server) = (link(Role::Client), link(Role::Server));
    let mut client = QuicTls::new(&client, b"client".to_vec()).expect("a client starts");
    let mut server = QuicTls::new(&server, b"server".to_vec()).expect("a server starts");
    // SAFETY: OS-3: the exchange is live, and nothing else reaches it here.
    unsafe { server.exchange.0.as_mut() }.panic_on_parameters = true;
    let hello = written(&mut client);
    let resumed = catch_unwind(AssertUnwindSafe(|| {
        for (_, bytes) in &hello {
            let _ = server.read(bytes);
        }
    }))
    .expect_err("resumed once OpenSSL returned");
    assert_eq!(
        resumed.downcast_ref::<&str>(),
        Some(&"a callback's panic inside OpenSSL")
    );
    assert!(!server.is_complete());
}

/// Verifies: OS-8, REQ-CRYPTO-276. Technique: state-transition, fault-injection. Oracle:
/// specification.
///
/// A callback's panic is kept and resumed once OpenSSL returned
/// (archreview-r75 R75-13): each side's pre-shared key callback panicking
/// during its handshake; OS-8's text, as `raw`'s module documentation
/// states it, decides.
#[test]
fn a_panic_of_either_pre_shared_key_callback_is_resumed_once_openssl_returned() {
    // The client's `use_session` runs as it writes its hello.
    let client = link(Role::Client);
    PANIC_IN_KEY.set(true);
    let started = catch_unwind(AssertUnwindSafe(|| {
        QuicTls::new(&client, b"client".to_vec())
    }));
    PANIC_IN_KEY.set(false);
    let resumed = started.expect_err("the client's panic resumed");
    assert_eq!(
        resumed.downcast_ref::<&str>(),
        Some(&"a pre-shared key's panic inside OpenSSL")
    );
    // The server's `find_session` runs as it reads the client's hello.
    let server = link(Role::Server);
    let mut client = QuicTls::new(&client, b"client".to_vec()).expect("a client starts");
    let mut server = QuicTls::new(&server, b"server".to_vec()).expect("a server starts");
    let hello = written(&mut client);
    PANIC_IN_KEY.set(true);
    let read = catch_unwind(AssertUnwindSafe(|| {
        for (_, bytes) in &hello {
            let _ = server.read(bytes);
        }
    }));
    PANIC_IN_KEY.set(false);
    let resumed = read.expect_err("the server's panic resumed");
    assert_eq!(
        resumed.downcast_ref::<&str>(),
        Some(&"a pre-shared key's panic inside OpenSSL")
    );
    assert!(!server.is_complete());
}

/// Verifies: REQ-CRYPTO-276. Technique: fault-injection. Oracle: specification.
///
/// Every TLS call of the crate is made on an empty error queue
/// (ATTRIBUTION.md; archreview-r75 R75-13): an error an earlier call left on
/// the thread's queue is planted; `SSL_get_error(3)` decides: the queue
/// "must be empty before the TLS/SSL I/O operation is attempted", else its
/// answer is `SSL_ERROR_SSL`. During the handshake OpenSSL's state machine
/// empties the queue itself before it reads; once the handshake is
/// complete, `SSL_read_ex` does not, and the planted error would end a
/// session that has nothing new to read.
#[test]
fn an_error_left_on_the_queue_is_not_taken_for_the_session_s() {
    // An error of an earlier call, left on this thread's queue: a fetch of
    // a cipher OpenSSL does not have.
    let plant = || {
        // SAFETY: OS-2: OpenSSL is initialised, as the contexts exist.
        // OS-7: the name is a C string; null asks for the default library
        // context and properties. Nothing is fetched, the answer null.
        let fetched = unsafe {
            ffi::EVP_CIPHER_fetch(ptr::null_mut(), c"NO-SUCH-CIPHER".as_ptr(), ptr::null())
        };
        assert!(fetched.is_null());
    };
    let (client, server) = (link(Role::Client), link(Role::Server));
    plant();
    assert!(
        !crate::error::ErrorStack::get().errors().is_empty(),
        "the plant leaves an error"
    );
    let mut client = QuicTls::new(&client, b"client".to_vec()).expect("a client starts");
    let mut server = QuicTls::new(&server, b"server".to_vec()).expect("a server starts");
    for (_, bytes) in &written(&mut client) {
        plant();
        assert_eq!(server.read(bytes).expect("read"), Progress::Handshaking);
    }
    let mut run = run(&link(Role::Client), &link(Role::Server));
    for tls in [&mut run.client, &mut run.server] {
        plant();
        assert_eq!(
            tls.read(&[]).expect("nothing new to read"),
            Progress::Complete
        );
    }
}

/// Verifies: OS-6, OS-8. Technique: boundary. Oracle: specification.
#[test]
fn bytes_openssl_gives_without_a_pointer_are_none_unless_there_are_none() {
    // SAFETY: OS-6: no pointer, read for no byte or refused.
    assert_eq!(unsafe { borrowed(ptr::null(), 0) }, Some(&[][..]));
    // SAFETY: OS-6: as above.
    assert_eq!(unsafe { borrowed(ptr::null(), 5) }, None);
    let bytes = [1, 2, 3];
    // SAFETY: OS-6: three live bytes.
    assert_eq!(unsafe { borrowed(bytes.as_ptr(), 3) }, Some(&bytes[..]));
    let mut exchange = exchange();
    let mut consumed = 9;
    // SAFETY: OS-8: a live exchange; no pointer for more than no byte.
    let answer = unsafe {
        crypto_send(
            ptr::null_mut(),
            ptr::null(),
            4,
            &raw mut consumed,
            argument(&mut exchange),
        )
    };
    assert_eq!((answer, consumed), (0, 9), "refused, nothing consumed");
    // SAFETY: OS-8: as above, for each callback that reads OpenSSL's bytes.
    let yielded = unsafe {
        yield_secret(
            ptr::null_mut(),
            2,
            1,
            ptr::null(),
            48,
            argument(&mut exchange),
        )
    };
    assert_eq!(yielded, 0, "no secret");
    assert!(exchange.secrets.is_empty());
    let parameters = argument(&mut exchange);
    // SAFETY: OS-8: as above.
    let got = unsafe { super::got_parameters(ptr::null_mut(), ptr::null(), 3, parameters) };
    assert_eq!(got, 0, "no parameters");
    assert_eq!(exchange.peer_parameters, None);
    let context = link(Role::Server);
    let mut ssl = bare(&context);
    keeping(&mut ssl, &context);
    let mut session = ptr::NonNull::<ffi::SSL_SESSION>::dangling().as_ptr();
    // SAFETY: OS-8: a live session keeping its profile; no pointer for the
    // identity's three bytes; the out-parameter ours.
    let found = unsafe { super::find_session(ssl.as_ptr(), ptr::null(), 3, &raw mut session) };
    assert_eq!(found, 0, "no identity");
}

/// Verifies: OS-6, REQ-CRYPTO-275. Technique: boundary. Oracle: specification.
#[test]
fn a_mask_is_the_one_block_an_encryption_wrote() {
    let out = [7; 32];
    assert_eq!(super::handed_on(&out, 16).expect("a block"), [7; 16]);
    for (written, what) in [(0, "nothing written"), (32, "two blocks")] {
        assert!(
            matches!(
                super::handed_on(&out, written).map_err(|error| error.refusal()),
                Err(Some(Refusal::ShortBuffer(_)))
            ),
            "{what}"
        );
    }
}

/// Verifies: REQ-CRYPTO-278, REQ-CRYPTO-275. Technique: state-transition. Oracle: specification.
#[test]
fn a_server_exports_nothing_before_the_client_s_finished_was_read() {
    // OpenSSL lets a server export once its own Finished is written; the
    // session refuses until the client's Finished was read and checked.
    let (client, server) = (link(Role::Client), link(Role::Server));
    let mut client = QuicTls::new(&client, b"client".to_vec()).expect("a client starts");
    let mut server = QuicTls::new(&server, b"server".to_vec()).expect("a server starts");
    for (_, bytes) in written(&mut client) {
        assert_eq!(server.read(&bytes).expect("read"), Progress::Handshaking);
    }
    let flight = written(&mut server);
    assert!(
        flight.iter().any(|(level, _)| *level == Level::Handshake),
        "the server's Finished is written"
    );
    let mut out = [0; 32];
    let early = server.export("EXPORTER-atomos", b"", &mut out);
    assert!(
        matches!(
            early.map_err(|error| error.refusal()),
            Err(Some(Refusal::Premature(_)))
        ),
        "refused before the client's Finished"
    );
    assert_eq!(out, [0; 32], "nothing written");
    let mut direct = [0; 32];
    assert!(
        server
            .ssl()
            .export_keying_material(&mut direct, "EXPORTER-atomos", Some(b""))
            .is_ok(),
        "the breaker: OpenSSL alone exports here"
    );
    for (_, bytes) in flight {
        client.read(&bytes).expect("the client reads on");
    }
    for (_, bytes) in written(&mut client) {
        server
            .read(&bytes)
            .expect("the server reads the client's Finished");
    }
    assert!(server.is_complete());
    assert!(server.export("EXPORTER-atomos", b"", &mut out).is_ok());
}

/// Verifies: OS-8, REQ-CRYPTO-276. Technique: fault-injection. Oracle: specification.
#[test]
fn a_panic_of_a_session_s_own_callback_is_resumed_once_openssl_returned() {
    // `raw/ssl`'s callbacks -- the verification, the choice of a protocol --
    // keep a panic in the session; the handshake resumes it as a stream's
    // does.
    let (client, server) = (
        context(Role::Client, PROTOCOL, b"another", &KEY),
        presenting(),
    );
    let mut client = QuicTls::new(&client, b"client".to_vec()).expect("a client starts");
    client
        .ssl
        .set_verify_callback(SslVerifyMode::PEER, |_, _| -> bool {
            panic!("a verification's panic")
        });
    let mut server = QuicTls::new(&server, b"server".to_vec()).expect("a server starts");
    for (_, bytes) in written(&mut client) {
        server.read(&bytes).expect("the server answers");
    }
    let flight = written(&mut server);
    let resumed = catch_unwind(AssertUnwindSafe(|| {
        for (_, bytes) in &flight {
            let _ = client.read(bytes);
        }
    }))
    .expect_err("resumed once OpenSSL returned");
    assert_eq!(
        resumed.downcast_ref::<&str>(),
        Some(&"a verification's panic")
    );
    assert!(!client.is_complete());
}
