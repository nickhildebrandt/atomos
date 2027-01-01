// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! QUIC's use of OpenSSL (RFC 9001): the TLS 1.3 handshake of a QUIC
//! connection through OpenSSL 3.5's interface for third-party QUIC stacks
//! (`SSL_set_quic_tls_cbs`), and the one-block mask of QUIC's header
//! protection.
//!
//! atomos's own, not rust-openssl's, which has no such layer (decision 0261,
//! "Consequences": a function of OpenSSL's atomos needs later is added here,
//! with its symbol in `bindings.list`, its `SAFETY:` comments and its tests).
//!
//! # The handshake
//!
//! OpenSSL runs TLS and the QUIC stack carries its bytes: a [`QuicTls`] is
//! handed the CRYPTO bytes the peer sent and runs the handshake on them
//! ([`QuicTls::read`]), and answers what OpenSSL wrote,
//! each piece with the encryption level it is to be sent at
//! ([`QuicTls::outgoing`]), and every traffic secret OpenSSL established
//! ([`QuicTls::secret`]), from which the stack derives its packet keys.
//!
//! What it may negotiate is fixed by its [`QuicContext`]: TLS 1.3 alone, one
//! cipher suite, the groups given, one application protocol (ALPN, which
//! RFC 9001 section 8.1 requires), and authentication by an external
//! pre-shared key alone -- no certificate, no session ticket, no early data.
//! OpenSSL keeps the pre-shared key's own mode without a key exchange
//! (`psk_ke`) off unless asked (`SSL_OP_ALLOW_NO_DHE_KEX`, which this module
//! never sets), so every handshake is `psk_dhe_ke`: the key and a fresh key
//! exchange together (RFC 9846 section 4.3.9).
//!
//! # The callbacks
//!
//! OpenSSL calls six functions of this module during [`QuicTls::read`]
//! (the table of `SSL_set_quic_tls_cbs(3)`), each with the pointer to the
//! session's `Exchange`, and two of the context's (the pre-shared key of
//! each side), which find what the session keeps in its extra data, its
//! `Profile` and the slot its callbacks' panics are kept in; the server's
//! choice of protocol, its agreed group and protocol and its exporter are
//! `raw/ssl`'s, as every session of the crate's has them. Each is an
//! `extern "C"` function of the type its header declares, whose body runs
//! contained (`atomos_foreign::contain`, decision 0422 section 5.1): a
//! panic never reaches OpenSSL, the callback answers 0 -- a fatal error of
//! the connection -- and the panic is kept in the session's one slot, its
//! `Caught`, which [`QuicTls::read`] resumes once OpenSSL has returned
//! (OS-8). The context's two keep theirs in the same slot, reached through
//! the session's extra data, so that a panic of theirs is resumed as a
//! panic of the session's own is, never dropped.

use core::ffi::{c_int, c_uchar, c_void};
use std::fmt;
use std::panic::resume_unwind;
use std::ptr::{self, NonNull};
use std::sync::{Arc, OnceLock};

use atomos_foreign::{Caught, contain};

use crate::cipher::{Cipher, CipherRef};
use crate::cipher_ctx::CipherCtx;
use crate::cvt;
use crate::error::{ErrorStack, Refusal};
use crate::ex_data::Index;
use crate::raw::foreign::ForeignTypeRef;
use crate::raw::sys as ffi;
use crate::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslOptions, SslRef, SslVerifyMode, SslVersion,
    Unagreed, emptied_queue,
};

/// The side of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The end that starts the connection.
    Client,
    /// The end that answers it.
    Server,
}

/// The TLS 1.3 cipher suite a context negotiates, its only one: the one
/// AES-256-GCM with SHA-384 (RFC 9846 appendix B.4), which a QUIC
/// connection's packets are then protected with (RFC 9001 section 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuite {
    /// `TLS_AES_256_GCM_SHA384`, `{0x13, 0x02}`.
    Aes256GcmSha384,
}

impl CipherSuite {
    /// Its name, as OpenSSL's `SSL_CTX_set_ciphersuites` takes it.
    fn word(self) -> &'static str {
        match self {
            CipherSuite::Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
        }
    }

    /// Its two bytes on the wire (`SSL_CIPHER_find`).
    fn id(self) -> [u8; 2] {
        match self {
            CipherSuite::Aes256GcmSha384 => [0x13, 0x02],
        }
    }

    /// The length of its hash's output, which a pre-shared key of the suite
    /// is bound to (RFC 9846 section 4.3.11).
    fn hash_length(self) -> c_int {
        match self {
            CipherSuite::Aes256GcmSha384 => 48,
        }
    }
}

/// An encryption level of QUIC (RFC 9001 section 4.1.4): where a piece of
/// the handshake is sent, and what a secret protects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Initial packets, under keys of the version and the connection ID.
    Initial,
    /// Handshake packets.
    Handshake,
    /// 1-RTT packets: the application's.
    Application,
}

impl Level {
    /// Its place in the session's per-level buffers.
    fn index(self) -> usize {
        match self {
            Level::Initial => 0,
            Level::Handshake => 1,
            Level::Application => 2,
        }
    }
}

/// The level a traffic secret of TLS protects: Initial keys are QUIC's own
/// (RFC 9001 section 5.2), and no early data is offered, so every secret
/// OpenSSL yields is of one of these two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretLevel {
    /// Handshake packets.
    Handshake,
    /// 1-RTT packets.
    Application,
}

impl From<SecretLevel> for Level {
    fn from(level: SecretLevel) -> Self {
        match level {
            SecretLevel::Handshake => Level::Handshake,
            SecretLevel::Application => Level::Application,
        }
    }
}

/// The direction a secret protects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// What this end receives.
    Read,
    /// What this end sends.
    Write,
}

/// A traffic secret OpenSSL established, as long as the suite's hash.
pub struct Secret {
    /// The level it protects.
    pub level: SecretLevel,
    /// The direction it protects.
    pub direction: Direction,
    /// The secret: the caller takes it into a store of secrets at once;
    /// what is left of it is cleansed as the secret is dropped.
    pub bytes: Vec<u8>,
}

impl Drop for Secret {
    fn drop(&mut self) {
        cleanse(&mut self.bytes);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The secret itself is never printed.
        formatter
            .debug_struct("Secret")
            .field("level", &self.level)
            .field("direction", &self.direction)
            .field("length", &self.bytes.len())
            .finish()
    }
}

/// How far a handshake has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// It waits for more of the peer's bytes.
    Handshaking,
    /// It is complete: both `Finished` messages were sent and checked.
    Complete,
}

atomos_error::error! {
    /// A handshake OpenSSL ended: the alert it sent the peer, if it sent one,
    /// and what it said.
    #[error("the QUIC handshake failed{}: {errors}", alert.map_or_default(|alert| format!(" with the alert {alert}")))]
    #[derive(Debug)]
    pub struct HandshakeFailed {
        /// The TLS alert (RFC 9846 section 6), which QUIC sends as the error
        /// code 0x0100 plus it (RFC 9001 section 4.8).
        pub alert: Option<u8>,
        /// OpenSSL's errors.
        pub errors: ErrorStack,
    }
}

/// What every session of a [`QuicContext`] is: what its callbacks read.
struct Profile {
    /// The side.
    role: Role,
    /// The one cipher suite, which the pre-shared key is bound to.
    suite: CipherSuite,
    /// The pre-shared key's identity.
    identity: Vec<u8>,
    /// The pre-shared key, as long as the suite's hash.
    key: Vec<u8>,
}

impl Drop for Profile {
    fn drop(&mut self) {
        cleanse(&mut self.key);
    }
}

/// The context of a side's QUIC handshakes: TLS 1.3 with one cipher suite,
/// the groups given, one application protocol and one external pre-shared
/// key, and nothing else (see the module's words).
pub struct QuicContext {
    /// OpenSSL's context.
    context: SslContext,
    /// What its sessions' callbacks read.
    profile: Arc<Profile>,
}

impl fmt::Debug for QuicContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QuicContext")
            .field("role", &self.profile.role)
            .field("suite", &self.profile.suite)
            .finish_non_exhaustive()
    }
}

impl QuicContext {
    /// `SSL_CTX_new()`, `SSL_CTX_set_ciphersuites()`,
    /// `SSL_CTX_set_psk_use_session_callback()` and
    /// `SSL_CTX_set_psk_find_session_callback()` (`openssl/ssl.h`): the context
    /// of `role`'s handshakes: the cipher suite `suite`, the key exchange
    /// groups `groups` (their names joined by `:`), the application protocol
    /// `protocol`, and the pre-shared key `key` under the identity `identity`,
    /// as long as the suite's hash.
    ///
    /// # Errors
    ///
    /// Where the key is not as long as the suite's hash, the protocol is
    /// empty or longer than 255 bytes, the identity empty, or OpenSSL
    /// refuses the suite or a group.
    #[doc(alias = "SSL_CTX_new")]
    #[doc(alias = "SSL_CTX_set_ciphersuites")]
    #[doc(alias = "SSL_CTX_set_psk_use_session_callback")]
    #[doc(alias = "SSL_CTX_set_psk_find_session_callback")]
    pub fn new(
        role: Role,
        suite: CipherSuite,
        groups: &str,
        protocol: &[u8],
        identity: &[u8],
        key: &[u8],
    ) -> Result<QuicContext, ErrorStack> {
        if c_int::try_from(key.len()).ok() != Some(suite.hash_length()) {
            return Err(ErrorStack::refused(Refusal::WrongLength(
                "a pre-shared key not as long as its suite's hash",
            )));
        }
        // RFC 7301 section 3.1: a name of one to 255 bytes, after its length.
        let named = u8::try_from(protocol.len())
            .ok()
            .filter(|length| *length > 0);
        let Some(named) = named else {
            return Err(ErrorStack::refused(Refusal::OutOfRange(
                "an application protocol of no bytes or of more than 255",
            )));
        };
        let mut protocols = Vec::with_capacity(protocol.len() + 1);
        protocols.push(named);
        protocols.extend_from_slice(protocol);
        if identity.is_empty() {
            return Err(ErrorStack::refused(Refusal::Malformed(
                "a pre-shared key without an identity",
            )));
        }
        let method = match role {
            Role::Client => SslMethod::tls_client(),
            Role::Server => SslMethod::tls_server(),
        };
        let mut builder = SslContextBuilder::new(method)?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
        builder.set_ciphersuites(suite.word())?;
        builder.set_groups_list(groups)?;
        builder.set_num_tickets(0)?;
        builder.set_options(SslOptions::NO_TICKET);
        match role {
            Role::Client => {
                builder.set_alpn_protos(&protocols)?;
                // A server that answers with a certificate in place of the
                // key is verified against the context's store, which is
                // empty and never loaded: OpenSSL refuses every certificate,
                // and ends the handshake with its alert.
                builder.set_verify(SslVerifyMode::PEER);
                // SAFETY: OS-3, OS-8: the context is live and ours; the
                // callback is the `extern "C"` function of the type ssl.h
                // declares, and finds what it reads in each session's extra
                // data, which the session keeps while it lives.
                unsafe {
                    ffi::SSL_CTX_set_psk_use_session_callback(builder.as_ptr(), Some(use_session));
                }
            }
            Role::Server => {
                // RFC 9001 section 8.1: the one protocol, or the handshake's
                // end with the alert `no_application_protocol`.
                let wanted = protocol.to_vec();
                builder.set_alpn_select_callback(move |_, offered| {
                    offered_protocol(offered, &wanted).ok_or(Unagreed::ALERT_FATAL)
                });
                // SAFETY: OS-3, OS-8: as the client's, for the server's
                // callback.
                unsafe {
                    ffi::SSL_CTX_set_psk_find_session_callback(
                        builder.as_ptr(),
                        Some(find_session),
                    );
                }
            }
        }
        Ok(QuicContext {
            context: builder.build(),
            profile: Arc::new(Profile {
                role,
                suite,
                identity: identity.to_vec(),
                key: key.to_vec(),
            }),
        })
    }

    /// OpenSSL's context, for this crate's tests of its options.
    #[cfg(test)]
    fn context_mut(&mut self) -> &mut crate::ssl::SslContextRef {
        &mut self.context
    }
}

/// What the six callbacks of a session write, and the session reads: one
/// per [`QuicTls`], at a fixed place in memory (a box OpenSSL holds the
/// pointer to), freed after the session.
struct Exchange {
    /// The side of the handshake.
    role: Role,
    /// The bytes OpenSSL wrote, by the level each is to be sent at.
    outgoing: [Vec<u8>; 3],
    /// The level OpenSSL writes at: that of its newest write secret.
    write_level: Option<Level>,
    /// The secrets OpenSSL established, oldest first, until taken.
    secrets: Vec<Secret>,
    /// The peer's bytes not yet handed to OpenSSL.
    received: Vec<u8>,
    /// The peer's bytes OpenSSL holds as its one record, until it releases
    /// them: kept here, where they do not move, while it reads them.
    lent: Option<Vec<u8>>,
    /// This end's transport parameters, sent by OpenSSL in its extension;
    /// never changed after the session is made, so that the pointer OpenSSL
    /// was given stays valid.
    parameters: Vec<u8>,
    /// The peer's transport parameters.
    peer_parameters: Option<Vec<u8>>,
    /// The alert OpenSSL sent, if it sent one.
    alert: Option<u8>,
    /// The slot a panic of a callback is kept in until the call into
    /// OpenSSL has returned: the session's one, which its extra data holds
    /// too, for the context's callbacks.
    caught: Arc<Caught>,
    /// The tests' breaker of containment: a panic in a callback OpenSSL
    /// calls in the middle of a handshake.
    #[cfg(test)]
    panic_on_parameters: bool,
}

impl Exchange {
    /// The exchange of a handshake of `role`, sending `parameters`.
    fn new(role: Role, parameters: Vec<u8>) -> Exchange {
        Exchange {
            role,
            outgoing: [Vec::new(), Vec::new(), Vec::new()],
            write_level: None,
            secrets: Vec::new(),
            received: Vec::new(),
            lent: None,
            parameters,
            peer_parameters: None,
            alert: None,
            caught: Arc::new(Caught::new()),
            #[cfg(test)]
            panic_on_parameters: false,
        }
    }
}

/// The box of a session's [`Exchange`], freed when dropped: after the
/// session, as [`QuicTls`] declares it after it.
struct ExchangeBox(NonNull<Exchange>);

impl Drop for ExchangeBox {
    fn drop(&mut self) {
        // SAFETY: OS-5: the box `QuicTls::new` gave up, taken back once,
        // here, after OpenSSL's session -- which alone held its pointer --
        // was freed (the field order of `QuicTls`).
        drop(unsafe { Box::from_raw(self.0.as_ptr()) });
    }
}

/// What a session keeps in its extra data for the context's callbacks,
/// which OpenSSL hands the session alone.
struct Kept {
    /// What every session of its context is.
    profile: Arc<Profile>,
    /// The session's one slot of a callback's panic, its exchange's.
    caught: Arc<Caught>,
}

/// The index of the slot a session keeps its [`Kept`] in, made once for the
/// program.
static KEPT: OnceLock<Index<Ssl, Kept>> = OnceLock::new();

/// The index of the slot a session keeps its [`Kept`] in.
///
/// # Errors
///
/// OpenSSL's, where it cannot make the index (out of memory).
fn kept_index() -> Result<Index<Ssl, Kept>, ErrorStack> {
    if let Some(index) = KEPT.get() {
        return Ok(*index);
    }
    // Two threads here at once make two indexes, and one is never used.
    let made = Ssl::new_ex_index::<Kept>()?;
    Ok(*KEPT.get_or_init(|| made))
}

/// The handshake of one QUIC connection, run by OpenSSL (see the module's
/// words).
pub struct QuicTls {
    /// OpenSSL's session; freed before the exchange, whose pointer it holds.
    ssl: Ssl,
    /// What its callbacks write.
    exchange: ExchangeBox,
    /// Whether the handshake is complete.
    complete: bool,
}

// SAFETY: OS-9: the session and its exchange are reached only through the
// `QuicTls` that owns them -- OpenSSL calls the callbacks only during a call
// this type makes through `&mut self` -- so moving it to another thread moves
// all of them. It is not `Sync`: OpenSSL's session is not to be used from two
// threads at once, which `&self` methods would allow.
unsafe impl Send for QuicTls {}

impl fmt::Debug for QuicTls {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QuicTls")
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

/// The callbacks' table, as `SSL_set_quic_tls_cbs(3)` takes it: each
/// function by its number, ended by an empty entry. Each is handed over as
/// the generated type of its number, so that a callback of another type
/// fails the build.
static CALLBACKS: [ffi::OSSL_DISPATCH; 7] = [
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND,
        // SAFETY: OS-8: an entry of a dispatch table holds a function as
        // `void (*)(void)`, which OpenSSL casts back to the type the number
        // declares (core_dispatch.h's `OSSL_FUNC_SSL_QUIC_TLS_crypto_send`);
        // the function is of that type, which the cast keeps (both are
        // nullable pointers of one size), so the call OpenSSL makes is to
        // the function as declared.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_SSL_QUIC_TLS_crypto_send_fn, Option<Untyped>>(
                Some(crypto_send),
            )
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD,
        // SAFETY: OS-8: as the first entry's, for `crypto_recv_rcd`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_SSL_QUIC_TLS_crypto_recv_rcd_fn, Option<Untyped>>(
                Some(crypto_receive),
            )
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD,
        // SAFETY: OS-8: as the first entry's, for `crypto_release_rcd`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_SSL_QUIC_TLS_crypto_release_rcd_fn, Option<Untyped>>(
                Some(crypto_release),
            )
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET,
        // SAFETY: OS-8: as the first entry's, for `yield_secret`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_SSL_QUIC_TLS_yield_secret_fn, Option<Untyped>>(
                Some(yield_secret),
            )
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS,
        // SAFETY: OS-8: as the first entry's, for `got_transport_params`.
        function: unsafe {
            std::mem::transmute::<
                ffi::OSSL_FUNC_SSL_QUIC_TLS_got_transport_params_fn,
                Option<Untyped>,
            >(Some(got_parameters))
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: ffi::OSSL_FUNC_SSL_QUIC_TLS_ALERT,
        // SAFETY: OS-8: as the first entry's, for `alert`.
        function: unsafe {
            std::mem::transmute::<ffi::OSSL_FUNC_SSL_QUIC_TLS_alert_fn, Option<Untyped>>(Some(
                alert,
            ))
        },
    },
    ffi::OSSL_DISPATCH {
        function_id: 0,
        function: None,
    },
];

/// A function as an entry of a dispatch table holds it, `void (*)(void)`.
// SAFETY: OS-8: the type `core_dispatch.h` declares an entry's function by;
// nothing is called through it, OpenSSL casts it back to its number's type.
type Untyped = unsafe extern "C" fn();

impl QuicTls {
    /// `SSL_new()`, `SSL_set_quic_tls_cbs()`,
    /// `SSL_set_quic_tls_transport_params()` and `SSL_do_handshake()`
    /// (`openssl/ssl.h`): a handshake of `context`'s side, sending `parameters`
    /// as this end's QUIC transport parameters (RFC 9000 section 18). A
    /// client's first flight (its `ClientHello`) is written at once, and waits
    /// in [`Self::outgoing`].
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it cannot make the session or take the callbacks;
    /// [`HandshakeFailed`]'s stack where a client's first flight fails.
    #[doc(alias = "SSL_new")]
    #[doc(alias = "SSL_set_quic_tls_cbs")]
    #[doc(alias = "SSL_set_quic_tls_transport_params")]
    #[doc(alias = "SSL_do_handshake")]
    pub fn new(context: &QuicContext, parameters: Vec<u8>) -> Result<QuicTls, ErrorStack> {
        let mut ssl = Ssl::new(&context.context)?;
        let exchange = Box::new(Exchange::new(context.profile.role, parameters));
        let kept = Kept {
            profile: Arc::clone(&context.profile),
            caught: Arc::clone(&exchange.caught),
        };
        ssl.set_ex_data(kept_index()?, kept)?;
        let exchange = ExchangeBox(NonNull::from(Box::leak(exchange)));
        let mut tls = QuicTls {
            ssl,
            exchange,
            complete: false,
        };
        let argument = tls.exchange.0.as_ptr().cast::<c_void>();
        // SAFETY: OS-3, OS-8: the session is live and ours; the table is a
        // static of the six callbacks, each of the type its number declares
        // (`CALLBACKS`), ended by an empty entry; its pointer argument is the
        // exchange, which outlives the session (`ExchangeBox`).
        cvt(unsafe { ffi::SSL_set_quic_tls_cbs(tls.ssl.as_ptr(), CALLBACKS.as_ptr(), argument) })?;
        match context.profile.role {
            Role::Client => {
                tls.send_parameters()?;
                // SAFETY: OS-3: the session is live and ours.
                unsafe { ffi::SSL_set_connect_state(tls.ssl.as_ptr()) };
                tls.advance().map_err(|failed| failed.errors)?;
            }
            // SAFETY: OS-3: the session is live and ours. A server's
            // parameters are given once the client's came (RFC 9001 section
            // 8.2 lets them depend on them), in `got_parameters`.
            Role::Server => unsafe { ffi::SSL_set_accept_state(tls.ssl.as_ptr()) },
        }
        Ok(tls)
    }

    /// Gives OpenSSL this end's transport parameters, which it sends in
    /// its extension.
    fn send_parameters(&mut self) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the exchange is live and, outside a call into
        // OpenSSL, reached only through `self`.
        let parameters = unsafe { &self.exchange.0.as_ref().parameters };
        // SAFETY: OS-3, OS-6: the session is live; the buffer is the
        // exchange's, which is never changed and outlives the session, as
        // `SSL_set_quic_tls_cbs(3)` asks (valid until it was sent).
        cvt(unsafe {
            ffi::SSL_set_quic_tls_transport_params(
                self.ssl.as_ptr(),
                parameters.as_ptr(),
                parameters.len(),
            )
        })
        .map(drop)
    }

    /// The exchange, outside a call into OpenSSL.
    fn exchange(&mut self) -> &mut Exchange {
        // SAFETY: OS-3: the exchange is live while `self` is, and outside a
        // call into OpenSSL -- the only time the callbacks reach it -- the
        // `&mut self` borrowed here is the only way to it.
        unsafe { self.exchange.0.as_mut() }
    }

    /// `SSL_do_handshake()`, `SSL_read_ex()` and `SSL_get_error()`
    /// (`openssl/ssl.h`): runs the handshake on `bytes`, the peer's next CRYPTO
    /// bytes at the level the handshake reads at: until it needs more of them,
    /// or is complete. Once complete, it reads the messages TLS sends after a
    /// handshake. One call takes one level's bytes, as QUIC hands them on once
    /// it has decrypted a packet: TLS 1.3 refuses a message that spans a change
    /// of keys (RFC 9846 section 5.1), and so does OpenSSL, as a record it was
    /// lent across a change of level is never released.
    ///
    /// # Errors
    ///
    /// [`HandshakeFailed`], where OpenSSL ended the handshake: its alert,
    /// sent where the stack sends a `CONNECTION_CLOSE`, and its errors.
    ///
    /// # Panics
    ///
    /// Where a callback panicked: resumed once OpenSSL has returned.
    #[doc(alias = "SSL_do_handshake")]
    #[doc(alias = "SSL_read_ex")]
    #[doc(alias = "SSL_get_error")]
    pub fn read(&mut self, bytes: &[u8]) -> Result<Progress, HandshakeFailed> {
        self.exchange().received.extend_from_slice(bytes);
        self.advance()
    }

    /// Runs the handshake on what was received (see [`Self::read`]).
    fn advance(&mut self) -> Result<Progress, HandshakeFailed> {
        // `SSL_get_error(3)` reads the queue below: it must be empty before
        // the call, as every TLS call of the crate empties it.
        emptied_queue();
        let answer = if self.complete {
            let mut read = 0;
            // SAFETY: OS-3, OS-6: the session is live and ours; a read of no
            // bytes, into no buffer of length zero, which processes what TLS
            // sends after its handshake and hands nothing back.
            unsafe { ffi::SSL_read_ex(self.ssl.as_ptr(), ptr::null_mut(), 0, &raw mut read) }
        } else {
            // SAFETY: OS-3, OS-8: the session is live and ours; the callbacks
            // it calls reach the exchange, which nothing else reaches during
            // the call.
            unsafe { ffi::SSL_do_handshake(self.ssl.as_ptr()) }
        };
        self.exchange().caught.resume();
        if let Some(panic) = self.ssl.take_callback_panic() {
            resume_unwind(panic);
        }
        if answer == 1 {
            self.complete = true;
            return Ok(Progress::Complete);
        }
        // SAFETY: OS-3: the session is live; the answer is the one it gave.
        let error = unsafe { ffi::SSL_get_error(self.ssl.as_ptr(), answer) };
        if error == ffi::SSL_ERROR_WANT_READ {
            return Ok(if self.complete {
                Progress::Complete
            } else {
                Progress::Handshaking
            });
        }
        Err(HandshakeFailed {
            alert: self.exchange().alert,
            errors: ErrorStack::get(),
        })
    }

    /// The next piece OpenSSL wrote, with the level it is to be sent at:
    /// all of one level before any of the next.
    pub fn outgoing(&mut self) -> Option<(Level, Vec<u8>)> {
        let exchange = self.exchange();
        [Level::Initial, Level::Handshake, Level::Application]
            .into_iter()
            .find(|level| !exchange.outgoing[level.index()].is_empty())
            .map(|level| (level, std::mem::take(&mut exchange.outgoing[level.index()])))
    }

    /// The oldest secret OpenSSL established that was not taken yet.
    pub fn secret(&mut self) -> Option<Secret> {
        let secrets = &mut self.exchange().secrets;
        (!secrets.is_empty()).then(|| secrets.remove(0))
    }

    /// The peer's transport parameters, once they came.
    #[must_use]
    pub fn peer_parameters(&self) -> Option<&[u8]> {
        // SAFETY: OS-3: the exchange is live while `self` is, and outside a
        // call into OpenSSL nothing changes it while `&self` is borrowed.
        unsafe { self.exchange.0.as_ref() }
            .peer_parameters
            .as_deref()
    }

    /// Whether the handshake is complete.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// The session: its cipher, whether a pre-shared key was used, its
    /// peer's certificate, the group and the protocol it agreed
    /// ([`SslRef::group_name`], [`SslRef::selected_alpn_protocol`]).
    #[must_use]
    pub fn ssl(&self) -> &SslRef {
        &self.ssl
    }

    /// `SSL_export_keying_material()` (`openssl/tls1.h`): fills `out` with
    /// keying material exported from the session under `label` and `context`
    /// (RFC 9846 section 7.5, [`SslRef::export_keying_material`]) -- once the
    /// handshake is complete, and refused before: OpenSSL alone would export at
    /// a server as soon as its own Finished is written, before the client's
    /// Finished was read and checked.
    ///
    /// # Errors
    ///
    /// Before the handshake is complete; OpenSSL's, where it exports none.
    #[doc(alias = "SSL_export_keying_material")]
    pub fn export(&self, label: &str, context: &[u8], out: &mut [u8]) -> Result<(), ErrorStack> {
        if !self.complete {
            return Err(ErrorStack::refused(Refusal::Premature(
                "keying material exported before the handshake is complete",
            )));
        }
        self.ssl.export_keying_material(out, label, Some(context))
    }
}

/// Runs `body` on the exchange `argument` points to, contained: a panic is
/// kept in the exchange's slot for [`QuicTls::read`] to resume, and
/// answered as 0.
///
/// # Safety
///
/// `argument` is the pointer `QuicTls::new` gave OpenSSL: a live exchange,
/// which nothing else reaches while OpenSSL calls a callback.
// SAFETY: OS-8: its `# Safety` says what the caller holds.
unsafe fn with_exchange(argument: *mut c_void, body: impl FnOnce(&mut Exchange) -> c_int) -> c_int {
    // SAFETY: OS-8: the caller's contract.
    let exchange = unsafe { &mut *argument.cast::<Exchange>() };
    // The slot is held by a count of its own while the body holds the
    // exchange mutably: a borrow of the exchange's field would alias the
    // body's `&mut`, and the body may replace what the exchange holds.
    let caught = Arc::clone(&exchange.caught);
    contain(&caught, 0, || body(exchange))
}

/// OpenSSL's `length` bytes at `data`: none of them where it gave no
/// pointer for a length of zero, as a `PACKET` of nothing may; none at all,
/// a refusal, where it gave no pointer for more.
///
/// # Safety
///
/// OS-6: `data` is null or points at `length` bytes that stay unchanged
/// while the slice lives.
// SAFETY: OS-6: its `# Safety` says what the caller holds.
unsafe fn borrowed<'a>(data: *const c_uchar, length: usize) -> Option<&'a [u8]> {
    if length == 0 {
        return Some(&[]);
    }
    if data.is_null() {
        return None;
    }
    // SAFETY: OS-6: the function's contract; not null, `length` bytes.
    Some(unsafe { std::slice::from_raw_parts(data, length) })
}

/// `crypto_send`: OpenSSL's bytes, kept to be sent at the level of its
/// newest write secret, or Initial before any; all of them taken.
// SAFETY: OS-8: called by OpenSSL with the pointer `QuicTls::new` gave it
// (`with_exchange`'s contract), and with `buffer` its `length` bytes.
unsafe extern "C" fn crypto_send(
    _ssl: *mut ffi::SSL,
    buffer: *const c_uchar,
    length: usize,
    consumed: *mut usize,
    argument: *mut c_void,
) -> c_int {
    let body = |exchange: &mut Exchange| {
        let level = exchange.write_level.unwrap_or(Level::Initial);
        // SAFETY: OS-6: OpenSSL's buffer of `length` bytes, read during the
        // call.
        let Some(bytes) = (unsafe { borrowed(buffer, length) }) else {
            return 0;
        };
        exchange.outgoing[level.index()].extend_from_slice(bytes);
        // SAFETY: OS-6: OpenSSL's place for the count taken, writable during
        // the call.
        unsafe { *consumed = length };
        1
    };
    // SAFETY: OS-8: the function's contract, which `with_exchange` asks.
    unsafe { with_exchange(argument, body) }
}

/// `crypto_recv_rcd`: the peer's bytes received so far, lent to OpenSSL as
/// its one record (none: a record of length zero, "read again later") until
/// it releases them; a second record before the first was released is
/// refused, as `SSL_set_quic_tls_cbs(3)` says OpenSSL never asks for one.
// SAFETY: OS-8: as `crypto_send`'s; `buffer` and `read` are OpenSSL's to
// write.
unsafe extern "C" fn crypto_receive(
    _ssl: *mut ffi::SSL,
    buffer: *mut *const c_uchar,
    read: *mut usize,
    argument: *mut c_void,
) -> c_int {
    let body = |exchange: &mut Exchange| {
        if exchange.lent.is_some() {
            return 0;
        }
        if exchange.received.is_empty() {
            // No record: OpenSSL asks again later and releases nothing.
            // SAFETY: OS-6: OpenSSL's place for the record, writable during
            // the call.
            unsafe { *buffer = ptr::null() };
            // SAFETY: OS-6: OpenSSL's place for its length, as above.
            unsafe { *read = 0 };
            return 1;
        }
        let lent = exchange.lent.insert(std::mem::take(&mut exchange.received));
        // SAFETY: OS-6: OpenSSL's place for the record, writable during the
        // call; the bytes stay where they are, in the exchange, until
        // OpenSSL releases them.
        unsafe { *buffer = lent.as_ptr() };
        // SAFETY: OS-6: OpenSSL's place for its length, as above.
        unsafe { *read = lent.len() };
        1
    };
    // SAFETY: OS-8: the function's contract, which `with_exchange` asks.
    unsafe { with_exchange(argument, body) }
}

/// `crypto_release_rcd`: OpenSSL is done with the record it was lent, all
/// of it (`SSL_set_quic_tls_cbs(3)`: "always equal to the size of the
/// buffer"); another length, or no record lent, is refused.
// SAFETY: OS-8: as `crypto_send`'s.
unsafe extern "C" fn crypto_release(
    _ssl: *mut ffi::SSL,
    length: usize,
    argument: *mut c_void,
) -> c_int {
    // SAFETY: OS-8: the function's contract.
    unsafe {
        with_exchange(argument, |exchange| match exchange.lent.take() {
            Some(lent) if lent.len() == length => 1,
            other => {
                exchange.lent = other;
                0
            }
        })
    }
}

/// `yield_secret`: a traffic secret, kept until taken; a write secret also
/// moves the level OpenSSL writes at. No early data is offered, so a secret
/// of another level than Handshake's or Application's is refused.
// SAFETY: OS-8: as `crypto_send`'s; `secret` is OpenSSL's `length` bytes.
unsafe extern "C" fn yield_secret(
    _ssl: *mut ffi::SSL,
    level: u32,
    direction: c_int,
    secret: *const c_uchar,
    length: usize,
    argument: *mut c_void,
) -> c_int {
    let body = |exchange: &mut Exchange| {
        let level = match c_int::try_from(level) {
            Ok(ffi::OSSL_RECORD_PROTECTION_LEVEL_HANDSHAKE) => SecretLevel::Handshake,
            Ok(ffi::OSSL_RECORD_PROTECTION_LEVEL_APPLICATION) => SecretLevel::Application,
            _ => return 0,
        };
        let direction = if direction == 1 {
            exchange.write_level = Some(Level::from(level));
            Direction::Write
        } else {
            Direction::Read
        };
        // SAFETY: OS-6: OpenSSL's `length` bytes, copied during the call.
        let Some(bytes) = (unsafe { borrowed(secret, length) }) else {
            return 0;
        };
        let bytes = bytes.to_vec();
        exchange.secrets.push(Secret {
            level,
            direction,
            bytes,
        });
        1
    };
    // SAFETY: OS-8: the function's contract, which `with_exchange` asks.
    unsafe { with_exchange(argument, body) }
}

/// `got_transport_params`: the peer's transport parameters, kept; a server
/// then gives its own, as `SSL_set_quic_tls_cbs(3)` suggests.
// SAFETY: OS-8: as `crypto_send`'s; `ssl` is the session the callback is
// for, and `parameters` OpenSSL's `length` bytes.
unsafe extern "C" fn got_parameters(
    ssl: *mut ffi::SSL,
    parameters: *const c_uchar,
    length: usize,
    argument: *mut c_void,
) -> c_int {
    let body = |exchange: &mut Exchange| {
        #[cfg(test)]
        assert!(
            !exchange.panic_on_parameters,
            "a callback's panic inside OpenSSL"
        );
        // SAFETY: OS-6: OpenSSL's `length` bytes, copied during the call.
        let Some(parameters) = (unsafe { borrowed(parameters, length) }) else {
            return 0;
        };
        exchange.peer_parameters = Some(parameters.to_vec());
        if exchange.role == Role::Client {
            // A client's own went with its first flight.
            return 1;
        }
        // SAFETY: OS-3, OS-6: the session is the live one OpenSSL calls
        // for; the buffer is the exchange's, never changed, and outlives the
        // session.
        unsafe {
            ffi::SSL_set_quic_tls_transport_params(
                ssl,
                exchange.parameters.as_ptr(),
                exchange.parameters.len(),
            )
        }
    };
    // SAFETY: OS-8: the function's contract, which `with_exchange` asks.
    unsafe { with_exchange(argument, body) }
}

/// `alert`: the alert OpenSSL sends, kept for the stack to send as its
/// error.
// SAFETY: OS-8: as `crypto_send`'s.
unsafe extern "C" fn alert(_ssl: *mut ffi::SSL, code: c_uchar, argument: *mut c_void) -> c_int {
    // SAFETY: OS-8: the function's contract.
    unsafe {
        with_exchange(argument, |exchange| {
            exchange.alert = Some(code);
            1
        })
    }
}

#[cfg(test)]
std::thread_local! {
    /// The tests' breaker of the pre-shared key's callbacks: a panic in
    /// each, on the thread that drives the handshake (OpenSSL calls them on
    /// the caller's thread).
    static PANIC_IN_KEY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// What the session `ssl` keeps in its extra data: its profile and its
/// slot of a callback's panic.
///
/// # Safety
///
/// `ssl` is a live session, which OpenSSL calls a callback for.
// SAFETY: OS-3: its `# Safety` says what the caller holds.
unsafe fn kept<'a>(ssl: *mut ffi::SSL) -> Option<&'a Kept> {
    // SAFETY: OS-3: the caller's contract; what it keeps is held by the
    // session's slot for as long as the session lives, which covers the
    // callback.
    let ssl = unsafe { SslRef::from_ptr(ssl) };
    let index = kept_index().ok()?;
    ssl.ex_data(index)
}

/// Runs `body` on what the session `ssl` keeps, contained: a panic is
/// kept in the session's slot for [`QuicTls::read`] to resume, and
/// answered as 0. A session that keeps nothing -- no slot to keep a panic
/// in, and no profile -- is answered "no key": `session` written null, and
/// 1.
///
/// # Safety
///
/// `ssl` is a live session, which OpenSSL calls a callback for, and
/// `session` OpenSSL's pointer to write the session to.
// SAFETY: OS-3, OS-8: its `# Safety` says what the caller holds.
unsafe fn with_kept(
    ssl: *mut ffi::SSL,
    session: *mut *mut ffi::SSL_SESSION,
    body: impl FnOnce(&Kept) -> c_int,
) -> c_int {
    // SAFETY: OS-3: the caller's contract.
    let Some(kept) = (unsafe { kept(ssl) }) else {
        // SAFETY: OS-8: OpenSSL's pointer to write; null is "no key".
        unsafe { *session = ptr::null_mut() };
        return 1;
    };
    contain(&kept.caught, 0, || body(kept))
}

/// A session of `profile`'s pre-shared key for the session `ssl`
/// (`SSL_SESSION_new`, its master key, cipher and version set): the one
/// reference handed to OpenSSL, or null where it could not be made.
///
/// # Safety
///
/// `ssl` is a live session.
// SAFETY: OS-3: its `# Safety` says what the caller holds.
unsafe fn psk_session(ssl: *mut ffi::SSL, profile: &Profile) -> *mut ffi::SSL_SESSION {
    let id = profile.suite.id();
    // SAFETY: OS-3, OS-4: the session is live; the cipher, or null, is an
    // entry of libssl's static table, found by its two bytes.
    let cipher = unsafe { ffi::SSL_CIPHER_find(ssl, id.as_ptr()) };
    // SAFETY: OS-2: OpenSSL is initialised, as the session exists. OS-4:
    // null (out of memory) is checked before the session is used.
    let session = unsafe { ffi::SSL_SESSION_new() };
    // SAFETY: OS-3, OS-4: the session is checked for null first, and is
    // then the new one, ours.
    let made = !session.is_null() && unsafe { keyed(session, profile, cipher) };
    if made {
        return session;
    }
    // SAFETY: OS-5: the session was not handed over; freed once, here (a
    // null one is freed as nothing, `SSL_SESSION_free(3)`).
    unsafe { ffi::SSL_SESSION_free(session) };
    ptr::null_mut()
}

/// Whether `session` took `profile`'s key, `cipher` (checked for null) and
/// TLS 1.3.
///
/// # Safety
///
/// `session` is a live session of OpenSSL's, ours; `cipher` null or an
/// entry of libssl's table.
// SAFETY: OS-3, OS-4: its `# Safety` says what the caller holds.
unsafe fn keyed(
    session: *mut ffi::SSL_SESSION,
    profile: &Profile,
    cipher: *const ffi::SSL_CIPHER,
) -> bool {
    // SAFETY: OS-3, OS-6: the session is live and ours; OpenSSL copies the
    // key, read as its length, refusing one longer than a master key may be.
    let key = unsafe {
        ffi::SSL_SESSION_set1_master_key(session, profile.key.as_ptr(), profile.key.len())
    };
    key == 1
        && !cipher.is_null()
        // SAFETY: OS-3, OS-4: the session is live and ours; the cipher, just
        // checked for null, is an entry of libssl's table.
        && unsafe { ffi::SSL_SESSION_set_cipher(session, cipher) } == 1
        // SAFETY: OS-3: the session is live and ours; the version is a
        // number.
        && unsafe { ffi::SSL_SESSION_set_protocol_version(session, ffi::TLS1_3_VERSION) } == 1
}

/// A server's `SSL_psk_find_session_cb_func`: the session of the profile's
/// key for its identity, none for any other identity (the handshake then
/// fails, as a server of no certificate has nothing else to offer).
// SAFETY: OS-8: called by OpenSSL for a live session `ssl`, with `identity`
// its `length` bytes and `session` its to write.
unsafe extern "C" fn find_session(
    ssl: *mut ffi::SSL,
    identity: *const c_uchar,
    length: usize,
    session: *mut *mut ffi::SSL_SESSION,
) -> c_int {
    let body = |kept: &Kept| -> c_int {
        #[cfg(test)]
        assert!(
            !PANIC_IN_KEY.get(),
            "a pre-shared key's panic inside OpenSSL"
        );
        // SAFETY: OS-6: OpenSSL's `length` bytes, read during the call.
        let Some(identity) = (unsafe { borrowed(identity, length) }) else {
            return 0;
        };
        let found = if identity == kept.profile.identity {
            // SAFETY: OS-3: the live session of the call.
            unsafe { psk_session(ssl, &kept.profile) }
        } else {
            ptr::null_mut()
        };
        // SAFETY: OS-8: OpenSSL's pointer to write; null is "no key".
        unsafe { *session = found };
        1
    };
    // SAFETY: OS-8: the function's contract, which `with_kept` asks.
    unsafe { with_kept(ssl, session, body) }
}

/// A client's `SSL_psk_use_session_cb_func`: the profile's identity and the
/// session of its key -- none where OpenSSL asks for a hash the suite's is
/// not (`digest` is null on the first hello, and the chosen suite's hash on
/// the hello after a `HelloRetryRequest`).
// SAFETY: OS-8: called by OpenSSL for a live session `ssl`, with `digest`
// null or the hash of the suite chosen, and the three others its to write.
unsafe extern "C" fn use_session(
    ssl: *mut ffi::SSL,
    digest: *const ffi::EVP_MD,
    identity: *mut *const c_uchar,
    length: *mut usize,
    session: *mut *mut ffi::SSL_SESSION,
) -> c_int {
    let body = |kept: &Kept| -> c_int {
        #[cfg(test)]
        assert!(
            !PANIC_IN_KEY.get(),
            "a pre-shared key's panic inside OpenSSL"
        );
        let profile = &kept.profile;
        let length_wanted = profile.suite.hash_length();
        // SAFETY: OS-3: the hash, where given, is live for the call.
        let suited = digest.is_null() || unsafe { ffi::EVP_MD_size(digest) } == length_wanted;
        let made = if suited {
            // SAFETY: OS-3: the live session of the call.
            unsafe { psk_session(ssl, profile) }
        } else {
            ptr::null_mut()
        };
        // SAFETY: OS-8: OpenSSL's pointer to write the session to; null is
        // "no key".
        unsafe { *session = made };
        // SAFETY: OS-8: OpenSSL's pointer to write the identity to; the
        // identity is the profile's, which the session holds (its slot)
        // while OpenSSL reads it during the handshake.
        unsafe { *identity = profile.identity.as_ptr() };
        // SAFETY: OS-8: OpenSSL's pointer to write the identity's length to.
        unsafe { *length = profile.identity.len() };
        1
    };
    // SAFETY: OS-8: the function's contract, which `with_kept` asks.
    unsafe { with_kept(ssl, session, body) }
}

/// `protocol` as the ALPN list `list` holds it (RFC 7301 section 3.1: each
/// name after its length byte), if it does; a list cut short holds nothing
/// beyond its last whole name.
fn offered_protocol<'a>(list: &'a [u8], protocol: &[u8]) -> Option<&'a [u8]> {
    let mut at = 0;
    while let Some(&length) = list.get(at) {
        let name = list.get(at + 1..at + 1 + usize::from(length))?;
        if name == protocol {
            return Some(name);
        }
        at += 1 + usize::from(length);
    }
    None
}

/// Overwrites `bytes` with zeros in a way the compiler keeps
/// (`OPENSSL_cleanse`).
fn cleanse(bytes: &mut [u8]) {
    // SAFETY: OS-6: OpenSSL writes the buffer's own length of zeros.
    unsafe { ffi::OPENSSL_cleanse(bytes.as_mut_ptr().cast(), bytes.len()) };
}

/// The block cipher of QUIC's header protection (RFC 9001 section 5.4.3):
/// AES of the packet protection's key length, run on one block, the sample,
/// for the five bytes of its mask. Nothing else of the block cipher is
/// offered: no mode of it is a cipher a caller can name (decision 0261, §5).
#[derive(Debug)]
pub struct HeaderProtection {
    /// The cipher, AES-128 or AES-256 in OpenSSL's ECB form, fetched once.
    cipher: Cipher,
}

/// The length of a sample and of the block it is enciphered as.
pub const SAMPLE_LENGTH: usize = 16;

impl HeaderProtection {
    /// `EVP_CIPHER_fetch()` and `EVP_CIPHER_up_ref()` (`openssl/evp.h`):
    /// AES-128's, for AES-128-GCM packets: every Initial packet's.
    ///
    /// # Errors
    ///
    /// Where no provider has the cipher.
    #[doc(alias = "EVP_CIPHER_fetch")]
    #[doc(alias = "EVP_CIPHER_up_ref")]
    pub fn aes_128() -> Result<Self, ErrorStack> {
        static FETCHED: OnceLock<Cipher> = OnceLock::new();
        Cipher::fetched_once(&FETCHED, c"AES-128-ECB").map(|cipher| HeaderProtection { cipher })
    }

    /// `EVP_CIPHER_fetch()` and `EVP_CIPHER_up_ref()` (`openssl/evp.h`):
    /// AES-256's, for AES-256-GCM packets.
    ///
    /// # Errors
    ///
    /// Where no provider has the cipher.
    #[doc(alias = "EVP_CIPHER_fetch")]
    #[doc(alias = "EVP_CIPHER_up_ref")]
    pub fn aes_256() -> Result<Self, ErrorStack> {
        static FETCHED: OnceLock<Cipher> = OnceLock::new();
        Cipher::fetched_once(&FETCHED, c"AES-256-ECB").map(|cipher| HeaderProtection { cipher })
    }

    /// `EVP_CIPHER_get_key_length()` (`openssl/evp.h`): the length of its keys.
    #[doc(alias = "EVP_CIPHER_get_key_length")]
    #[must_use]
    pub fn key_length(&self) -> usize {
        self.cipher.key_length()
    }

    /// `EVP_CIPHER_CTX_new()`, `EVP_EncryptInit_ex()` and `EVP_CipherUpdate()`
    /// (`openssl/evp.h`): the mask of `sample` under `key`: AES of the one
    /// block (RFC 9001 section 5.4.3, `mask = AES-ECB(hp_key, sample)`).
    ///
    /// # Errors
    ///
    /// Where `key` is not the cipher's length, or OpenSSL refuses.
    #[doc(alias = "EVP_CIPHER_CTX_new")]
    #[doc(alias = "EVP_EncryptInit_ex")]
    #[doc(alias = "EVP_CipherUpdate")]
    pub fn mask(
        &self,
        key: &[u8],
        sample: &[u8; SAMPLE_LENGTH],
    ) -> Result<[u8; SAMPLE_LENGTH], ErrorStack> {
        if key.len() != self.key_length() {
            return Err(ErrorStack::refused(Refusal::WrongLength(
                "a header protection key not of its cipher's length",
            )));
        }
        let cipher: &CipherRef = &self.cipher;
        let mut context = CipherCtx::new()?;
        context.encrypt_init(Some(cipher), Some(key), None)?;
        // One block in, one block out: an encryption hands every whole block
        // on at once, and its padding, never asked for (no final call),
        // stays unwritten.
        let mut out = [0; 2 * SAMPLE_LENGTH];
        let written = context.cipher_update(sample, Some(&mut out))?;
        handed_on(&out, written)
    }
}

/// The one block of `out` an encryption wrote, `written` bytes long.
fn handed_on(out: &[u8], written: usize) -> Result<[u8; SAMPLE_LENGTH], ErrorStack> {
    out.get(..written)
        .and_then(|block| <[u8; SAMPLE_LENGTH]>::try_from(block).ok())
        .ok_or_else(|| {
            ErrorStack::refused(Refusal::ShortBuffer(
                "a block cipher that did not hand its block on",
            ))
        })
}

#[cfg(test)]
mod tests;
