// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/ssl/mod.rs`; the error queue emptied before every
//! TLS call.
//!
//! TLS over a stream: OpenSSL's libssl.
//!
//! A context (`SslContext`, made by an `SslContextBuilder`) holds what its
//! sessions share -- the protocol versions and ciphers, the certificate and
//! key a side presents, the certificates it trusts; a session (`Ssl`) is
//! one connection's state, made from a context; and a stream
//! (`SslStream`) is a session over a Rust stream, through a BIO of the
//! crate's own (`bio`), read and written as the stream was.
//!
//! [`SslConnector`] and [`SslAcceptor`] make a client's and a server's
//! context set up as a connection over the open Internet wants one; a
//! context made by hand starts from OpenSSL's defaults. Every context, made
//! either way, starts with an empty store -- no certificate is trusted
//! until the caller gives it one, never where OpenSSL was built to look --
//! and with certificate compression (RFC 8879) off.

use core::ffi::{c_char, c_int, c_long, c_uint, c_void};
use std::ffi::{CStr, CString};
use std::fmt;
use std::io::{self, Read, Write};
use std::marker::PhantomData;
use std::mem;
use std::os::unix::ffi::OsStrExt;
use std::panic::resume_unwind;
use std::path::Path;
use std::ptr;
use std::sync::{Arc, OnceLock};

use bitflags::bitflags;

use self::callbacks::{CallbackPanic, CertVerifier, Greeter, Selector, Verifier, VerifyCallback};
use crate::error::{ErrorStack, Refusal};
use crate::ex_data::Index;
use crate::forwarding::ForwardedKey;
use crate::pkey::{HasPrivate, PKeyRef};
use crate::raw::foreign::{ForeignType, ForeignTypeRef, Opaque, foreign_type_and_impl_send_sync};
use crate::raw::sys as ffi;
use crate::stack::StackRef;
use crate::util::{self, ForeignTypeExt, ForeignTypeRefExt};
use crate::x509::store::{X509Store, X509StoreRef};
use crate::x509::verify::X509VerifyParamRef;
use crate::x509::{X509, X509Ref, X509StoreContextRef, X509VerifyResult};
use crate::{cvt, cvt_n, cvt_p, init};

pub use self::connector::{
    ConnectConfiguration, SslAcceptor, SslAcceptorBuilder, SslConnector, SslConnectorBuilder,
};
pub use self::error::{Error, Unfinished, Unshared};

mod bio;
mod callbacks;
mod connector;
mod error;

bitflags! {
    /// Options of a context (`SSL_OP_*`), each turning a behaviour of the
    /// protocol on or off.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[repr(transparent)]
    pub struct SslOptions: u64 {
        /// Leaves out the empty fragment TLS 1.0 sends before a record
        /// against an attack on CBC ciphers; a connector and an acceptor
        /// clear it, so the countermeasure stands.
        const DONT_INSERT_EMPTY_FRAGMENTS = ffi::SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS;

        /// OpenSSL's workarounds for known peers' bugs, the harmless ones.
        const ALL = ffi::SSL_OP_ALL;

        /// No session tickets: a session is never resumed from a ticket.
        const NO_TICKET = ffi::SSL_OP_NO_TICKET;

        /// No compression of records (CRIME).
        const NO_COMPRESSION = ffi::SSL_OP_NO_COMPRESSION;

        /// The server's order of preference of ciphers, not the client's;
        /// of no effect on a client.
        const CIPHER_SERVER_PREFERENCE = ffi::SSL_OP_CIPHER_SERVER_PREFERENCE;

        /// No SSL 3.0.
        const NO_SSLV3 = ffi::SSL_OP_NO_SSLv3;
    }
}

bitflags! {
    /// Modes of a context (`SSL_MODE_*`): how reads and writes behave.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[repr(transparent)]
    pub struct SslMode: c_long {
        /// A write returns once one record is written, with the count it
        /// wrote, rather than once all of it is.
        const ENABLE_PARTIAL_WRITE = ffi::SSL_MODE_ENABLE_PARTIAL_WRITE as c_long;

        /// A write repeated after it would have blocked may pass its bytes
        /// from another place in memory.
        const ACCEPT_MOVING_WRITE_BUFFER = ffi::SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER as c_long;

        /// A read or write goes on past a message of the protocol's own (a
        /// session ticket, a key update) instead of returning "want read".
        const AUTO_RETRY = ffi::SSL_MODE_AUTO_RETRY as c_long;

        /// A session's buffers are freed while it is idle.
        const RELEASE_BUFFERS = ffi::SSL_MODE_RELEASE_BUFFERS as c_long;

        /// A handshake runs as OpenSSL's asynchronous job, which a
        /// forwarded key's signature pauses while its holder has not
        /// answered ([`crate::forwarding::Job::pause_until_readable`]): the
        /// call answers [`Error::WantAsync`] and is made again once a
        /// descriptor of [`SslRef::asynchronous_descriptors`] is readable.
        const ASYNC = ffi::SSL_MODE_ASYNC as c_long;
    }
}

/// The side a context speaks TLS as: OpenSSL's method (`SSL_METHOD`), every
/// version of TLS it allows, as a client or as a server.
#[derive(Debug, Clone, Copy)]
pub struct SslMethod(*const ffi::SSL_METHOD);

impl SslMethod {
    /// `TLS_client_method()` (`openssl/ssl.h`): TLS as a client
    /// (`TLS_client_method`).
    #[doc(alias = "TLS_client_method")]
    #[must_use]
    pub fn tls_client() -> SslMethod {
        // SAFETY: OS-1: the function takes nothing and returns a constant of
        // libssl's, never null and never freed.
        SslMethod(unsafe { ffi::TLS_client_method() })
    }

    /// `TLS_server_method()` (`openssl/ssl.h`): TLS as a server
    /// (`TLS_server_method`).
    #[doc(alias = "TLS_server_method")]
    #[must_use]
    pub fn tls_server() -> SslMethod {
        // SAFETY: OS-1: as `tls_client`.
        SslMethod(unsafe { ffi::TLS_server_method() })
    }

    /// OpenSSL's method.
    fn as_ptr(self) -> *const ffi::SSL_METHOD {
        self.0
    }
}

// SAFETY: OS-9: a method is a constant table in libssl's static data, never
// changed and never freed, read from any thread.
unsafe impl Sync for SslMethod {}
// SAFETY: OS-9: as for `Sync`.
unsafe impl Send for SslMethod {}

bitflags! {
    /// What a session verifies of its peer's certificate (`SSL_VERIFY_*`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[repr(transparent)]
    pub struct SslVerifyMode: c_int {
        /// The peer's certificate is verified, and the handshake fails if it
        /// is not trusted; a server asks the client for one.
        const PEER = ffi::SSL_VERIFY_PEER;

        /// The peer's certificate is not asked for by a server; a client
        /// verifies the server's and goes on whatever the verdict, which
        /// the session's verify result then says.
        const NONE = ffi::SSL_VERIFY_NONE;

        /// With `PEER`, a server's handshake fails if the client presents no
        /// certificate; of no effect on a client.
        const FAIL_IF_NO_PEER_CERT = ffi::SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    }
}

bitflags! {
    /// How a context keeps the sessions it made for resumption
    /// (`SSL_SESS_CACHE_*`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[repr(transparent)]
    pub struct SslSessionCacheMode: c_long {
        /// No session is kept, on either side.
        const OFF = ffi::SSL_SESS_CACHE_OFF as c_long;
    }
}

/// A version of TLS, as a context's bounds and a session's protocol name
/// it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SslVersion(c_int);

impl SslVersion {
    /// TLS 1.0.
    pub const TLS1: SslVersion = SslVersion(ffi::TLS1_VERSION);

    /// TLS 1.1.
    pub const TLS1_1: SslVersion = SslVersion(ffi::TLS1_1_VERSION);

    /// TLS 1.2.
    pub const TLS1_2: SslVersion = SslVersion(ffi::TLS1_2_VERSION);

    /// TLS 1.3.
    pub const TLS1_3: SslVersion = SslVersion(ffi::TLS1_3_VERSION);
}

impl fmt::Debug for SslVersion {
    /// The name the crate gives the value (`SslVersion::TLS1`), or the
    /// number OpenSSL gives one the crate names not.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TLS1 => f.write_str("SslVersion::TLS1"),
            Self::TLS1_1 => f.write_str("SslVersion::TLS1_1"),
            Self::TLS1_2 => f.write_str("SslVersion::TLS1_2"),
            Self::TLS1_3 => f.write_str("SslVersion::TLS1_3"),
            Self(other) => f.debug_tuple("SslVersion").field(&other).finish(),
        }
    }
}

/// Why a server's choice among the protocols a client offered by ALPN
/// (RFC 7301) chose none: the handshake ends with the fatal alert
/// `no_application_protocol`, as RFC 7301 section 3.2 asks of a server that
/// supports none of them -- never by going on with no protocol agreed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Unagreed(c_int);

impl Unagreed {
    /// The handshake ended with the fatal alert.
    pub const ALERT_FATAL: Unagreed = Unagreed(ffi::SSL_TLSEXT_ERR_ALERT_FATAL);
}

impl fmt::Debug for Unagreed {
    /// The name the crate gives the value (`Unagreed::ALERT_FATAL`), or the
    /// number OpenSSL gives one the crate names not.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ALERT_FATAL => f.write_str("Unagreed::ALERT_FATAL"),
            Self(other) => f.debug_tuple("Unagreed").field(&other).finish(),
        }
    }
}

/// The index of the slot a session keeps its verification callback in,
/// made once for the program.
static VERIFY_CALLBACK: OnceLock<Index<Ssl, VerifyCallback>> = OnceLock::new();

/// The index of the slot a session keeps its verification callback in.
///
/// # Errors
///
/// OpenSSL's, where it cannot make the index (out of memory).
fn verify_callback_index() -> Result<Index<Ssl, VerifyCallback>, ErrorStack> {
    if let Some(index) = VERIFY_CALLBACK.get() {
        return Ok(*index);
    }
    // Two threads here at once make two indexes, and one is never used: an
    // unused slot, which costs nothing.
    let made = Ssl::new_ex_index::<VerifyCallback>()?;
    Ok(*VERIFY_CALLBACK.get_or_init(|| made))
}

/// `SSL_select_next_proto()` (`openssl/ssl.h`): the protocol a server chooses
/// by ALPN (RFC 7301) from the list a client offered, `client`, among its own,
/// `server` -- both in the wire's form, each protocol after its length -- in
/// the server's order of preference (`SSL_select_next_proto`): the client's own
/// entry of it, or `None` where the two lists share none.
#[doc(alias = "SSL_select_next_proto")]
#[must_use]
pub fn select_next_proto<'a>(server: &[u8], client: &'a [u8]) -> Option<&'a [u8]> {
    let mut out = ptr::null_mut();
    let mut out_length = 0;
    // A list longer than a `c_uint` counts is handed as its first part.
    let server_length = c_uint::try_from(server.len()).unwrap_or(c_uint::MAX);
    let client_length = c_uint::try_from(client.len()).unwrap_or(c_uint::MAX);
    // SAFETY: OS-6: both lists are slices of at least the lengths given,
    // only read; the two places are ours for OpenSSL to write.
    let answer = unsafe {
        ffi::SSL_select_next_proto(
            &raw mut out,
            &raw mut out_length,
            server.as_ptr(),
            server_length,
            client.as_ptr(),
            client_length,
        )
    };
    if answer != ffi::OPENSSL_NPN_NEGOTIATED || out.is_null() {
        return None;
    }
    // SAFETY: OS-4, OS-6: not null, a protocol of one of the two lists --
    // the server's since OpenSSL 3.3 -- of that length, borrowed for the
    // call alone.
    let chosen = unsafe { util::from_raw_parts(out.cast_const(), usize::from(out_length)) };
    callbacks::protocols(client)
        .map(|(_, protocol)| protocol)
        .find(|protocol| *protocol == chosen)
}

/// The index of the slot a context keeps its choice of a protocol by ALPN
/// in, made once for the program.
static ALPN_SELECTOR: OnceLock<Index<SslContext, Selector>> = OnceLock::new();

/// The index of the slot a session keeps the panic of a callback in -- its
/// context's verification of the peer, choice of a protocol or reading of a
/// client's hello, QUIC's pre-shared key's --, until the call into OpenSSL
/// returns and resumes it, made once for the program.
static CALLBACK_PANIC: OnceLock<Index<Ssl, CallbackPanic>> = OnceLock::new();

/// The index of the slot a context keeps its reading of a client's hello
/// in, made once for the program.
static HELLO_GREETER: OnceLock<Index<SslContext, Greeter>> = OnceLock::new();

/// The index of the slot a context keeps its reading of a client's hello
/// in.
///
/// # Errors
///
/// OpenSSL's, where it cannot make the index (out of memory).
fn hello_greeter_index() -> Result<Index<SslContext, Greeter>, ErrorStack> {
    if let Some(index) = HELLO_GREETER.get() {
        return Ok(*index);
    }
    let made = new_index::<SslContext, Greeter>(ffi::CRYPTO_EX_INDEX_SSL_CTX)?;
    Ok(*HELLO_GREETER.get_or_init(|| made))
}

/// The index of the slot a context keeps its verification of its peers in,
/// in place of OpenSSL's, made once for the program.
static CERT_VERIFIER: OnceLock<Index<SslContext, CertVerifier>> = OnceLock::new();

/// The index of the slot a context keeps its choice of a protocol in.
///
/// # Errors
///
/// OpenSSL's, where it cannot make the index (out of memory).
fn alpn_selector_index() -> Result<Index<SslContext, Selector>, ErrorStack> {
    if let Some(index) = ALPN_SELECTOR.get() {
        return Ok(*index);
    }
    let made = new_index::<SslContext, Selector>(ffi::CRYPTO_EX_INDEX_SSL_CTX)?;
    Ok(*ALPN_SELECTOR.get_or_init(|| made))
}

/// The index of the slot a session keeps a callback's panic in.
///
/// # Errors
///
/// OpenSSL's, where it cannot make the index (out of memory).
fn callback_panic_index() -> Result<Index<Ssl, CallbackPanic>, ErrorStack> {
    if let Some(index) = CALLBACK_PANIC.get() {
        return Ok(*index);
    }
    let made = Ssl::new_ex_index::<CallbackPanic>()?;
    Ok(*CALLBACK_PANIC.get_or_init(|| made))
}

/// The index of the slot a context keeps its verification of its peers
/// in.
///
/// # Errors
///
/// OpenSSL's, where it cannot make the index (out of memory).
fn cert_verifier_index() -> Result<Index<SslContext, CertVerifier>, ErrorStack> {
    if let Some(index) = CERT_VERIFIER.get() {
        return Ok(*index);
    }
    let made = new_index::<SslContext, CertVerifier>(ffi::CRYPTO_EX_INDEX_SSL_CTX)?;
    Ok(*CERT_VERIFIER.get_or_init(|| made))
}

/// A new slot of the extra data of every object of OpenSSL's class
/// `class` -- `CRYPTO_EX_INDEX_SSL` for a session, `_SSL_CTX` for a
/// context, `O` the type that owns one -- for a `T`, whose value OpenSSL
/// frees with its object (`CRYPTO_get_ex_new_index`).
///
/// # Errors
///
/// OpenSSL's, where it cannot make the index (out of memory).
fn new_index<O, T: Send + Sync + 'static>(class: c_int) -> Result<Index<O, T>, ErrorStack> {
    init();
    // SAFETY: OS-2, OS-8: OpenSSL is initialised; `free_slot::<T>` is the
    // free function of the type crypto.h declares, and the null pointer and
    // missing functions are what an index without them is given.
    let index = cvt_n(unsafe {
        ffi::CRYPTO_get_ex_new_index(class, 0, ptr::null_mut(), None, None, Some(free_slot::<T>))
    })?;
    // SAFETY: OS-1: the index is one OpenSSL made for the class `O` owns,
    // and its slot is written only by `SslRef::set_ex_data` or
    // `SslContextBuilder::set_ex_data` with this `T`'s type.
    Ok(unsafe { Index::from_raw(index) })
}

/// Frees an object's value of a slot made by [`new_index`] for `T`, when
/// OpenSSL frees the session or the context.
///
/// # Safety
///
/// OpenSSL calls it once per object that has the slot, with `slot` the
/// slot's value: null, or a `Box<T>` made into a pointer.
// SAFETY: OS-5, OS-8: the function crypto.h declares for an index's free;
// OpenSSL calls it once per object, so a value is freed once.
unsafe extern "C" fn free_slot<T>(
    _parent: *mut c_void,
    slot: *mut c_void,
    _data: *mut ffi::CRYPTO_EX_DATA,
    _index: c_int,
    _number: c_long,
    _argument: *mut c_void,
) {
    if !slot.is_null() {
        // SAFETY: OS-5: the slot holds the box `set_ex_data` gave up, taken
        // back once, here.
        drop(unsafe { Box::from_raw(slot.cast::<T>()) });
    }
}

/// `Ok` for a control call's answer above zero, else OpenSSL's errors.
fn succeeded(answer: c_long) -> Result<(), ErrorStack> {
    if answer > 0 {
        Ok(())
    } else {
        Err(ErrorStack::get())
    }
}

/// `text` as OpenSSL takes a string, ending in its only NUL.
///
/// # Errors
///
/// Where `text` holds a NUL, which would cut it short.
fn c_string(text: impl Into<Vec<u8>>) -> Result<CString, ErrorStack> {
    CString::new(text).map_err(|_| {
        ErrorStack::refused(Refusal::InteriorNul(
            "a string given to OpenSSL holds a NUL byte",
        ))
    })
}

/// A string OpenSSL keeps for the life of the program -- a name in one of
/// its tables -- read as text.
///
/// # Safety
///
/// `text` is a NUL-terminated string in libssl's static data.
// SAFETY: OS-7: as the contract above; the string is never freed.
unsafe fn constant_text(text: *const c_char) -> &'static str {
    // SAFETY: OS-7: the caller's contract; OpenSSL's names are ASCII, and
    // one that is not is read as empty rather than in part.
    unsafe { CStr::from_ptr(text) }.to_str().unwrap_or_default()
}

/// A builder of an [`SslContext`]: the context, being set up.
#[derive(Debug)]
pub struct SslContextBuilder(SslContext);

impl SslContextBuilder {
    /// A context of OpenSSL's defaults for `method` (`SSL_CTX_new`), but
    /// for the end of a stream -- the peer's `close_notify` alone -- and
    /// for certificate compression (RFC 8879) -- none, offered, sent or
    /// taken -- whatever the machine's configuration says. Its store of
    /// trusted certificates is OpenSSL's new one, empty.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses to make the context.
    pub(crate) fn new(method: SslMethod) -> Result<SslContextBuilder, ErrorStack> {
        init();
        // SAFETY: OS-2: OpenSSL is initialised, and the method is one of
        // libssl's constants.
        let context = cvt_p(unsafe { ffi::SSL_CTX_new(method.as_ptr()) })?;
        // SAFETY: OS-4: not null, and `SSL_CTX_new` hands its one reference
        // over.
        let context = SslContextBuilder(unsafe { SslContext::from_ptr(context) });
        // The machine's configuration may have `SSL_CTX_new` read an end
        // without the peer's `close_notify` as the close (`Options =
        // IgnoreUnexpectedEOF` in its `system_default`): taken back, so
        // that the peer's close alone ends a stream whatever the machine
        // says (decision 0261, amended 2026-12-23).
        // SAFETY: OS-3: the context is live and ours; the call clears bits.
        unsafe { ffi::SSL_CTX_clear_options(context.as_ptr(), ffi::SSL_OP_IGNORE_UNEXPECTED_EOF) };
        // A certificate is never compressed (RFC 8879; decision 0261, item
        // 5, amended 2026-12-26): no `compress_certificate` extension is
        // offered, so no peer sends a certificate to be inflated before
        // anything of it is authenticated, and a peer's offer is ignored.
        // Set after `SSL_CTX_new` has read the machine's configuration, so
        // that none turns it on again.
        // SAFETY: OS-3: the context is live and ours; the call sets bits.
        unsafe {
            ffi::SSL_CTX_set_options(
                context.as_ptr(),
                ffi::SSL_OP_NO_RX_CERTIFICATE_COMPRESSION
                    | ffi::SSL_OP_NO_TX_CERTIFICATE_COMPRESSION,
            )
        };
        Ok(context)
    }

    /// The context's pointer, still the builder's.
    pub(crate) fn as_ptr(&self) -> *mut ffi::SSL_CTX {
        self.0.as_ptr()
    }

    /// `SSL_CTX_set_verify()` (`openssl/ssl.h`): what the context's sessions
    /// verify of their peer's certificate, by OpenSSL's checks alone
    /// (`SSL_CTX_set_verify`).
    #[doc(alias = "SSL_CTX_set_verify")]
    pub fn set_verify(&mut self, mode: SslVerifyMode) {
        // SAFETY: OS-3: the context is live and ours; no callback is given.
        unsafe { ffi::SSL_CTX_set_verify(self.as_ptr(), mode.bits(), None) };
    }

    /// `SSL_CTX_set0_verify_cert_store()` (`openssl/ssl.h`): the certificates a
    /// session trusts in verifying its peer's chain, in place of the context's
    /// store (`SSL_CTX_set0_verify_cert_store`).
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses the store.
    #[doc(alias = "SSL_CTX_set0_verify_cert_store")]
    pub fn set_verify_cert_store(&mut self, cert_store: X509Store) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context and the store are live; OS-5: the context
        // takes the store's reference only on success, so the Rust owner is
        // forgotten only then.
        succeeded(unsafe {
            ffi::SSL_CTX_set0_verify_cert_store(self.as_ptr(), cert_store.as_ptr())
        })?;
        mem::forget(cert_store);
        Ok(())
    }

    /// Adds `mode` to the context's modes (`SSL_CTX_set_mode`).
    pub(crate) fn set_mode(&mut self, mode: SslMode) {
        // SAFETY: OS-3: the context is live and ours.
        unsafe { ffi::SSL_CTX_set_mode(self.as_ptr(), mode.bits()) };
    }

    /// `SSL_CTX_load_verify_locations()` (`openssl/ssl.h`): adds the
    /// certificates of the PEM file `file` to the trusted ones.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where the file cannot be read or holds no certificate;
    /// and where the path holds a NUL.
    #[doc(alias = "SSL_CTX_load_verify_locations")]
    pub fn set_ca_file<P: AsRef<Path>>(&mut self, file: P) -> Result<(), ErrorStack> {
        self.load_verify_locations(Some(file.as_ref()), None)
    }

    /// `SSL_CTX_load_verify_locations()` (`openssl/ssl.h`): adds the
    /// certificates of a PEM file and of a directory of hashed names, either or
    /// both, to the trusted ones (`SSL_CTX_load_verify_locations`).
    ///
    /// # Errors
    ///
    /// OpenSSL's, where a file cannot be read or holds no certificate; and
    /// where a path holds a NUL.
    #[doc(alias = "SSL_CTX_load_verify_locations")]
    pub fn load_verify_locations(
        &mut self,
        ca_file: Option<&Path>,
        ca_path: Option<&Path>,
    ) -> Result<(), ErrorStack> {
        let path = |path: &Path| c_string(path.as_os_str().as_bytes());
        let file = ca_file.map(path).transpose()?;
        let directory = ca_path.map(path).transpose()?;
        // SAFETY: OS-3, OS-7: the context is live; each path is a C string
        // that lives through the call, or null for none.
        cvt(unsafe {
            ffi::SSL_CTX_load_verify_locations(
                self.as_ptr(),
                file.as_ref().map_or(ptr::null(), |file| file.as_ptr()),
                directory
                    .as_ref()
                    .map_or(ptr::null(), |directory| directory.as_ptr()),
            )
        })
        .map(drop)
    }

    /// `SSL_CTX_use_certificate()` (`openssl/ssl.h`): the certificate the
    /// context's sessions present (`SSL_CTX_use_certificate`); the context
    /// takes a reference of its own.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses the certificate (a key too weak for the
    /// security level).
    #[doc(alias = "SSL_CTX_use_certificate")]
    pub fn set_certificate(&mut self, cert: &X509Ref) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: both are live for the call; OpenSSL takes its own
        // reference to the certificate.
        cvt(unsafe { ffi::SSL_CTX_use_certificate(self.as_ptr(), cert.as_ptr()) }).map(drop)
    }

    /// `SSL_CTX_add_extra_chain_cert()` (`openssl/ssl.h`): adds `cert` to the
    /// chain the context's sessions present after their certificate
    /// (`SSL_CTX_add_extra_chain_cert`).
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses the certificate.
    #[doc(alias = "SSL_CTX_add_extra_chain_cert")]
    pub fn add_extra_chain_cert(&mut self, cert: X509) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: both are live; OS-5: the context takes the
        // certificate's reference only on success, so the Rust owner is
        // forgotten only then.
        succeeded(unsafe { ffi::SSL_CTX_add_extra_chain_cert(self.as_ptr(), cert.as_ptr()) })?;
        mem::forget(cert);
        Ok(())
    }

    /// `SSL_CTX_use_PrivateKey()` (`openssl/ssl.h`): the private key of the
    /// certificate the context's sessions present (`SSL_CTX_use_PrivateKey`);
    /// the context takes a reference of its own.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses the key.
    #[doc(alias = "SSL_CTX_use_PrivateKey")]
    pub fn set_private_key<T>(&mut self, key: &PKeyRef<T>) -> Result<(), ErrorStack>
    where
        T: HasPrivate,
    {
        // SAFETY: OS-3: both are live for the call; OpenSSL takes its own
        // reference to the key.
        cvt(unsafe { ffi::SSL_CTX_use_PrivateKey(self.as_ptr(), key.as_ptr()) }).map(drop)
    }

    /// `SSL_CTX_use_PrivateKey()` (`openssl/ssl.h`): the forwarded key of
    /// the certificate the context's sessions present, which signs through
    /// its holder; the context takes a reference of its own. A panic of the key's provider while OpenSSL held the key
    /// to the certificate is resumed here.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses the key -- one that is not the
    /// certificate's among them.
    #[doc(alias = "SSL_CTX_use_PrivateKey")]
    pub fn set_forwarded_key(&mut self, key: &ForwardedKey) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: both are live for the call; OpenSSL takes its own
        // reference to the key.
        let used = unsafe { ffi::SSL_CTX_use_PrivateKey(self.as_ptr(), key.key().as_ptr()) };
        crate::raw::forwarding::resume();
        cvt(used).map(drop)
    }

    /// `SSL_CTX_set_mode()` (`openssl/ssl.h`) and
    /// `ASYNC_set_mem_functions()` (`openssl/async.h`): sets the context's
    /// sessions to make their handshakes as OpenSSL's asynchronous jobs
    /// (`SSL_MODE_ASYNC`), on stacks of this crate's size, so that a
    /// forwarded key's holder is waited for without blocking: a step
    /// answers [`Error::WantAsync`] while it has not answered. A session
    /// leaves the mode once its handshake is done, so that its reads and
    /// writes run as any session's, never in a job; a step of it is made on
    /// the thread its job paused on alone ([`Error::Moved`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::Unsupported`] where OpenSSL made a job's stack of its own
    /// size before this crate set the size.
    #[doc(alias = "SSL_CTX_set_mode")]
    #[doc(alias = "ASYNC_set_mem_functions")]
    pub fn set_asynchronous(&mut self) -> Result<(), ErrorStack> {
        crate::raw::forwarding::job_stacks()?;
        self.set_mode(SslMode::ASYNC);
        Ok(())
    }

    /// `SSL_CTX_set_cipher_list()` (`openssl/ssl.h`): the ciphers the context's
    /// sessions offer below TLS 1.3, in OpenSSL's cipher-list syntax
    /// (`SSL_CTX_set_cipher_list`); TLS 1.3's are
    /// [`set_ciphersuites`](Self::set_ciphersuites).
    ///
    /// # Errors
    ///
    /// OpenSSL's, where the list names no cipher it has; and where it holds
    /// a NUL.
    #[doc(alias = "SSL_CTX_set_cipher_list")]
    pub fn set_cipher_list(&mut self, cipher_list: &str) -> Result<(), ErrorStack> {
        let list = c_string(cipher_list)?;
        // SAFETY: OS-3, OS-7: the context is live, the list a C string
        // through the call, which OpenSSL reads only.
        cvt(unsafe { ffi::SSL_CTX_set_cipher_list(self.as_ptr(), list.as_ptr()) }).map(drop)
    }

    /// `SSL_CTX_set_ciphersuites()` (`openssl/ssl.h`): the cipher suites the
    /// context's sessions offer in TLS 1.3, their names joined by `:` in the
    /// order of preference (`SSL_CTX_set_ciphersuites`).
    ///
    /// # Errors
    ///
    /// OpenSSL's, where a name is no suite it has; and where the list holds
    /// a NUL.
    #[doc(alias = "SSL_CTX_set_ciphersuites")]
    pub fn set_ciphersuites(&mut self, cipher_list: &str) -> Result<(), ErrorStack> {
        let list = c_string(cipher_list)?;
        // SAFETY: OS-3, OS-7: the context is live, the list a C string
        // through the call, which OpenSSL reads only.
        cvt(unsafe { ffi::SSL_CTX_set_ciphersuites(self.as_ptr(), list.as_ptr()) }).map(drop)
    }

    /// `SSL_CTX_set_options()` (`openssl/ssl.h`): adds `option` to the
    /// context's options (`SSL_CTX_set_options`), and answers the options now
    /// set; none is cleared. OpenSSL's `SSL_OP_IGNORE_UNEXPECTED_EOF` is never
    /// added, whatever bits `option` holds: a stream ends only with the peer's
    /// `close_notify` (decision 0261, amended 2026-12-23), as
    /// `SslContextBuilder::new` sets it.
    #[doc(alias = "SSL_CTX_set_options")]
    pub fn set_options(&mut self, option: SslOptions) -> SslOptions {
        let bits = option.bits() & !ffi::SSL_OP_IGNORE_UNEXPECTED_EOF;
        // SAFETY: OS-3: the context is live and ours.
        let options = unsafe { ffi::SSL_CTX_set_options(self.as_ptr(), bits) };
        SslOptions::from_bits_retain(options)
    }

    /// `SSL_CTX_set_min_proto_version()` (`openssl/ssl.h`): the oldest version
    /// of TLS the context's sessions speak; `None` for the oldest OpenSSL
    /// speaks (`SSL_CTX_set_min_proto_version`).
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses the version.
    #[doc(alias = "SSL_CTX_set_min_proto_version")]
    pub fn set_min_proto_version(&mut self, version: Option<SslVersion>) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live and ours.
        cvt(unsafe {
            ffi::SSL_CTX_set_min_proto_version(
                self.as_ptr(),
                version.map_or(0, |version| version.0),
            )
        })
        .map(drop)
    }

    /// `SSL_CTX_set_max_proto_version()` (`openssl/ssl.h`): the newest version
    /// of TLS the context's sessions speak; `None` for the newest OpenSSL
    /// speaks (`SSL_CTX_set_max_proto_version`).
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses the version.
    #[doc(alias = "SSL_CTX_set_max_proto_version")]
    pub fn set_max_proto_version(&mut self, version: Option<SslVersion>) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live and ours.
        cvt(unsafe {
            ffi::SSL_CTX_set_max_proto_version(
                self.as_ptr(),
                version.map_or(0, |version| version.0),
            )
        })
        .map(drop)
    }

    /// `SSL_CTX_check_private_key()` (`openssl/ssl.h`): whether the private key
    /// is the one of the certificate the context presents
    /// (`SSL_CTX_check_private_key`).
    ///
    /// # Errors
    ///
    /// OpenSSL's, where the key is not the certificate's, or either is
    /// missing.
    #[doc(alias = "SSL_CTX_check_private_key")]
    pub fn check_private_key(&self) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live; the check only reads it.
        cvt(unsafe { ffi::SSL_CTX_check_private_key(self.as_ptr()) }).map(drop)
    }

    /// `SSL_CTX_set_session_cache_mode()` (`openssl/ssl.h`): how the context
    /// keeps sessions for resumption (`SSL_CTX_set_session_cache_mode`);
    /// answers the mode it had.
    #[doc(alias = "SSL_CTX_set_session_cache_mode")]
    pub fn set_session_cache_mode(&mut self, mode: SslSessionCacheMode) -> SslSessionCacheMode {
        // SAFETY: OS-3: the context is live and ours.
        let before = unsafe { ffi::SSL_CTX_set_session_cache_mode(self.as_ptr(), mode.bits()) };
        SslSessionCacheMode::from_bits_retain(before)
    }

    /// `SSL_CTX_set_max_cert_list()` (`openssl/ssl.h`): the most bytes the
    /// handshake message that carries a peer's certificates may hold, in
    /// place of OpenSSL's 100 KiB. A peer whose message says it is longer
    /// is refused by its header, before a byte of its body is read and so
    /// before any certificate in it is decoded: with `illegal_parameter`
    /// (OpenSSL's state machine, `SSL_R_EXCESSIVE_MESSAGE_SIZE`), and with
    /// `bad_certificate` where a compressed list (RFC 8879) says it is
    /// longer once decompressed. A client's bound holds the server's
    /// request for a certificate as well, as OpenSSL bounds both alike.
    #[doc(alias = "SSL_CTX_set_max_cert_list")]
    pub fn set_max_cert_list(&mut self, bytes: u32) {
        // SAFETY: OS-3: the context is live and ours; the control reads no
        // pointer, and answers the bound it had, which is not needed.
        unsafe { ffi::SSL_CTX_set_max_cert_list(self.as_ptr(), c_long::from(bytes)) };
    }

    /// `SSL_CTX_set_read_ahead()` (`openssl/ssl.h`): whether the context's
    /// sessions read all their stream has, up to their buffer, rather than
    /// a record's header and then its body (`SSL_CTX_set_read_ahead`):
    /// records read so are held whole, past the one a read hands over,
    /// where the stream says nothing of them -- [`SslRef::has_pending`]
    /// says whether a session holds any.
    #[doc(alias = "SSL_CTX_set_read_ahead")]
    pub fn set_read_ahead(&mut self, read_ahead: bool) {
        // SAFETY: OS-3: the context is live and ours; the control answers
        // the setting it replaced, which nothing needs.
        unsafe { ffi::SSL_CTX_set_read_ahead(self.as_ptr(), c_long::from(read_ahead)) };
    }

    /// `SSL_CTX_set1_groups_list()` (`openssl/ssl.h`): the groups of a key
    /// exchange the context's sessions offer, their names joined by `:` in the
    /// order of preference (`SSL_CTX_set1_groups_list`).
    ///
    /// # Errors
    ///
    /// OpenSSL's, where a name is no group it has; and where the list holds
    /// a NUL.
    #[doc(alias = "SSL_CTX_set1_groups_list")]
    pub fn set_groups_list(&mut self, groups: &str) -> Result<(), ErrorStack> {
        let list = c_string(groups)?;
        // SAFETY: OS-3, OS-7: the context is live, the list a C string
        // through the call, which OpenSSL copies.
        cvt(unsafe { ffi::SSL_CTX_set1_groups_list(self.as_ptr(), list.as_ptr()) }).map(drop)
    }

    /// `SSL_CTX_set_num_tickets()` (`openssl/ssl.h`): the number of TLS 1.3
    /// session tickets a server sends after a full handshake
    /// (`SSL_CTX_set_num_tickets`).
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses the number.
    #[doc(alias = "SSL_CTX_set_num_tickets")]
    pub fn set_num_tickets(&mut self, num_tickets: usize) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the context is live and ours.
        cvt(unsafe { ffi::SSL_CTX_set_num_tickets(self.as_ptr(), num_tickets) }).map(drop)
    }

    /// `SSL_CTX_set_alpn_protos()` (`openssl/ssl.h`): the protocols a client
    /// offers by ALPN (RFC 7301), in the wire's form -- each a length byte and
    /// its name, `\x07ntske/1` (`SSL_CTX_set_alpn_protos`).
    ///
    /// # Errors
    ///
    /// OpenSSL's, where the list is not of that form: empty, or a length
    /// of 0 or beyond what is left.
    #[doc(alias = "SSL_CTX_set_alpn_protos")]
    pub fn set_alpn_protos(&mut self, protocols: &[u8]) -> Result<(), ErrorStack> {
        // A list longer than a `c_uint` counts is handed as its first part,
        // which OpenSSL refuses as cut short.
        let length = c_uint::try_from(protocols.len()).unwrap_or(c_uint::MAX);
        let context = self.as_ptr();
        // SAFETY: OS-3, OS-6: the context is live and ours; the list is a
        // slice of at least that length, which OpenSSL copies.
        let answer = unsafe { ffi::SSL_CTX_set_alpn_protos(context, protocols.as_ptr(), length) };
        // The call answers 0 for success, unlike OpenSSL's others.
        if answer == 0 {
            Ok(())
        } else {
            Err(ErrorStack::get())
        }
    }

    /// `SSL_CTX_set_alpn_select_cb()` and `SSL_CTX_set_ex_data()`
    /// (`openssl/ssl.h`): the choice a server makes among the protocols a
    /// client offered by ALPN (`SSL_CTX_set_alpn_select_cb`): `select` is
    /// handed the session and the offered list in the wire's form, borrowed for
    /// the call alone, and answers one of them, or [`Unagreed`].
    ///
    /// A client that offers no list is never asked of, and agrees none. A
    /// protocol that is not one the client offered, an [`Unagreed`], and
    /// a panic of `select` end the handshake with the fatal alert RFC 7301
    /// section 3.2 asks for; the panic is resumed once the handshake has
    /// returned. Should OpenSSL fail to keep `select` (out of memory),
    /// every list is refused so.
    #[doc(alias = "SSL_CTX_set_alpn_select_cb")]
    #[doc(alias = "SSL_CTX_set_ex_data")]
    pub fn set_alpn_select_callback<F>(&mut self, select: F)
    where
        F: for<'a> Fn(&mut SslRef, &'a [u8]) -> Result<&'a [u8], Unagreed> + 'static + Sync + Send,
    {
        let argument = alpn_selector_index()
            .and_then(|index| self.set_ex_data(index, Selector::new(select)))
            .map_or(ptr::null_mut(), |selector| {
                ptr::from_ref(selector).cast_mut()
            });
        // SAFETY: OS-3, OS-8: the context is live and ours; the callback is
        // the `extern "C"` function of the type ssl.h declares, and its
        // argument the selector the context's extra data keeps as long as
        // the context lives -- replaced only here, with the argument -- or
        // null, which the callback refuses.
        unsafe {
            ffi::SSL_CTX_set_alpn_select_cb(
                self.as_ptr(),
                Some(callbacks::select_alpn),
                argument.cast::<c_void>(),
            );
        }
    }

    /// `SSL_CTX_set_client_hello_cb()` (`openssl/ssl.h`): what a server does
    /// with a client's hello before it reads the hello's version, groups and
    /// shares: `greet`
    /// is handed the session, whose [`SslRef::client_hello_server_name`]
    /// is the host name the client asked for, and sets what the session
    /// agrees with that client -- [`SslRef::set_groups_list`] -- or answers
    /// why the handshake ends, with the alert `internal_error`.
    ///
    /// A panic of `greet` ends the handshake so too, and is resumed once
    /// the handshake has returned. Should OpenSSL fail to keep `greet` (out
    /// of memory), every hello is refused so.
    #[doc(alias = "SSL_CTX_set_client_hello_cb")]
    pub fn set_client_hello_callback<F>(&mut self, greet: F)
    where
        F: Fn(&mut SslRef) -> Result<(), ErrorStack> + 'static + Sync + Send,
    {
        let argument = hello_greeter_index()
            .and_then(|index| self.set_ex_data(index, Greeter::new(greet)))
            .map_or(ptr::null_mut(), |greeter| ptr::from_ref(greeter).cast_mut());
        // SAFETY: OS-3, OS-8: the context is live and ours; the callback is
        // the `extern "C"` function of the type ssl.h declares, and its
        // argument the greeter the context's extra data keeps as long as
        // the context lives -- replaced only here, with the argument -- or
        // null, which the callback refuses.
        unsafe {
            ffi::SSL_CTX_set_client_hello_cb(
                self.as_ptr(),
                Some(callbacks::client_hello),
                argument.cast::<c_void>(),
            );
        }
    }

    /// `SSL_CTX_set_cert_verify_callback()` (`openssl/ssl.h`): verifies a
    /// session's peer by `verify` alone, in place of OpenSSL's verification
    /// of its chain: `verify` is handed the store context the handshake
    /// prepared -- the peer's own certificate
    /// ([`X509StoreContextRef::certificate`]) and the others it sent -- and
    /// answers whether the peer is accepted: `Ok`, or the verify result
    /// its refusal is. `X509_verify_cert` is never called: no chain is
    /// built, and no certificate of it is checked, but by `verify`; a
    /// session's own verification callback ([`SslRef::set_verify_callback`]),
    /// which only `X509_verify_cert` calls, is never called either. Whether
    /// the answer counts is the verify mode's to say, as with OpenSSL's
    /// own: under [`SslVerifyMode::PEER`] a refusal ends the handshake.
    ///
    /// The session `verify` serves is the store context's
    /// ([`X509StoreContext::ssl_index`](crate::x509::X509StoreContext::ssl_index)).
    /// A refusal is the session's verify result as `verify` said it, and
    /// libssl tells the peer the alert its table gives that result
    /// (`ssl_x509err2alert`), its default for a result the table does not
    /// list: [`X509VerifyResult::RPK_UNTRUSTED`] `certificate_unknown`, the
    /// default, [`X509VerifyResult::APPLICATION_VERIFICATION`]
    /// `handshake_failure`. A refusal said as
    /// [`X509VerifyResult::OK`] -- no refusal at all -- is recorded as the
    /// application's, so that a refused peer is never verified. A panic of
    /// `verify` refuses the peer as the application's, and is resumed once
    /// the handshake has returned. Should OpenSSL fail to keep `verify`
    /// (out of memory), every peer is refused as the application's.
    #[doc(alias = "SSL_CTX_set_cert_verify_callback")]
    pub fn set_cert_verify_callback<F>(&mut self, verify: F)
    where
        F: Fn(&mut X509StoreContextRef) -> Result<(), X509VerifyResult> + 'static + Sync + Send,
    {
        let argument = cert_verifier_index()
            .and_then(|index| self.set_ex_data(index, CertVerifier::new(verify)))
            .map_or(ptr::null_mut(), |verifier| {
                ptr::from_ref(verifier).cast_mut()
            });
        // SAFETY: OS-3, OS-8: the context is live and ours; the callback is
        // the `extern "C"` function of the type ssl.h declares, and its
        // argument the verifier the context's extra data keeps as long as
        // the context lives -- replaced only here, with the argument -- or
        // null, which the callback refuses. The verifier replaced was freed
        // just above, before its argument is replaced here: no handshake
        // can ask it between, as no session is made from a builder, which
        // this call borrows mutably.
        unsafe {
            ffi::SSL_CTX_set_cert_verify_callback(
                self.as_ptr(),
                Some(callbacks::verify_certificates),
                argument.cast::<c_void>(),
            );
        }
    }

    /// Puts `data` in the slot `index` of the context's extra data, which
    /// keeps it until it is replaced or the context is freed: the value as
    /// kept, borrowed with the builder.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it cannot keep the value (out of memory); the value
    /// is then dropped.
    fn set_ex_data<T>(&mut self, index: Index<SslContext, T>, data: T) -> Result<&T, ErrorStack> {
        let data = Box::into_raw(Box::new(data));
        // SAFETY: OS-3: the context is live and borrowed mutably; the slot is
        // null or the `Box<T>` of this index's `T`, taken back below.
        let existing = unsafe { ffi::SSL_CTX_get_ex_data(self.as_ptr(), index.as_raw()) };
        // SAFETY: OS-3, OS-5: the context is live; on success the slot owns
        // the box, which `free_slot` frees with the context.
        let set = unsafe { ffi::SSL_CTX_set_ex_data(self.as_ptr(), index.as_raw(), data.cast()) };
        match cvt(set) {
            Ok(_) => {
                if !existing.is_null() {
                    // SAFETY: OS-5: the slot held this box until the line
                    // above replaced it; nothing else frees it.
                    drop(unsafe { Box::from_raw(existing.cast::<T>()) });
                }
                // SAFETY: OS-3: the box the slot now owns, live until it is
                // replaced, which takes `&mut self`.
                Ok(unsafe { &*data })
            }
            Err(stack) => {
                // SAFETY: OS-5: the slot did not take the box, which is ours.
                drop(unsafe { Box::from_raw(data) });
                Err(stack)
            }
        }
    }

    /// `SSL_CTX_set_security_level()` (`openssl/ssl.h`): the context's security
    /// level, from 0 (anything goes) to 5 (`SSL_CTX_set_security_level`): the
    /// bits of security a key, a group or a digest must give; level 0 is for a
    /// test of what a peer still speaks.
    #[doc(alias = "SSL_CTX_set_security_level")]
    pub fn set_security_level(&mut self, level: u8) {
        // SAFETY: OS-3: the context is live and ours.
        unsafe { ffi::SSL_CTX_set_security_level(self.as_ptr(), c_int::from(level)) };
    }

    /// The context, set up.
    #[must_use]
    pub(crate) fn build(self) -> SslContext {
        self.0
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::SSL_CTX;
    fn drop = ffi::SSL_CTX_free;

    /// A context of TLS sessions (`SSL_CTX`): what the sessions made from
    /// it share.
    pub struct SslContext;

    /// A borrowed [`SslContext`].
    pub struct SslContextRef;
}

impl fmt::Debug for SslContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("SslContext").finish_non_exhaustive()
    }
}

impl fmt::Debug for SslContextRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SslContextRef")
            .finish_non_exhaustive()
    }
}

impl SslContextRef {
    /// `SSL_CTX_get_cert_store()` (`openssl/ssl.h`): the certificates the
    /// context trusts (`SSL_CTX_get_cert_store`).
    #[doc(alias = "SSL_CTX_get_cert_store")]
    #[must_use]
    pub fn cert_store(&self) -> &X509StoreRef {
        // SAFETY: OS-3: the context is live; its store is only read.
        let store = unsafe { ffi::SSL_CTX_get_cert_store(self.as_ptr()) };
        // SAFETY: OS-4: `SSL_CTX_new` made the context a store, which nothing
        // of the crate's replaces, so it is never null, and it is the
        // context's, borrowed with it.
        unsafe { X509StoreRef::from_ptr(store) }
    }
}

/// A cipher of TLS (`SSL_CIPHER`), in libssl's table, borrowed.
pub struct SslCipherRef(Opaque);

impl ForeignTypeRef for SslCipherRef {
    type CType = ffi::SSL_CIPHER;
}

impl SslCipherRef {
    /// `SSL_CIPHER_get_name()` (`openssl/ssl.h`): the cipher's name, as OpenSSL
    /// writes it (`TLS_AES_256_GCM_SHA384`, `ECDHE-RSA-AES128-GCM-SHA256`).
    #[doc(alias = "SSL_CIPHER_get_name")]
    #[must_use]
    pub fn name(&self) -> &'static str {
        // SAFETY: OS-3: the cipher is an entry of libssl's static table.
        let name = unsafe { ffi::SSL_CIPHER_get_name(self.as_ptr()) };
        // SAFETY: OS-7: the name is a C string of that static table.
        unsafe { constant_text(name) }
    }
}

impl fmt::Debug for SslCipherRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::SSL;
    fn drop = ffi::SSL_free;

    /// A TLS session (`SSL`): one connection's state, made from a context
    /// whose settings it starts with.
    pub struct Ssl;

    /// A borrowed [`Ssl`].
    pub struct SslRef;
}

impl fmt::Debug for Ssl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, formatter)
    }
}

impl Ssl {
    /// `SSL_new()` (`openssl/ssl.h`): a session of `context`'s settings
    /// (`SSL_new`); the session holds a reference to the context of its own.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses to make the session.
    #[doc(alias = "SSL_new")]
    pub fn new(context: &SslContextRef) -> Result<Ssl, ErrorStack> {
        // SAFETY: OS-3: the context is live for the call, and `SSL_new` takes
        // a reference to it of its own.
        let ssl = cvt_p(unsafe { ffi::SSL_new(context.as_ptr()) })?;
        // SAFETY: OS-4: not null, and `SSL_new` hands its one reference over.
        Ok(unsafe { Ssl::from_ptr(ssl) })
    }

    /// `CRYPTO_get_ex_new_index()` (`openssl/crypto.h`): a new slot of every
    /// session's extra data, for a `T`, whose value OpenSSL frees with its
    /// session ([`SslRef::set_ex_data`]): what a callback notes of a
    /// handshake for its caller to read after it.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it cannot make the index (out of memory).
    #[doc(alias = "CRYPTO_get_ex_new_index")]
    pub fn new_ex_index<T: Send + Sync + 'static>() -> Result<Index<Ssl, T>, ErrorStack> {
        new_index::<Ssl, T>(ffi::CRYPTO_EX_INDEX_SSL)
    }

    /// The session as a client over `stream`, its handshake made.
    ///
    /// # Errors
    ///
    /// [`Unfinished`], where the stream's BIO could not be made or the
    /// handshake did not finish.
    pub(crate) fn connect<S>(self, stream: S) -> Result<SslStream<S>, Unfinished<S>>
    where
        S: Read + Write,
    {
        SslStream::new(self, stream)?.handshake(SslStream::connect)
    }

    /// `SSL_set_bio()`, `SSL_accept()` and `SSL_get_error()` (`openssl/ssl.h`):
    /// the session as a server over `stream`, its handshake made.
    ///
    /// # Errors
    ///
    /// [`Unfinished`], where the stream's BIO could not be made or the
    /// handshake did not finish.
    #[doc(alias = "SSL_set_bio")]
    #[doc(alias = "SSL_accept")]
    #[doc(alias = "SSL_get_error")]
    pub fn accept<S>(self, stream: S) -> Result<SslStream<S>, Unfinished<S>>
    where
        S: Read + Write,
    {
        SslStream::new(self, stream)?.handshake(SslStream::accept)
    }
}

impl fmt::Debug for SslRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ssl")
            .field("state", &self.state_string_long())
            .field("verify_result", &self.verify_result())
            .finish()
    }
}

impl SslRef {
    /// The panic the session's verification, its choice of a protocol or
    /// its reading of a client's hello raised during the call into OpenSSL
    /// that has just returned, taken: for a caller that drives the
    /// handshake itself (`quic::QuicTls`, whose own callbacks keep theirs
    /// in its exchange's slot) to resume, as a stream's handshake does.
    pub(crate) fn take_callback_panic(&self) -> Option<Box<dyn std::any::Any + Send>> {
        callbacks::take_panic(self)
    }

    /// `SSL_get_all_async_fds()` (`openssl/ssl.h`): the descriptors the
    /// session's paused asynchronous job waits for, one of which is readable
    /// when the step that answered [`Error::WantAsync`] is to be made again;
    /// borrowed while the session is, as the job holds them open until it
    /// is resumed.
    #[doc(alias = "SSL_get_all_async_fds")]
    #[must_use]
    pub fn asynchronous_descriptors(&self) -> Vec<std::os::fd::BorrowedFd<'_>> {
        let (session, none, mut count) = (self.as_ptr(), ptr::null_mut(), 0);
        // SAFETY: OS-3: the session is live. OS-6: no buffer: OpenSSL writes
        // the count alone.
        let counted = unsafe { ffi::SSL_get_all_async_fds(session, none, &raw mut count) };
        if counted != 1 || count == 0 {
            return Vec::new();
        }
        let mut descriptors = vec![0; count];
        let buffer = descriptors.as_mut_ptr();
        // SAFETY: OS-6: a buffer of the `count` descriptors OpenSSL said it
        // has, which it writes no more of.
        let written = unsafe { ffi::SSL_get_all_async_fds(session, buffer, &raw mut count) };
        // A session answers its descriptors twice alike; one that did not is
        // taken as waiting for none.
        descriptors.truncate(if written == 1 { count } else { 0 });
        descriptors
            .into_iter()
            // SAFETY: OS-14: a descriptor a paused job waits for is held
            // open by the job (`forwarding::Job::pause_until_readable`'s caller
            // keeps it on the job's stack until the job is resumed), and the
            // job is resumed only through the session borrowed mutably,
            // never while this borrow lives.
            .map(|descriptor| unsafe { std::os::fd::BorrowedFd::borrow_raw(descriptor) })
            .collect()
    }

    /// The session's BIO, which `SslStream::new` set.
    fn get_raw_rbio(&self) -> *mut ffi::BIO {
        // SAFETY: OS-3: the session is live; the BIO is only read.
        unsafe { ffi::SSL_get_rbio(self.as_ptr()) }
    }

    /// `SSL_set_verify()` and `SSL_set_ex_data()` (`openssl/ssl.h`): verifies
    /// the peer's certificates by `verify` as well as OpenSSL's checks, in the
    /// way `mode` says (`SSL_set_verify`): `verify` is told, for each
    /// certificate of the chain, whether OpenSSL's checks passed, and answers
    /// whether it is accepted.
    ///
    /// The session keeps `verify` as long as it lives. Should OpenSSL fail
    /// to keep it (out of memory), every certificate is refused: a
    /// verification asked for and not made is a refusal, never a pass. A
    /// panic of `verify` refuses the certificate, and is resumed once the
    /// handshake has returned.
    #[doc(alias = "SSL_set_verify")]
    #[doc(alias = "SSL_set_ex_data")]
    pub fn set_verify_callback<F>(&mut self, mode: SslVerifyMode, verify: F)
    where
        F: Fn(bool, &mut X509StoreContextRef) -> bool + 'static + Sync + Send,
    {
        let callback: VerifyCallback = Arc::new(Verifier::new(verify));
        // Not kept, the callback below finds none and refuses.
        let _kept = verify_callback_index().and_then(|index| self.set_ex_data(index, callback));
        // SAFETY: OS-3, OS-8: the session is live and ours; the callback is
        // the `extern "C"` function of the type ssl.h declares, and the
        // closure it calls is kept in the session's extra data.
        unsafe { ffi::SSL_set_verify(self.as_ptr(), mode.bits(), Some(callbacks::verify)) };
    }

    /// `SSL_client_hello_get0_ext()` (`openssl/ssl.h`): the host name a
    /// client's hello asks for, by its `server_name` extension (RFC 6066
    /// section 3), read while the server reads the hello
    /// ([`SslContextBuilder::set_client_hello_callback`]): none at any other
    /// time, where the hello names none, and where its list is malformed or
    /// the name is not ASCII.
    #[doc(alias = "SSL_client_hello_get0_ext")]
    #[must_use]
    pub fn client_hello_server_name(&self) -> Option<&str> {
        let mut extension = ptr::null();
        let mut length = 0;
        // SAFETY: OS-3, OS-6: the session is live; the two places are ours
        // for OpenSSL to write; outside a client hello callback it writes
        // neither and answers 0.
        let found = unsafe {
            ffi::SSL_client_hello_get0_ext(
                self.as_ptr(),
                ffi::TLSEXT_TYPE_server_name.unsigned_abs(),
                &raw mut extension,
                &raw mut length,
            )
        };
        if found != 1 || extension.is_null() {
            return None;
        }
        // SAFETY: OS-4, OS-6: not null, the extension's body of that length,
        // which the session holds until it has read the hello -- borrowed
        // with the session, which the callback holds for its call.
        let extension = unsafe { util::from_raw_parts(extension, length) };
        callbacks::server_name(extension)
    }

    /// `SSL_set1_groups_list()` (`openssl/ssl.h`): the groups of a key
    /// exchange the session agrees, their names joined by `:` in the order
    /// of preference: a server's, set as it reads a client's hello, for that
    /// client alone.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where a name is no group it has; and
    /// [`Refusal::InteriorNul`] where the list holds a NUL.
    #[doc(alias = "SSL_set1_groups_list")]
    pub fn set_groups_list(&mut self, groups: &str) -> Result<(), ErrorStack> {
        let list = c_string(groups)?;
        // SAFETY: OS-3, OS-7: the session is live, the list a C string
        // through the call, which OpenSSL copies.
        cvt(unsafe { ffi::SSL_set1_groups_list(self.as_ptr(), list.as_ptr()) }).map(drop)
    }

    /// `SSL_get_current_cipher()` (`openssl/ssl.h`): the cipher of the session,
    /// once it has one (`SSL_get_current_cipher`).
    #[doc(alias = "SSL_get_current_cipher")]
    #[must_use]
    pub fn current_cipher(&self) -> Option<&SslCipherRef> {
        // SAFETY: OS-3: the session is live; its cipher is only read.
        let cipher = unsafe { ffi::SSL_get_current_cipher(self.as_ptr()) };
        // SAFETY: OS-4: the cipher, null before a handshake, is an entry of
        // libssl's static table.
        unsafe { SslCipherRef::from_const_ptr_opt(cipher) }
    }

    /// The state of the session's handshake, in words
    /// (`SSL_state_string_long`).
    pub(crate) fn state_string_long(&self) -> &'static str {
        // SAFETY: OS-3: the session is live; its state is only read.
        let text = unsafe { ffi::SSL_state_string_long(self.as_ptr()) };
        // SAFETY: OS-7: the text is a C string constant of libssl's.
        unsafe { constant_text(text) }
    }

    /// The name the session asks the server for (Server Name Indication,
    /// `SSL_set_tlsext_host_name`); of no effect on a server's session.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it refuses the name; and where it holds a NUL.
    pub(crate) fn set_hostname(&mut self, hostname: &str) -> Result<(), ErrorStack> {
        let name = c_string(hostname)?;
        // SAFETY: OS-3, OS-7: the session is live, the name a C string
        // through the call, which OpenSSL copies.
        succeeded(unsafe { ffi::SSL_set_tlsext_host_name(self.as_ptr(), name.as_ptr().cast_mut()) })
    }

    /// `SSL_get1_peer_certificate()` (`openssl/ssl.h`): the peer's certificate,
    /// once the handshake has it (`SSL_get1_peer_certificate`).
    #[doc(alias = "SSL_get1_peer_certificate")]
    #[must_use]
    pub fn peer_certificate(&self) -> Option<X509> {
        // SAFETY: OS-3: the session is live.
        let certificate = unsafe { ffi::SSL_get1_peer_certificate(self.as_ptr()) };
        // SAFETY: OS-4: the certificate, null where there is none, comes
        // with a reference of the caller's, which the owner takes.
        unsafe { X509::from_ptr_opt(certificate) }
    }

    /// `SSL_get_peer_cert_chain()` (`openssl/ssl.h`): the chain of certificates
    /// the peer presented (`SSL_get_peer_cert_chain`): on a client, the
    /// server's certificate and those after it; on a server, the client's after
    /// its own.
    #[doc(alias = "SSL_get_peer_cert_chain")]
    #[must_use]
    pub fn peer_cert_chain(&self) -> Option<&StackRef<X509>> {
        // SAFETY: OS-3: the session is live; its chain is only read.
        let chain = unsafe { ffi::SSL_get_peer_cert_chain(self.as_ptr()) };
        // SAFETY: OS-4: the chain, null where there is none, is the
        // session's, borrowed with it.
        unsafe { StackRef::from_const_ptr_opt(chain) }
    }

    /// `SSL_get_version()` (`openssl/ssl.h`): the version of TLS the session
    /// speaks, by name (`TLSv1.3`; `SSL_get_version`).
    #[doc(alias = "SSL_get_version")]
    #[must_use]
    pub fn version_str(&self) -> &'static str {
        // SAFETY: OS-3: the session is live; its version is only read.
        let name = unsafe { ffi::SSL_get_version(self.as_ptr()) };
        // SAFETY: OS-7: the name is a C string constant of libssl's.
        unsafe { constant_text(name) }
    }

    /// `SSL_get_session()` and `SSL_get0_group_name()` (`openssl/ssl.h`): the
    /// group the session's key was agreed in, by OpenSSL's name for it
    /// (`X25519MLKEM768`; `SSL_get0_group_name`): TLS 1.3's key share, or the
    /// curve of TLS 1.2's ephemeral exchange. None before a handshake began,
    /// where the key was agreed in no group, and where OpenSSL has no name for
    /// the group.
    #[doc(alias = "SSL_get_session")]
    #[doc(alias = "SSL_get0_group_name")]
    #[must_use]
    pub fn group_name(&self) -> Option<&str> {
        // SAFETY: OS-3: the session is live; its `SSL_SESSION` is only asked
        // whether it is there.
        let begun = !unsafe { ffi::SSL_get_session(self.as_ptr()) }.is_null();
        // `SSL_get0_group_name` reads the session's `SSL_SESSION` without
        // asking whether there is one: before the handshake began there is
        // none, and no group.
        if !begun {
            return None;
        }
        // SAFETY: OS-3, OS-4: the session is live and has its
        // `SSL_SESSION`; the name, null where there is none, is a string of
        // the table of groups of the session's context, which the session
        // holds a reference to: borrowed with the session.
        let name = unsafe { ffi::SSL_get0_group_name(self.as_ptr()) };
        if name.is_null() {
            return None;
        }
        // SAFETY: OS-7: a NUL-terminated string, live for the borrow as
        // above; OpenSSL's names are ASCII.
        unsafe { CStr::from_ptr(name) }.to_str().ok()
    }

    /// `SSL_session_reused()` (`openssl/ssl.h`): whether the handshake resumed
    /// a session rather than agreeing a key anew (`SSL_session_reused`).
    #[doc(alias = "SSL_session_reused")]
    #[must_use]
    pub fn session_reused(&self) -> bool {
        // SAFETY: OS-3: the session is live; the flag is only read.
        unsafe { ffi::SSL_session_reused(self.as_ptr()) != 0 }
    }

    /// `SSL_has_pending()` (`openssl/ssl.h`): whether the session holds bytes
    /// its peer sent that no read has handed over -- decrypted, or a whole
    /// record or a part of one read ahead and not processed yet
    /// (`SSL_has_pending`). A part answers nothing until the rest is read.
    #[doc(alias = "SSL_has_pending")]
    #[must_use]
    pub fn has_pending(&self) -> bool {
        // SAFETY: OS-3: the session is live; the count is only read.
        unsafe { ffi::SSL_has_pending(self.as_ptr()) != 0 }
    }

    /// `SSL_set_alpn_protos()` (`openssl/ssl.h`): the protocols a client offers
    /// by ALPN on this connection, in the wire's form (`SSL_set_alpn_protos`),
    /// in place of its context's.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where the list is not of that form.
    #[doc(alias = "SSL_set_alpn_protos")]
    pub fn set_alpn_protos(&mut self, protocols: &[u8]) -> Result<(), ErrorStack> {
        // A list longer than a `c_uint` counts is handed as its first part,
        // which OpenSSL refuses as cut short.
        let length = c_uint::try_from(protocols.len()).unwrap_or(c_uint::MAX);
        // SAFETY: OS-3, OS-6: the connection is live and borrowed mutably;
        // the list is a slice of at least that length, which OpenSSL copies.
        let answer = unsafe { ffi::SSL_set_alpn_protos(self.as_ptr(), protocols.as_ptr(), length) };
        // The call answers 0 for success, unlike OpenSSL's others.
        if answer == 0 {
            Ok(())
        } else {
            Err(ErrorStack::get())
        }
    }

    /// `SSL_get0_param()` (`openssl/ssl.h`): the session's parameters of
    /// verification (`SSL_get0_param`): its name, its address and the moment
    /// its peer's certificates are verified at.
    #[doc(alias = "SSL_get0_param")]
    pub fn param_mut(&mut self) -> &mut X509VerifyParamRef {
        // SAFETY: OS-3: the session is live and borrowed mutably.
        let param = unsafe { ffi::SSL_get0_param(self.as_ptr()) };
        // SAFETY: OS-4: the parameters, made with the session, are never
        // null and are borrowed with it, mutably as the session is.
        unsafe { X509VerifyParamRef::from_ptr_mut(param) }
    }

    /// `SSL_get0_alpn_selected()` (`openssl/ssl.h`): the protocol the handshake
    /// agreed by ALPN (RFC 7301), where it agreed one
    /// (`SSL_get0_alpn_selected`).
    #[doc(alias = "SSL_get0_alpn_selected")]
    #[must_use]
    pub fn selected_alpn_protocol(&self) -> Option<&[u8]> {
        let mut data = ptr::null();
        let mut length: c_uint = 0;
        // SAFETY: OS-3, OS-6: the session is live; the two places are ours
        // for OpenSSL to write, the protocol's bytes and their count, which
        // the session keeps as long as it lives.
        unsafe { ffi::SSL_get0_alpn_selected(self.as_ptr(), &raw mut data, &raw mut length) };
        if data.is_null() {
            return None;
        }
        // SAFETY: OS-4, OS-6: not null, the session's own bytes of that
        // count, borrowed with the session.
        Some(unsafe { util::from_raw_parts(data, usize::try_from(length).unwrap_or(0)) })
    }

    /// `SSL_export_keying_material()` (`openssl/tls1.h`): fills `out` with keys
    /// from the connection's exporter, under `label` and, where one is given,
    /// `context` (`SSL_export_keying_material`; RFC 9846 section 7.5,
    /// RFC 5705): the same bytes at both ends of the connection and nowhere
    /// else.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it exports none: the handshake is not complete.
    #[doc(alias = "SSL_export_keying_material")]
    pub fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &str,
        context: Option<&[u8]>,
    ) -> Result<(), ErrorStack> {
        let (context, context_length, use_context) = context
            .map_or((ptr::null(), 0, 0), |context| {
                (context.as_ptr(), context.len(), 1)
            });
        // SAFETY: OS-3, OS-6: the session is live; `out` is written to its
        // length; the label and the context are read to theirs -- the call
        // takes the label's length and needs no NUL -- and a null context
        // of no length is what "none" is.
        cvt(unsafe {
            ffi::SSL_export_keying_material(
                self.as_ptr(),
                out.as_mut_ptr(),
                out.len(),
                label.as_ptr().cast::<c_char>(),
                label.len(),
                context,
                context_length,
                use_context,
            )
        })
        .map(drop)
    }

    /// `SSL_get_verify_result()` (`openssl/ssl.h`): the verdict of the
    /// verification of the peer's certificate (`SSL_get_verify_result`).
    #[doc(alias = "SSL_get_verify_result")]
    #[must_use]
    pub fn verify_result(&self) -> X509VerifyResult {
        // SAFETY: OS-3: the session is live; the verdict is only read.
        let verdict = unsafe { ffi::SSL_get_verify_result(self.as_ptr()) };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a verdict is one of x509_vfy.h's X509_V_* numbers, all below 100"
        )]
        let verdict = verdict as c_int;
        X509VerifyResult::from_raw(verdict)
    }

    /// `SSL_get_ex_data()` (`openssl/ssl.h`): the value of the slot `index`
    /// of the session's extra data, if one was put there.
    #[doc(alias = "SSL_get_ex_data")]
    #[must_use]
    pub fn ex_data<T>(&self, index: Index<Ssl, T>) -> Option<&T> {
        // SAFETY: OS-3: the session is live; the slot is only read.
        let slot = unsafe { ffi::SSL_get_ex_data(self.as_ptr(), index.as_raw()) }.cast::<T>();
        // SAFETY: OS-3: the slot is null or the `Box<T>` `set_ex_data` put
        // there for this index's `T`, borrowed with the session.
        unsafe { slot.as_ref() }
    }

    /// `SSL_set_ex_data()` (`openssl/ssl.h`): puts `data` in the slot `index`
    /// of the session's extra data, which keeps it until it is replaced or
    /// the session is freed.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it cannot keep the value (out of memory, or an
    /// index no slot has); the value is then dropped.
    #[doc(alias = "SSL_set_ex_data")]
    pub fn set_ex_data<T>(&mut self, index: Index<Ssl, T>, data: T) -> Result<(), ErrorStack> {
        // SAFETY: OS-3: the session is live and borrowed mutably; the slot is
        // only read.
        let held = unsafe { ffi::SSL_get_ex_data(self.as_ptr(), index.as_raw()) }.cast::<T>();
        // SAFETY: OS-3: the slot is null or the `Box<T>` of this index's `T`,
        // borrowed mutably with the session and replaced in place.
        let existing = unsafe { held.as_mut() };
        if let Some(existing) = existing {
            *existing = data;
            return Ok(());
        }
        let data = Box::into_raw(Box::new(data));
        let slot = data.cast::<c_void>();
        // SAFETY: OS-3, OS-5: the session is live; on success the slot owns
        // the box, which `free_slot` frees with the session; on failure it
        // is taken back and dropped here, once.
        let set = unsafe { ffi::SSL_set_ex_data(self.as_ptr(), index.as_raw(), slot) };
        cvt(set).map(drop).inspect_err(|_| {
            // SAFETY: OS-5: the slot did not take the box, which is ours.
            drop(unsafe { Box::from_raw(data) });
        })
    }
}

atomos_error::error! {
    /// A session whose handshake did not finish, kept with the error that
    /// stopped it.
    #[derive(Debug)]
    pub struct MidHandshakeSslStream<S> {
        /// The session over its stream.
        stream: SslStream<S>,
        /// What stopped the handshake.
        #[source]
        error: Error,
    }
}

impl<S> fmt::Display for MidHandshakeSslStream<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { stream, .. } = self;
        write!(
            formatter,
            "the TLS handshake stopped in the state \"{}\"{}",
            stream.ssl().state_string_long(),
            error::verdict(stream.ssl())
        )
    }
}

impl<S> MidHandshakeSslStream<S> {
    /// The session.
    #[must_use]
    pub fn ssl(&self) -> &SslRef {
        self.stream.ssl()
    }

    /// What stopped the handshake.
    #[must_use]
    pub fn error(&self) -> &Error {
        &self.error
    }

    /// What stopped the handshake, the session given up.
    #[must_use]
    pub fn into_error(self) -> Error {
        self.error
    }
}

/// A TLS session over a stream: read and written as the stream was, the
/// protocol in between.
pub struct SslStream<S> {
    /// The session, which owns the BIO, and the stream in it. Declared
    /// first, so dropped first: the BIO refers to `method` until it is
    /// freed with the session.
    ssl: Ssl,
    /// The BIO's method.
    #[expect(
        dead_code,
        reason = "held for its drop alone: the BIO refers to it until the session frees the BIO"
    )]
    method: bio::BioMethod,
    /// The stream's type, which the BIO holds.
    stream: PhantomData<S>,
    /// The thread the session's last step ran on: the one its paused
    /// asynchronous job is resumed on alone (OS-13).
    thread: std::thread::ThreadId,
}

impl<S> fmt::Debug for SslStream<S>
where
    S: fmt::Debug,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SslStream")
            .field("stream", self.get_ref())
            .field("ssl", self.ssl())
            .finish_non_exhaustive()
    }
}

impl<S: Read + Write> SslStream<S> {
    /// `BIO_meth_new()`, `BIO_new()` (`openssl/bio.h`) and `SSL_set_bio()`
    /// (`openssl/ssl.h`): `ssl` over `stream`, no handshake made yet: a BIO of
    /// the stream set as the session's to read and write (`SSL_set_bio`). The
    /// handshake is then made a step at a time over a stream that does not wait
    /// ([`SslStream::accept`], [`SslStream::connect`]), as rust-openssl lets a
    /// caller make it.
    ///
    /// # Errors
    ///
    /// OpenSSL's, where it cannot make the BIO.
    #[doc(alias = "BIO_meth_new")]
    #[doc(alias = "BIO_new")]
    #[doc(alias = "SSL_set_bio")]
    pub fn new(ssl: Ssl, stream: S) -> Result<Self, ErrorStack> {
        let (bio, method) = bio::new(stream)?;
        // SAFETY: OS-3, OS-5: the session and the BIO are live; the session
        // takes the BIO's one reference, once for both directions as they
        // are the same BIO, and frees it with itself, before `method`.
        unsafe { ffi::SSL_set_bio(ssl.as_ptr(), bio, bio) };
        Ok(SslStream {
            ssl,
            method,
            stream: PhantomData,
            thread: std::thread::current().id(),
        })
    }

    /// The stream after `step` of the handshake, or the handshake
    /// unfinished: waiting where its stream would have blocked, failed
    /// otherwise. A panic of the verification callback, which refused the
    /// certificate it was called for, is resumed here.
    fn handshake(
        mut self,
        step: impl FnOnce(&mut Self) -> Result<(), Error>,
    ) -> Result<Self, Unfinished<S>> {
        let outcome = step(&mut self);
        if let Some(panic) = callbacks::take_panic(&self.ssl) {
            resume_unwind(panic);
        }
        match outcome {
            Ok(()) => Ok(self),
            Err(error) if error.would_block() => {
                Err(Unfinished::WouldBlock(MidHandshakeSslStream {
                    stream: self,
                    error,
                }))
            }
            Err(error) => Err(Unfinished::Failure(MidHandshakeSslStream {
                stream: self,
                error,
            })),
        }
    }

    /// `SSL_connect()` and `SSL_get_error()` (`openssl/ssl.h`): the client's
    /// handshake (`SSL_connect`), as far as the stream lets it go: done, or
    /// [`Error::WantRead`] or [`Error::WantWrite`] where a stream that does not
    /// wait would have waited, and the call is made again once it is ready
    /// (`SSL_connect(3)`). A panic of the verification callback, which refused
    /// the certificate it was called for, is resumed here.
    ///
    /// # Errors
    ///
    /// [`Error`]: the handshake waits for its stream, or failed.
    #[doc(alias = "SSL_connect")]
    #[doc(alias = "SSL_get_error")]
    pub fn connect(&mut self) -> Result<(), Error> {
        self.on_its_thread()?;
        emptied_queue();
        // SAFETY: OS-3: the session is live and has its BIO.
        let answer = unsafe { ffi::SSL_connect(self.ssl.as_ptr()) };
        self.stepped(answer)
    }

    /// `SSL_accept()` and `SSL_get_error()` (`openssl/ssl.h`): the server's
    /// handshake (`SSL_accept`), as far as the stream lets it go, as
    /// [`SslStream::connect`] makes a client's.
    ///
    /// # Errors
    ///
    /// [`Error`]: the handshake waits for its stream, or failed.
    #[doc(alias = "SSL_accept")]
    #[doc(alias = "SSL_get_error")]
    pub fn accept(&mut self) -> Result<(), Error> {
        self.on_its_thread()?;
        emptied_queue();
        // SAFETY: OS-3: the session is live and has its BIO.
        let answer = unsafe { ffi::SSL_accept(self.ssl.as_ptr()) };
        self.stepped(answer)
    }

    /// `SSL_read_ex()` and `SSL_get_error()` (`openssl/ssl.h`): reads the
    /// session's data into `bytes`, answering how many came (`SSL_read_ex`):
    /// over a stream that does not wait, [`Error::WantRead`] -- or
    /// [`Error::WantWrite`] -- where it would have waited, [`Error::Closed`] at
    /// the peer's close.
    ///
    /// # Errors
    ///
    /// [`Error`], as `SSL_get_error(3)` says the call ended.
    #[doc(alias = "SSL_read_ex")]
    #[doc(alias = "SSL_get_error")]
    pub fn ssl_read(&mut self, bytes: &mut [u8]) -> Result<usize, Error> {
        if bytes.is_empty() {
            return Ok(0);
        }
        self.handshake_first()?;
        let mut read = 0;
        emptied_queue();
        // SAFETY: OS-3, OS-6: the session is live; `bytes` is writable for
        // its length, which OpenSSL is given, and `read` is at most it.
        let answer = unsafe {
            ffi::SSL_read_ex(
                self.ssl.as_ptr(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                &raw mut read,
            )
        };
        if answer > 0 {
            Ok(read)
        } else {
            Err(self.make_error(answer))
        }
    }

    /// `SSL_write_ex()` and `SSL_get_error()` (`openssl/ssl.h`): writes `bytes`
    /// as the session's data, answering how many went (`SSL_write_ex`): over a
    /// stream that does not wait, [`Error::WantWrite`] -- or
    /// [`Error::WantRead`] -- where it would have waited, and the same bytes
    /// are offered again once it is ready.
    ///
    /// # Errors
    ///
    /// [`Error`], as `SSL_get_error(3)` says the call ended.
    #[doc(alias = "SSL_write_ex")]
    #[doc(alias = "SSL_get_error")]
    pub fn ssl_write(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        if bytes.is_empty() {
            return Ok(0);
        }
        self.handshake_first()?;
        let mut written = 0;
        emptied_queue();
        // SAFETY: OS-3, OS-6: the session is live; `bytes` is readable for
        // its length, which OpenSSL is given.
        let answer = unsafe {
            ffi::SSL_write_ex(
                self.ssl.as_ptr(),
                bytes.as_ptr().cast(),
                bytes.len(),
                &raw mut written,
            )
        };
        if answer > 0 {
            Ok(written)
        } else {
            Err(self.make_error(answer))
        }
    }

    /// `SSL_shutdown()` and `SSL_get_error()` (`openssl/ssl.h`): shuts the
    /// session down (`SSL_shutdown`): the first call sends the peer the close
    /// (`close_notify`) and answers [`ShutdownResult::Sent`]; one after the
    /// peer's close has come answers [`ShutdownResult::Received`].
    ///
    /// # Errors
    ///
    /// [`Error`], where the close cannot be sent, or the handshake has not
    /// finished.
    #[doc(alias = "SSL_shutdown")]
    #[doc(alias = "SSL_get_error")]
    pub fn shutdown(&mut self) -> Result<ShutdownResult, Error> {
        self.on_its_thread()?;
        emptied_queue();
        // SAFETY: OS-3: the session is live and has its BIO.
        match unsafe { ffi::SSL_shutdown(self.ssl.as_ptr()) } {
            0 => Ok(ShutdownResult::Sent),
            1 => Ok(ShutdownResult::Received),
            answer => Err(self.make_error(answer)),
        }
    }
}

impl<S> SslStream<S> {
    /// `SSL_is_init_finished()` and `SSL_do_handshake()` (`openssl/ssl.h`):
    /// the handshake made first where it is not done, so that a read or a
    /// write never starts or resumes an asynchronous job, which would keep
    /// its buffer while the job is paused (`ssl/ssl_lib.c`,
    /// `ssl_start_async_job` keeps a paused job's arguments).
    #[doc(alias = "SSL_is_init_finished")]
    #[doc(alias = "SSL_do_handshake")]
    fn handshake_first(&mut self) -> Result<(), Error> {
        self.on_its_thread()?;
        // SAFETY: OS-3: the session is live; its state is only read.
        if unsafe { ffi::SSL_is_init_finished(self.ssl.as_ptr()) } == 1 {
            return Ok(());
        }
        emptied_queue();
        // SAFETY: OS-3: the session is live and has its BIO.
        let answer = unsafe { ffi::SSL_do_handshake(self.ssl.as_ptr()) };
        self.stepped(answer)
    }

    /// The outcome of a step of the handshake that answered `answer`: a
    /// panic of a callback resumed -- the verification's, which refused the
    /// certificate it was called for, or a forwarded key's provider's --
    /// and a session whose handshake is done taken out of asynchronous
    /// mode (`SSL_clear_mode`), so that its reads and writes run as any
    /// session's, never in a job.
    #[doc(alias = "SSL_clear_mode")]
    fn stepped(&mut self, answer: c_int) -> Result<(), Error> {
        crate::raw::forwarding::resume();
        if let Some(panic) = callbacks::take_panic(&self.ssl) {
            resume_unwind(panic);
        }
        if answer <= 0 {
            return Err(self.make_error(answer));
        }
        let (session, mode) = (self.ssl.as_ptr(), SslMode::ASYNC.bits());
        // SAFETY: OS-3: the session is live; the control takes no pointer.
        unsafe { ffi::SSL_ctrl(session, ffi::SSL_CTRL_CLEAR_MODE, mode, ptr::null_mut()) };
        Ok(())
    }

    /// `SSL_waiting_for_async()` (`openssl/ssl.h`): the step refused where
    /// the session's asynchronous job is paused on another thread than this
    /// one -- OpenSSL's job keeps the thread it started on, and would end on
    /// that thread's stack (`crypto/async/async.c`, `async_start_func`;
    /// OS-13) -- else this thread noted as the one its next job runs on.
    #[doc(alias = "SSL_waiting_for_async")]
    fn on_its_thread(&mut self) -> Result<(), Error> {
        let here = std::thread::current().id();
        // SAFETY: OS-3: the session is live; its state is only read.
        let waiting = unsafe { ffi::SSL_waiting_for_async(self.ssl.as_ptr()) } == 1;
        if waiting && here != self.thread {
            return Err(Error::Moved);
        }
        self.thread = here;
        Ok(())
    }

    /// `SSL_waiting_for_async()` and `SSL_do_handshake()` (`openssl/ssl.h`):
    /// the session's paused asynchronous job ended, where one waits for a
    /// forwarded key's holder: resumed told that it is given up
    /// ([`crate::forwarding::abandoning`]), so that it fails at once and no
    /// job is left paused when the session is let go. What it fails with
    /// is let go with it. On another thread than the job's, the job is left
    /// paused, with what it holds: it cannot be resumed there.
    fn abandon_job(&mut self) {
        // SAFETY: OS-3: the session is live; its state is only read.
        let waiting = unsafe { ffi::SSL_waiting_for_async(self.ssl.as_ptr()) } == 1;
        if !waiting || self.on_its_thread().is_err() {
            return;
        }
        emptied_queue();
        // The job ends failing, as it is told; that failure is the session's
        // last, let go with it.
        // SAFETY: OS-3: the session is live and has its BIO.
        let _ended: c_int = crate::raw::forwarding::abandoning(|| unsafe {
            ffi::SSL_do_handshake(self.ssl.as_ptr())
        });
        drop(ErrorStack::get());
        let bio = self.ssl.get_raw_rbio();
        // SAFETY: OS-3: the BIO is the live one `new` made for this `S`.
        drop(unsafe { bio::take_panic::<S>(bio) });
        // SAFETY: OS-3: as above.
        drop(unsafe { bio::take_error::<S>(bio) });
        drop(callbacks::take_panic(&self.ssl));
        if !std::thread::panicking() {
            crate::raw::forwarding::resume();
        }
    }

    /// The error of a call that answered `answer`: a panic of the stream
    /// resumed, else OpenSSL's outcome (`SSL_get_error`, read first, while
    /// the queue is the call's) with the stream's error the BIO kept.
    fn make_error(&mut self, answer: c_int) -> Error {
        crate::raw::forwarding::resume();
        let bio = self.ssl.get_raw_rbio();
        // SAFETY: OS-3: the BIO is the live one `new` made for this `S`.
        if let Some(panic) = unsafe { bio::take_panic::<S>(bio) } {
            resume_unwind(panic);
        }
        // SAFETY: OS-3: the session is live; the outcome is only read.
        let code = unsafe { ffi::SSL_get_error(self.ssl.as_ptr(), answer) };
        // SAFETY: OS-3: as above.
        let stream = unsafe { bio::take_error::<S>(bio) };
        // The queue is read whole whatever the outcome: an error left on it
        // would be the first `SSL_get_error` peeks after the next call, and
        // answer for that call (a write that met a reset leaves the
        // system's error behind, and a read that then meets the peer's
        // alert would be read as that failure, and as the session's end).
        error::outcome(code, stream, ErrorStack::get())
    }

    /// `SSL_get_rbio()` (`openssl/ssl.h`) and `BIO_get_data()`
    /// (`openssl/bio.h`): the stream, borrowed.
    #[doc(alias = "SSL_get_rbio")]
    #[doc(alias = "BIO_get_data")]
    #[must_use]
    pub fn get_ref(&self) -> &S {
        // SAFETY: OS-3: the BIO is the live one `new` made for this `S`, and
        // the session is borrowed shared for as long as the stream.
        unsafe { bio::stream(self.ssl.get_raw_rbio()) }
    }

    /// `SSL_get_rbio()` (`openssl/ssl.h`) and `BIO_get_data()`
    /// (`openssl/bio.h`): the stream, borrowed mutably: read from or written to
    /// past the session, it breaks the session.
    #[doc(alias = "SSL_get_rbio")]
    #[doc(alias = "BIO_get_data")]
    pub fn get_mut(&mut self) -> &mut S {
        // SAFETY: OS-3: as `get_ref`, the session borrowed mutably.
        unsafe { bio::stream_mut(self.ssl.get_raw_rbio()) }
    }

    /// The session.
    #[must_use]
    pub fn ssl(&self) -> &SslRef {
        &self.ssl
    }
}

impl<S> Drop for SslStream<S> {
    /// A job of the session's left paused is ended first, on its thread
    /// (`SslStream::abandon_job`), so that what it holds is let go.
    fn drop(&mut self) {
        self.abandon_job();
    }
}

/// Empties this thread's queue of OpenSSL's errors before a call whose
/// outcome `SSL_get_error` reads: an error an earlier call left there would
/// be taken for this one's -- a close read as a refusal, an alert as the
/// stream's end. `SSL_get_error(3)`: the queue "must be empty before the
/// TLS/SSL I/O operation is attempted".
pub(crate) fn emptied_queue() {
    drop(ErrorStack::get());
}

/// `call` repeated while OpenSSL wants to read and the stream kept no
/// error -- a message of the protocol's own was read in place of data, and
/// the call goes on, as rust-openssl's reads and writes do.
fn retried<T>(mut call: impl FnMut() -> Result<T, Error>) -> Result<T, Error> {
    loop {
        match call() {
            Err(Error::WantRead(None)) => {}
            outcome => return outcome,
        }
    }
}

impl<S: Read + Write> Read for SslStream<S> {
    /// The session's data; 0 at its end, which is the peer's close
    /// (`close_notify`) and nothing else.
    ///
    /// A stream that ends without that close is an error of the kind
    /// `UnexpectedEof` ([`Error::Truncated`]): what was read may be cut
    /// short, at any byte of a record or between two (RFC 9846 section
    /// 6.1), so it is never read as complete here. A reader that may take
    /// such an end, because the protocol above says by itself where its
    /// message ended, decides so on that error (RFC 9112 section 9.8 for
    /// HTTP).
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match retried(|| self.ssl_read(bytes)) {
            Ok(count) => Ok(count),
            Err(Error::Closed) => Ok(0),
            Err(error) => Err(error.into_io_error()),
        }
    }
}

impl<S: Read + Write> Write for SslStream<S> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        retried(|| self.ssl_write(bytes)).map_err(Error::into_io_error)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.get_mut().flush()
    }
}

/// How far a shutdown has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownResult {
    /// The close was sent to the peer.
    Sent,

    /// The peer's close has come as well.
    Received,
}

#[cfg(test)]
mod tests;
