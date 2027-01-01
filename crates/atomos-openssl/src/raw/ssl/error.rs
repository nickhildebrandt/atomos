// SPDX-License-Identifier: Apache-2.0

//! Follows `openssl`: `src/ssl/error.rs`; a stream cut before the peer's
//! `close_notify` an error of its own.
//!
//! What a TLS session met instead of its result: OpenSSL's outcome of a
//! call (`SSL_get_error`), with the cause it names -- the stream's error or
//! OpenSSL's own -- and a handshake that did not finish.

use core::ffi::c_int;
use std::io;

use crate::error::ErrorStack;
use crate::raw::sys as ffi;
use crate::ssl::SslRef;
use crate::x509::X509VerifyResult;

atomos_error::error! {
    /// What an operation on a TLS session met instead of its result.
    #[derive(Debug)]
    pub enum Error {
        /// The peer closed the session (its `close_notify`): no more data comes.
        #[error("the TLS session was closed by its peer")]
        Closed,
        /// The session waits to read from its stream, which would have
        /// blocked; the operation is repeated once the stream is readable.
        #[error("the TLS session waits to read from its stream")]
        WantRead(#[source] Option<io::Error>),
        /// The session waits to write to its stream, which would have blocked;
        /// the operation is repeated once the stream is writable.
        #[error("the TLS session waits to write to its stream")]
        WantWrite(#[source] Option<io::Error>),
        /// The session's asynchronous job waits for a forwarded key's holder
        /// (`SSL_ERROR_WANT_ASYNC`): the operation is repeated once a
        /// descriptor of `SslRef::asynchronous_descriptors` is readable.
        #[error("the TLS session waits for the holder of its key")]
        WantAsync,
        /// The session's asynchronous job is paused on another thread, the one
        /// thread it can be resumed on (OS-13): the step is made there.
        #[error("the TLS session's job is paused on another thread, the one it is resumed on")]
        Moved,
        /// The stream ended before the session did: no `close_notify` came
        /// from the peer, so what was read may be cut short -- RFC 9846 section
        /// 6.1's truncation. OpenSSL's errors say it
        /// (`SSL_R_UNEXPECTED_EOF_WHILE_READING`).
        #[error("the stream of the TLS session ended without the peer's close_notify")]
        Truncated(#[source] ErrorStack),
        /// The stream failed: by the error under it, or, without one, by
        /// taking nothing that was written.
        #[error("the stream of the TLS session failed")]
        Stream(#[source] Option<io::Error>),
        /// OpenSSL refused: the protocol or a check failed, as its errors say.
        #[error("OpenSSL refused the TLS session")]
        Refused(#[source] ErrorStack),
        /// The system failed under the session, as OpenSSL's errors say (a
        /// failure OpenSSL met itself, not through the stream).
        #[error("the system failed under the TLS session")]
        System(#[source] ErrorStack),
        /// An outcome `SSL_get_error` does not answer for the calls made here.
        #[error("OpenSSL answered the TLS session with outcome {0}, which these calls do not have")]
        Unexpected(c_int),
    }
}

impl Error {
    /// The error as the standard library's I/O traits return one: the
    /// stream's own where it is the cause, a truncation under
    /// `ErrorKind::UnexpectedEof`, else this error under `ErrorKind::Other`.
    pub(crate) fn into_io_error(self) -> io::Error {
        match self {
            Error::WantRead(Some(error))
            | Error::WantWrite(Some(error))
            | Error::Stream(Some(error)) => error,
            truncated @ Error::Truncated(_) => {
                io::Error::new(io::ErrorKind::UnexpectedEof, truncated)
            }
            other => io::Error::other(other),
        }
    }

    /// Whether the session only waits for its stream, and the operation
    /// may be repeated.
    pub(crate) fn would_block(&self) -> bool {
        matches!(self, Error::WantRead(_) | Error::WantWrite(_))
    }

    /// What the two ends of a handshake were found not to share, where
    /// OpenSSL's errors say it: the alert the peer ended it with, or what
    /// this end found missing in the peer's offer. None for every other
    /// failure.
    #[must_use]
    pub fn unshared(&self) -> Option<Unshared> {
        let (Error::Refused(stack) | Error::System(stack)) = self else {
            return None;
        };
        stack
            .errors()
            .iter()
            .filter(|error| error.library_code() == ffi::ERR_LIB_SSL)
            .find_map(|error| unshared(error.reason_code()))
    }
}

/// What the two ends of a handshake did not share ([`Error::unshared`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Unshared {
    /// The peer ended the handshake with this alert, by its number (RFC
    /// 8446 section 6): OpenSSL says a received alert by the reason
    /// `SSL_AD_REASON_OFFSET` and its number. `protocol_version` (70) where
    /// it speaks no version offered; `handshake_failure` (40) or
    /// `insufficient_security` (71) where it found no group or suite in
    /// common.
    Alert(u8),
    /// This end found none of its versions in what the peer offered or
    /// chose (`SSL_R_UNSUPPORTED_PROTOCOL`).
    Version,
    /// This end, serving, found none of its groups among those the client
    /// offered (`SSL_R_NO_SUITABLE_KEY_SHARE`).
    Group,
}

/// The [`Unshared`] OpenSSL's reason `reason`, of its library of TLS, says.
fn unshared(reason: c_int) -> Option<Unshared> {
    match reason {
        ffi::SSL_R_UNSUPPORTED_PROTOCOL => Some(Unshared::Version),
        ffi::SSL_R_NO_SUITABLE_KEY_SHARE => Some(Unshared::Group),
        alert => alert
            .checked_sub(ffi::SSL_AD_REASON_OFFSET)
            .and_then(|number| u8::try_from(number).ok())
            .map(Unshared::Alert),
    }
}

/// The error of OpenSSL's outcome `code` (`SSL_get_error`), with the
/// stream's error `stream` where the BIO kept one, and `queued`, OpenSSL's
/// queue of errors as the failed call left it -- read whole by the caller
/// whatever the outcome, and kept where it is the cause.
pub(super) fn outcome(code: c_int, stream: Option<io::Error>, queued: ErrorStack) -> Error {
    match code {
        ffi::SSL_ERROR_ZERO_RETURN => Error::Closed,
        ffi::SSL_ERROR_WANT_READ => Error::WantRead(stream),
        ffi::SSL_ERROR_WANT_WRITE => Error::WantWrite(stream),
        ffi::SSL_ERROR_WANT_ASYNC => Error::WantAsync,
        ffi::SSL_ERROR_SSL if truncation(&queued) => Error::Truncated(queued),
        ffi::SSL_ERROR_SSL => Error::Refused(queued),
        // A failure of the system: the stream's, where the BIO kept it;
        // else what OpenSSL queued for it, if anything.
        ffi::SSL_ERROR_SYSCALL if stream.is_some() => Error::Stream(stream),
        ffi::SSL_ERROR_SYSCALL if queued.errors().is_empty() => Error::Stream(None),
        ffi::SSL_ERROR_SYSCALL => Error::System(queued),
        other => Error::Unexpected(other),
    }
}

/// Whether OpenSSL's errors `queued` say the stream ended without the
/// peer's `close_notify`: the reason its record layer gives where the BIO
/// answered the end ([`super::bio`]).
fn truncation(queued: &ErrorStack) -> bool {
    queued.errors().iter().any(|error| {
        error.library_code() == ffi::ERR_LIB_SSL
            && error.reason_code() == ffi::SSL_R_UNEXPECTED_EOF_WHILE_READING
    })
}

atomos_error::error! {
    /// A handshake that did not finish.
    #[derive(Debug)]
    pub enum Unfinished<S> {
        /// The session could not be set up: OpenSSL refused to make it.
        SetupFailure(#[source] ErrorStack),
        /// The handshake failed, and the session with it.
        Failure(#[source] crate::ssl::MidHandshakeSslStream<S>),
        /// The handshake waits for its stream, which would have blocked; never
        /// returned for a blocking stream.
        WouldBlock(#[source] crate::ssl::MidHandshakeSslStream<S>),
    }
}

impl<S> std::fmt::Display for Unfinished<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SetupFailure(..) => formatter.write_str("the TLS session could not be set up"),
            Self::Failure(..) => formatter.write_str("the TLS handshake failed"),
            Self::WouldBlock(..) => formatter.write_str("the TLS handshake was interrupted"),
        }
    }
}

/// The verification's verdict on the peer's certificate where it refused
/// one, as text to follow a message: empty where it refused none.
pub(super) fn verdict(ssl: &SslRef) -> String {
    match ssl.verify_result() {
        X509VerifyResult::OK => String::new(),
        refused => format!(": {refused}"),
    }
}

impl<S> Unfinished<S> {
    /// The session the handshake left, where one was set up: what a
    /// callback of the handshake noted in it is read there.
    #[must_use]
    pub fn midway(&self) -> Option<&crate::ssl::MidHandshakeSslStream<S>> {
        match self {
            Unfinished::Failure(midway) | Unfinished::WouldBlock(midway) => Some(midway),
            Unfinished::SetupFailure(_) => None,
        }
    }
}

impl<S> From<ErrorStack> for Unfinished<S> {
    fn from(stack: ErrorStack) -> Unfinished<S> {
        Unfinished::SetupFailure(stack)
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::io;

    use super::{Error, Unshared, outcome, unshared};
    use crate::error::ErrorStack;
    use crate::raw::sys as ffi;
    use crate::x509::X509;

    /// OpenSSL's errors of a refusal: a certificate that is no DER.
    fn refusal() -> ErrorStack {
        X509::from_der(b"no certificate").expect_err("junk is refused")
    }

    /// The error queue as it is, after it was emptied: nothing.
    fn nothing() -> ErrorStack {
        drop(ErrorStack::get());
        ErrorStack::get()
    }

    fn kind(error: &Error) -> Option<io::ErrorKind> {
        error
            .source()
            .and_then(|source| source.downcast_ref::<io::Error>())
            .map(io::Error::kind)
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition, boundary. Oracle: specification.
    ///
    /// OpenSSL's `<openssl/sslerr.h>` and `<openssl/ssl.h>` -- a
    /// received alert is the reason `SSL_AD_REASON_OFFSET` and its number
    /// (`SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE` 1040, `SSL_R_TLSV1_ALERT_
    /// PROTOCOL_VERSION` 1070), an alert's number one byte (RFC 9846
    /// section 6); every other reason says nothing unshared.
    #[test]
    fn a_reason_says_what_was_unshared_by_its_number_alone() {
        assert_eq!(unshared(1040), Some(Unshared::Alert(40)));
        assert_eq!(unshared(1070), Some(Unshared::Alert(70)));
        assert_eq!(unshared(1000), Some(Unshared::Alert(0)));
        assert_eq!(unshared(1255), Some(Unshared::Alert(255)));
        assert_eq!(unshared(1256), None);
        assert_eq!(unshared(999), None);
        assert_eq!(
            unshared(ffi::SSL_R_UNSUPPORTED_PROTOCOL),
            Some(Unshared::Version)
        );
        assert_eq!(
            unshared(ffi::SSL_R_NO_SUITABLE_KEY_SHARE),
            Some(Unshared::Group)
        );
        assert_eq!(unshared(ffi::SSL_R_UNEXPECTED_EOF_WHILE_READING), None);
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_close_notify_is_the_session_closed() {
        let error = outcome(ffi::SSL_ERROR_ZERO_RETURN, None, nothing());
        assert!(matches!(error, Error::Closed));
        assert_eq!(error.to_string(), "the TLS session was closed by its peer");
        assert!(error.source().is_none());
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn a_wait_names_its_direction_and_carries_the_stream_s_error() {
        let read = outcome(
            ffi::SSL_ERROR_WANT_READ,
            Some(io::ErrorKind::WouldBlock.into()),
            nothing(),
        );
        assert_eq!(
            read.to_string(),
            "the TLS session waits to read from its stream"
        );
        assert_eq!(kind(&read), Some(io::ErrorKind::WouldBlock));
        assert!(read.would_block());
        let write = outcome(ffi::SSL_ERROR_WANT_WRITE, None, nothing());
        assert_eq!(
            write.to_string(),
            "the TLS session waits to write to its stream"
        );
        assert!(write.source().is_none());
        assert!(write.would_block());
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition, fault-injection. Oracle: specification.
    #[test]
    fn a_protocol_failure_is_openssl_s_refusal_with_its_errors() {
        let error = outcome(ffi::SSL_ERROR_SSL, None, refusal());
        assert_eq!(error.to_string(), "OpenSSL refused the TLS session");
        let stack = error
            .source()
            .and_then(|source| source.downcast_ref::<ErrorStack>())
            .expect("OpenSSL's errors are the source");
        assert!(!stack.errors().is_empty(), "OpenSSL's errors are kept");
        assert!(!error.would_block());
    }

    /// Verifies: REQ-CRYPTO-275. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_system_failure_is_the_stream_s_then_openssl_s_then_none() {
        let broken = outcome(
            ffi::SSL_ERROR_SYSCALL,
            Some(io::ErrorKind::BrokenPipe.into()),
            refusal(),
        );
        assert_eq!(broken.to_string(), "the stream of the TLS session failed");
        assert_eq!(kind(&broken), Some(io::ErrorKind::BrokenPipe));
        let queued = outcome(ffi::SSL_ERROR_SYSCALL, None, refusal());
        assert!(matches!(queued, Error::System(_)), "{queued:?}");
        assert_eq!(
            queued.to_string(),
            "the system failed under the TLS session"
        );
        let silent = outcome(ffi::SSL_ERROR_SYSCALL, None, nothing());
        assert!(matches!(silent, Error::Stream(None)), "{silent:?}");
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn an_outcome_these_calls_do_not_have_is_named_by_its_number() {
        let error = outcome(4, None, nothing());
        assert!(matches!(error, Error::Unexpected(4)));
        assert_eq!(
            error.to_string(),
            "OpenSSL answered the TLS session with outcome 4, which these calls do not have"
        );
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    #[test]
    fn the_stream_s_own_error_is_the_io_error_and_others_are_wrapped() {
        let stream = Error::Stream(Some(io::ErrorKind::ConnectionReset.into()));
        assert_eq!(
            stream.into_io_error().kind(),
            io::ErrorKind::ConnectionReset
        );
        let read = Error::WantRead(Some(io::ErrorKind::WouldBlock.into()));
        assert_eq!(read.into_io_error().kind(), io::ErrorKind::WouldBlock);
        let write = Error::WantWrite(Some(io::ErrorKind::TimedOut.into()));
        assert_eq!(write.into_io_error().kind(), io::ErrorKind::TimedOut);
        let closed = Error::Closed.into_io_error();
        assert_eq!(closed.kind(), io::ErrorKind::Other);
        assert_eq!(closed.to_string(), "the TLS session was closed by its peer");
        let silent = Error::Stream(None).into_io_error();
        assert_eq!(silent.kind(), io::ErrorKind::Other);
    }

    /// Verifies: REQ-CRYPTO-275. Technique: partition. Oracle: specification.
    ///
    /// A truncation is read through `Read` as the standard library names
    /// an end that came too soon, the session's error under it.
    #[test]
    fn a_truncation_is_an_unexpected_end_of_the_file() {
        let truncated = Error::Truncated(refusal()).into_io_error();
        assert_eq!(truncated.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(
            truncated.to_string(),
            "the stream of the TLS session ended without the peer's close_notify"
        );
        let inner = truncated
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Error>());
        assert!(matches!(inner, Some(Error::Truncated(_))), "{inner:?}");
    }
}
