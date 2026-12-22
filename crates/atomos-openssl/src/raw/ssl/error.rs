// SPDX-License-Identifier: Apache-2.0
//
// From rust-openssl 0.10.83 (the `openssl` crate) by Steven Fackler and the
// rust-openssl contributors, under the Apache License 2.0; the notice is in
// this crate's ATTRIBUTION.md; changed for atomos as that file records.

//! What a TLS session met instead of its result: OpenSSL's outcome of a
//! call (`SSL_get_error`), with the cause it names -- the stream's error or
//! OpenSSL's own -- and a handshake that did not finish.

use std::io;

use libc::c_int;

use crate::error::ErrorStack;
use crate::raw::sys as ffi;
use crate::ssl::{MidHandshakeSslStream, SslRef};
use crate::x509::X509VerifyResult;

/// What an operation on a TLS session met instead of its result.
#[derive(Debug, thiserror::Error)]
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
    /// The stream failed: by the error under it, or, without one, by
    /// ending before the session did (no `close_notify` came), or taking
    /// nothing that was written.
    #[error("the stream of the TLS session failed or ended before the session")]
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

impl Error {
    /// The error as the standard library's I/O traits return one: the
    /// stream's own where it is the cause, else this error under
    /// `ErrorKind::Other`.
    pub(crate) fn into_io_error(self) -> io::Error {
        match self {
            Error::WantRead(Some(error))
            | Error::WantWrite(Some(error))
            | Error::Stream(Some(error)) => error,
            other => io::Error::other(other),
        }
    }

    /// Whether the session only waits for its stream, and the operation
    /// may be repeated.
    pub(crate) fn would_block(&self) -> bool {
        matches!(self, Error::WantRead(_) | Error::WantWrite(_))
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
        ffi::SSL_ERROR_SSL => Error::Refused(queued),
        // A failure of the system: the stream's, where the BIO kept it;
        // else what OpenSSL queued for it, if anything.
        ffi::SSL_ERROR_SYSCALL if stream.is_some() => Error::Stream(stream),
        ffi::SSL_ERROR_SYSCALL if queued.errors().is_empty() => Error::Stream(None),
        ffi::SSL_ERROR_SYSCALL => Error::System(queued),
        other => Error::Unexpected(other),
    }
}

/// A handshake that did not finish.
#[derive(Debug, thiserror::Error)]
pub enum Unfinished<S> {
    /// The session could not be set up: OpenSSL refused to make it.
    #[error("the TLS session could not be set up")]
    SetupFailure(#[source] ErrorStack),
    /// The handshake failed, and the session with it.
    #[error("the TLS handshake failed")]
    Failure(#[source] MidHandshakeSslStream<S>),
    /// The handshake waits for its stream, which would have blocked; never
    /// returned for a blocking stream.
    #[error("the TLS handshake was interrupted")]
    WouldBlock(#[source] MidHandshakeSslStream<S>),
}

/// The verification's verdict on the peer's certificate where it refused
/// one, as text to follow a message: empty where it refused none.
pub(super) fn verdict(ssl: &SslRef) -> String {
    match ssl.verify_result() {
        X509VerifyResult::OK => String::new(),
        refused => format!(": {refused}"),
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

    use super::{Error, outcome};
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

    #[test]
    fn a_close_notify_is_the_session_closed() {
        let error = outcome(ffi::SSL_ERROR_ZERO_RETURN, None, nothing());
        assert!(matches!(error, Error::Closed));
        assert_eq!(error.to_string(), "the TLS session was closed by its peer");
        assert!(error.source().is_none());
    }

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

    #[test]
    fn a_system_failure_is_the_stream_s_then_openssl_s_then_none() {
        let broken = outcome(
            ffi::SSL_ERROR_SYSCALL,
            Some(io::ErrorKind::BrokenPipe.into()),
            refusal(),
        );
        assert_eq!(
            broken.to_string(),
            "the stream of the TLS session failed or ended before the session"
        );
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

    #[test]
    fn an_outcome_these_calls_do_not_have_is_named_by_its_number() {
        let error = outcome(4, None, nothing());
        assert!(matches!(error, Error::Unexpected(4)));
        assert_eq!(
            error.to_string(),
            "OpenSSL answered the TLS session with outcome 4, which these calls do not have"
        );
    }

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
}
