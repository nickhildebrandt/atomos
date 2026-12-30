// SPDX-License-Identifier: Apache-2.0

//! A connection over TLS ([`Stream`]): OpenSSL's session over the stream
//! it was made on, the peer's verdict of revocation as its handshake judged
//! it and the source that judges it again, and the keys its exporter gives.

use std::fmt;
use std::io::{Read, Write};

use atomos_openssl::ssl::SslStream;

use super::Error;
use super::revocation::{Checked, Judgement, Kept, Slot};

/// A connection over TLS, over the stream it was made on.
pub struct Stream<S>(
    /// OpenSSL's session.
    pub(super) SslStream<S>,
    /// The peer as the revocation check judged it, its judgement, and the
    /// source that judges it again; none where nothing was judged -- a
    /// server that asks no client for a certificate, a
    /// [`Device`](super::Device) taken by its key, a peer nothing is
    /// checked of ([`Unchecked`](super::revocation::Unchecked)).
    pub(super) Option<Kept>,
);

impl<S> fmt::Debug for Stream<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Stream").finish_non_exhaustive()
    }
}

impl<S> Stream<S> {
    /// A connection whose peer nothing judged.
    pub(crate) fn unjudged(ssl: SslStream<S>) -> Self {
        Self(ssl, None)
    }

    /// A handshake's connection, `ssl`, with what its revocation check
    /// left in `slot`, where it checked as `checked` says.
    pub(crate) fn judged(ssl: SslStream<S>, slot: &Slot, checked: &Checked) -> Self {
        Self(ssl, Kept::taken(slot, checked))
    }

    /// The peer's verdict of revocation as the handshake judged it
    /// (decision 0415 item 7): not revoked as of a moment, or not known
    /// and why, and which clock it rests on is late -- a connection is
    /// never made with a revoked one. None where nothing was judged: a
    /// server that asks no client for a certificate, a
    /// [`Device`](super::Device), a peer nothing is checked of.
    #[must_use]
    pub fn revocation(&self) -> Option<&Judgement> {
        self.1.as_ref().map(Kept::judgement)
    }

    /// The peer judged again by the source its handshake was judged by, as
    /// that holds the parts now -- what a program that holds the
    /// connection open asks at each change of them, and closes the
    /// connection where it is revoked (decision 0379 item 6): the same
    /// peer, the same one call, the same source. None where nothing was
    /// judged.
    #[must_use]
    pub fn judged_again(&mut self) -> Option<Judgement> {
        self.1.as_mut().map(Kept::judged_again)
    }

    /// The stream it is made over, to set how long a step may take.
    pub fn get_mut(&mut self) -> &mut S {
        self.0.get_mut()
    }

    /// Whether its handshake resumed a session an earlier connection was
    /// given, rather than agreeing a key anew: a connection a server could
    /// link to that earlier one. A [`Client`](super::Client)'s never does
    /// -- no session it was given is handed to a connection after it.
    #[must_use]
    pub fn resumed(&self) -> bool {
        self.0.ssl().session_reused()
    }

    /// The group its key was agreed in, by OpenSSL's name
    /// (`SecP384r1MLKEM1024`): what a check of a server's exchange reads.
    #[must_use]
    pub fn group(&self) -> Option<&str> {
        self.0.ssl().group_name()
    }

    /// The protocol the handshake agreed by ALPN (RFC 7301), where it
    /// agreed one.
    #[must_use]
    pub fn protocol(&self) -> Option<&[u8]> {
        self.0.ssl().selected_alpn_protocol()
    }

    /// `length` bytes of keys from the connection's exporter, under
    /// `label` and `context` (RFC 9846 section 7.5; RFC 5705): what NTS's
    /// keys are (RFC 8915 section 5.1), the same at both ends and nowhere
    /// else. Made in the box they are kept in.
    ///
    /// # Errors
    ///
    /// [`Error::Unexported`] where OpenSSL would export none: the handshake
    /// is not complete, or the length is beyond the exporter's.
    pub fn exported(
        &self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<atomos_secret::Bytes, Error> {
        let mut keys = atomos_secret::Bytes::from(vec![0u8; length].into_boxed_slice());
        self.exported_into(label, context, keys.expose_secret_mut())?;
        Ok(keys)
    }

    /// As [`Stream::exported`], into `keys`, as many bytes as it holds: a
    /// key written where it is kept, so that no copy of it is left behind.
    ///
    /// # Errors
    ///
    /// As [`Stream::exported`].
    pub fn exported_into(&self, label: &str, context: &[u8], keys: &mut [u8]) -> Result<(), Error> {
        self.0
            .ssl()
            .export_keying_material(keys, label, Some(context))
            .map_err(|why| Error::Unexported { why: why.into() })
    }
}

impl<S: Read + Write> Stream<S> {
    /// The connection closed as TLS closes one: its `close_notify` sent,
    /// so that the peer can tell the end from a connection cut short. Every
    /// writer of atomos's ends so once all it had to say is written, and
    /// only then: a stream dropped without it reads to the peer as cut
    /// short (decision 0261, amended 2026-12-23). Where it can no longer be
    /// sent, the stream is dropped all the same.
    pub fn close(mut self) {
        let _ = self.0.shutdown();
    }
}

impl<S: Read + Write> Read for Stream<S> {
    /// What the peer sent; 0 at its closure (`close_notify`) alone. Any
    /// other end of the stream -- a cut, a reset -- is an error, the cut
    /// one of the kind `UnexpectedEof` (decision 0261, amended
    /// 2026-12-23): what came before it may be cut short anywhere.
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buffer)
    }
}

impl<S: Read + Write> Write for Stream<S> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}
