// SPDX-License-Identifier: Apache-2.0

//! The link's TLS 1.3 handshake inside QUIC (RFC 9001 section 4), run by
//! OpenSSL: external PSK from the contact key, `psk_dhe_ke` with the
//! hybrid group alone, one suite, no certificate, no early data and no
//! tickets ([`policy::LINK`]); and the packet keys of each level it reaches.

use atomos_openssl::quic::{self as tls, CipherSuite, QuicContext, QuicTls, Role};
use atomos_secret::Bytes;

use super::Side;
use super::contact::ContactKey;
use super::protection::{Keys, TrafficSecret};
use super::version::Version;
use crate::Refused;
use crate::policy;

/// The identity the link's pre-shared key is named by: one for every
/// project, as the key itself tells projects apart.
pub(super) const IDENTITY: &[u8] = b"atomos-link";

/// The encryption level of a piece of the handshake, or of keys (RFC 9001
/// section 4.1.4); no 0-RTT, which the link never offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Initial packets.
    Initial,
    /// Handshake packets.
    Handshake,
    /// 1-RTT packets.
    Application,
}

impl From<tls::Level> for Level {
    fn from(level: tls::Level) -> Self {
        match level {
            tls::Level::Initial => Level::Initial,
            tls::Level::Handshake => Level::Handshake,
            tls::Level::Application => Level::Application,
        }
    }
}

atomos_error::error! {
    /// A handshake that failed.
    #[derive(Debug)]
    pub enum Failed {
        /// OpenSSL ended it: with the TLS alert it sent, which QUIC sends as
        /// the transport error `0x0100` plus it (RFC 9001 section 4.8).
        #[error("the link's TLS handshake failed: {why}")]
        Tls {
            /// The alert.
            alert: Option<u8>,
            /// What OpenSSL said.
            why: Refused,
        },
        /// It completed in a way the link's profile refuses: no key exchange,
        /// another group or suite, no pre-shared key, or a certificate.
        #[error("the link's TLS handshake completed outside its profile: {0}")]
        Profile(&'static str),
        /// OpenSSL refused to make its session or one of its keys.
        #[error(transparent)]
        Refused(#[from] Refused),
        /// It had failed before: a failed handshake reads nothing more and
        /// answers no key.
        #[error("the link's TLS handshake failed before")]
        Ended,
    }
}

impl Failed {
    /// The TLS alert to send the peer, where there is one: OpenSSL's, or
    /// `handshake_failure` (40) for a handshake outside the profile, or
    /// `internal_error` (80) for what OpenSSL refused to make (RFC 9846
    /// section 6.2); none for a handshake that had failed before, whose
    /// alert went with its failure.
    #[must_use]
    pub fn alert(&self) -> Option<u8> {
        match self {
            Failed::Tls { alert, .. } => *alert,
            Failed::Profile(_) => Some(40),
            Failed::Refused(_) => Some(80),
            Failed::Ended => None,
        }
    }
}

impl From<tls::HandshakeFailed> for Failed {
    fn from(failed: tls::HandshakeFailed) -> Self {
        Failed::Tls {
            alert: failed.alert,
            why: failed.errors.into(),
        }
    }
}

/// A project's link: its QUIC version and the TLS contexts of both sides,
/// made once from its contact key.
#[derive(Debug)]
pub struct Link {
    /// The project's version.
    version: Version,
    /// The client side's TLS context.
    client: QuicContext,
    /// The server side's.
    server: QuicContext,
}

impl Link {
    /// The link of the project whose contact key is `contact`.
    ///
    /// # Errors
    ///
    /// Where OpenSSL refuses the profile or a derivation.
    pub fn new(contact: &ContactKey) -> Result<Self, Refused> {
        let psk = contact.psk()?;
        let context = |role| {
            QuicContext::new(
                role,
                CipherSuite::Aes256GcmSha384,
                policy::LINK.group,
                policy::LINK.protocol.as_bytes(),
                IDENTITY,
                psk.expose_secret(),
            )
        };
        Ok(Link {
            version: contact.version()?,
            client: context(Role::Client)?,
            server: context(Role::Server)?,
        })
    }

    /// The project's QUIC version.
    #[must_use]
    pub fn version(&self) -> &Version {
        &self.version
    }
}

/// The traffic secrets of a level, as they come.
#[derive(Default)]
struct Secrets {
    /// What this end receives under.
    read: Option<TrafficSecret>,
    /// What it sends under.
    write: Option<TrafficSecret>,
}

/// The secrets of the two levels whose keys the handshake makes.
#[derive(Default)]
struct Pending {
    /// The Handshake level's.
    handshake: Secrets,
    /// The Application level's.
    application: Secrets,
}

/// The link's handshake of one connection.
pub struct Handshake {
    /// OpenSSL's.
    tls: QuicTls,
    /// The secrets of the levels after Initial, until their keys are taken.
    pending: Pending,
    /// Whether it failed: then it reads nothing more, is never complete,
    /// and answers no key and no exported material.
    failed: bool,
}

impl std::fmt::Debug for Handshake {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Handshake")
            .field("complete", &self.is_complete())
            .finish_non_exhaustive()
    }
}

impl Handshake {
    /// A handshake of `side` on `link`, sending `parameters` as this end's
    /// QUIC transport parameters; a client's first flight waits in
    /// [`Self::outgoing`].
    ///
    /// # Errors
    ///
    /// [`Failed`], where OpenSSL cannot make the session or the client's
    /// first flight.
    pub fn new(link: &Link, side: Side, parameters: Vec<u8>) -> Result<Self, Failed> {
        let context = match side {
            Side::Client => &link.client,
            Side::Server => &link.server,
        };
        let tls = QuicTls::new(context, parameters).map_err(Refused::from)?;
        let mut handshake = Handshake {
            tls,
            pending: Pending::default(),
            failed: false,
        };
        handshake.keep_secrets()?;
        Ok(handshake)
    }

    /// Runs the handshake on `bytes`, the peer's CRYPTO bytes of the level
    /// it reads at; answers whether it is complete. A handshake that
    /// completes is held to the link's profile before it is answered
    /// complete.
    ///
    /// # Errors
    ///
    /// [`Failed`]: OpenSSL ended it, or it completed outside the profile;
    /// [`Failed::Ended`] for every read after either. A failure holds: the
    /// secrets kept are dropped, and none comes after it.
    pub fn read(&mut self, bytes: &[u8]) -> Result<bool, Failed> {
        if self.failed {
            return Err(Failed::Ended);
        }
        let read = self.advance(bytes);
        if read.is_err() {
            self.failed = true;
            self.pending = Pending::default();
        }
        read
    }

    /// [`Self::read`]'s work, its failure not yet held.
    fn advance(&mut self, bytes: &[u8]) -> Result<bool, Failed> {
        let was_complete = self.tls.is_complete();
        let progress = self.tls.read(bytes)?;
        self.keep_secrets()?;
        let complete = progress == tls::Progress::Complete;
        if complete && !was_complete {
            held_to_profile(
                self.tls.ssl().group_name(),
                self.tls
                    .ssl()
                    .current_cipher()
                    .map(atomos_openssl::ssl::SslCipherRef::name),
                self.tls.ssl().session_reused(),
                self.tls.ssl().peer_certificate().is_some(),
                self.tls.ssl().selected_alpn_protocol(),
            )?;
        }
        Ok(complete)
    }

    /// The secrets OpenSSL established since, kept by level.
    fn keep_secrets(&mut self) -> Result<(), Refused> {
        while let Some(mut secret) = self.tls.secret() {
            let level = match secret.level {
                tls::SecretLevel::Handshake => &mut self.pending.handshake,
                tls::SecretLevel::Application => &mut self.pending.application,
            };
            let kept = TrafficSecret::new(
                policy::QUIC_PACKETS.link,
                Bytes::from(std::mem::take(&mut secret.bytes)),
            )?;
            match secret.direction {
                tls::Direction::Read => level.read = Some(kept),
                tls::Direction::Write => level.write = Some(kept),
            }
        }
        Ok(())
    }

    /// The next piece of the handshake to send, and its level.
    pub fn outgoing(&mut self) -> Option<(Level, Vec<u8>)> {
        self.tls
            .outgoing()
            .map(|(level, bytes)| (Level::from(level), bytes))
    }

    /// The keys of the Handshake level, once both of its secrets came; each
    /// is answered once.
    ///
    /// # Errors
    ///
    /// Where OpenSSL refuses a derivation, or the handshake failed.
    pub fn handshake_keys(&mut self) -> Result<Option<Keys>, Refused> {
        self.not_failed()?;
        let Some((write, read)) = both(&mut self.pending.handshake) else {
            return Ok(None);
        };
        Ok(Some(Keys {
            local: write.protection()?,
            remote: read.protection()?,
        }))
    }

    /// The keys of the 1-RTT level, once both of its secrets came, and the
    /// two secrets, which the next generations are made from (RFC 9001
    /// section 6); answered once.
    ///
    /// # Errors
    ///
    /// Where OpenSSL refuses a derivation, or the handshake failed.
    pub fn application_keys(&mut self) -> Result<Option<(Keys, Generation)>, Refused> {
        self.not_failed()?;
        let Some((write, read)) = both(&mut self.pending.application) else {
            return Ok(None);
        };
        let keys = Keys {
            local: write.protection()?,
            remote: read.protection()?,
        };
        Ok(Some((keys, Generation { write, read })))
    }

    /// This end's peer's transport parameters, once they came.
    #[must_use]
    pub fn peer_parameters(&self) -> Option<&[u8]> {
        self.tls.peer_parameters()
    }

    /// Whether the handshake is complete: never once it failed, not even
    /// where OpenSSL completed it outside the profile.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        !self.failed && self.tls.is_complete()
    }

    /// `out` filled with keying material exported under `label` and
    /// `context` (RFC 9846 section 7.5): what the link's evidence is bound
    /// to the session by -- only once the handshake is complete and held to
    /// the profile ([`Self::is_complete`]): a server's OpenSSL would export
    /// as soon as its own Finished is written, before the client's Finished
    /// is checked and before the profile is.
    ///
    /// # Errors
    ///
    /// Before the handshake is complete, or once it failed.
    pub fn export(&self, label: &str, context: &[u8], out: &mut [u8]) -> Result<(), Refused> {
        if !self.is_complete() {
            return Err(Refused::policy(
                "keying material exported before the link's handshake is complete",
            ));
        }
        Ok(self.tls.export(label, context, out)?)
    }

    /// Refuses where the handshake failed.
    fn not_failed(&self) -> Result<(), Refused> {
        if self.failed {
            return Err(Refused::policy("the link's handshake failed"));
        }
        Ok(())
    }
}

/// Both secrets of `secrets`, taken, once both came.
fn both(secrets: &mut Secrets) -> Option<(TrafficSecret, TrafficSecret)> {
    if secrets.read.is_none() || secrets.write.is_none() {
        return None;
    }
    secrets.write.take().zip(secrets.read.take())
}

/// The 1-RTT secrets of a connection's current generation of keys.
#[derive(Debug)]
pub struct Generation {
    /// This end's.
    write: TrafficSecret,
    /// The peer's.
    read: TrafficSecret,
}

impl Generation {
    /// The next generation's packet keys, and the generation itself (RFC
    /// 9001 section 6.1; the header keys stay).
    ///
    /// # Errors
    ///
    /// Where OpenSSL refuses a derivation.
    pub fn next(&self) -> Result<(super::PacketKey, super::PacketKey, Generation), Refused> {
        let write = self.write.next()?;
        let read = self.read.next()?;
        Ok((
            write.packet_key()?,
            read.packet_key()?,
            Generation { write, read },
        ))
    }
}

/// Holds a completed handshake to the link's profile: the hybrid group (so
/// a key was exchanged, `psk_dhe_ke`), the one suite, the pre-shared key
/// used, no certificate, the link's protocol.
fn held_to_profile(
    group: Option<&str>,
    suite: Option<&str>,
    psk: bool,
    certificate: bool,
    protocol: Option<&[u8]>,
) -> Result<(), Failed> {
    if group != Some(policy::LINK.group) {
        return Err(Failed::Profile("not the hybrid group's key exchange"));
    }
    if suite != Some(policy::LINK.suite) {
        return Err(Failed::Profile("not the link's cipher suite"));
    }
    if !psk {
        return Err(Failed::Profile("not authenticated by the pre-shared key"));
    }
    if certificate {
        return Err(Failed::Profile("a certificate was shown"));
    }
    if protocol != Some(policy::LINK.protocol.as_bytes()) {
        return Err(Failed::Profile("not the link's application protocol"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
