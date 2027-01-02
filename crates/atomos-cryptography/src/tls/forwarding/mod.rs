// SPDX-License-Identifier: Apache-2.0

//! The one forwarding key object of atomos: a TLS key whose private part
//! is never in the process that speaks TLS, but with its holder -- the
//! edge's key process, or any other backend behind the one [`Holder`]
//! trait that speaks atomos-signer's protocol -- which a TLS server's or
//! client's signature is forwarded to.
//! A worker that reads the internet's bytes holds no key a memory error
//! could leak (Heartbleed's lesson; h2o's neverbleed, OpenBSD relayd's CA
//! process).
//!
//! **What the holder is asked.** OpenSSL hands the key the whole content
//! its `CertificateVerify` signs, never a digest of it
//! (`atomos_openssl::forwarding`), and the key reads that content into a
//! typed request ([`Signing`]): for TLS 1.3 the role and the transcript
//! hash alone (RFC 8446 section 4.4.3), from which the holder builds the
//! 64 spaces, the context string of its key's role and the nought itself
//! ([`certificate_verify_content`]), so that nothing but such an input can
//! reach the key; for TLS 1.2's client form, the handshake messages it
//! signs (RFC 5246 section 7.4.8), which the holder reads by their framing
//! ([`client_handshake_framing`]). The key's own reading is a
//! convenience, never the check: the holder checks again, before its key
//! is used.
//!
//! **One use a key.** A key is made for one [`Usage`]: a TLS 1.3 server's
//! or client's `CertificateVerify`, or TLS 1.2's client form for an EAP-TLS
//! client key alone, under a declared exception of the server it names
//! (Q-411, Q-412; the coordinator's ruling of 2026-12-26: never shared with
//! a TLS 1.3 key). Its holder knows the use too and refuses any other.
//!
//! **The asker gets signatures alone.** A [`ForwardingKey`] holds the public
//! key and the way to its holder: no private part, no export of one, no
//! encoding of one.
//!
//! **Waiting.** The holder is asked over a connection of its own
//! ([`Holder::send`]) and answers within [`HOLDER_DEADLINE`]
//! ([`Holder::answer`]). A session in OpenSSL's asynchronous mode --
//! [`super::nonblocking::Acceptor::forwarding`]'s -- pauses its job on the
//! connection and on the deadline's alarm, a socket the process's one
//! thread of deadlines closes when it passes, and lets go of once the
//! answer came; its caller waits for them
//! ([`super::nonblocking::Want::Holder`]) and resumes the job on the thread
//! it paused on, which looks for the answer without waiting and pauses
//! again where none came. Any other session waits in the holder's read,
//! bounded by the deadline. A holder that refuses the connection, whose
//! queue or socket is full, or that closes the connection fails the
//! signature at once; one silent until the deadline fails it then; nothing
//! is retried within a handshake, and the error says which holder did not
//! answer.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{ErrorKind, Read};
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use atomos_openssl::forwarding::{Digest as Asked, Forward, ForwardedKey, Job, Paused, Unsigned};
use atomos_openssl::pkey::PKey;

/// How long a holder has to answer one signature, from its request to its
/// answer. The edge's key process signs in software: an ECDSA signature of
/// P-384 took 0.25 ms and one of P-256 0.02 ms on a build VM (OpenSSL
/// 3.5.10's `openssl speed`, one core of an AMD EPYC 9V45, 2026-12-31), and
/// a round trip on its socket takes microseconds. A discrete TPM 2.0 signs
/// in tens to a few hundred milliseconds, later where another's command
/// holds it -- a figure taken from TPMs' data sheets, its measurement on
/// atomos's test laptop open (roadmap M5.290). Two seconds leave room for
/// that, and bound what a handshake waits for a holder that will not answer
/// well below a client's patience with a handshake.
pub const HOLDER_DEADLINE: Duration = Duration::from_secs(2);

/// The bytes of the stack a holder's calls run on in a server's handshake:
/// an asynchronous job's, a mebibyte (decision 0261's amendment of
/// 2026-12-31).
pub const HOLDER_STACK: usize = 1 << 20;

// The binding's stacks are of that size: a build where they are not fails.
const _: () = assert!(HOLDER_STACK == atomos_openssl::forwarding::JOB_STACK);

/// How many bytes of [`HOLDER_STACK`] the deepest call of a handshake's job
/// on this thread has reached so far -- the job's, its holder's and its key
/// object's calls together --, 0 where no job ran on this thread; `None`
/// inside a job, whose stack is in use: read between a session's steps.
#[must_use]
pub fn holder_stack_reached() -> Option<usize> {
    atomos_openssl::forwarding::deepest_job_stack()
}

/// The digest of the signature scheme a key signs with: by its curve for
/// TLS 1.3 (RFC 8446 section 4.2.3), as the scheme names it for TLS 1.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureDigest {
    /// SHA-256: P-256's.
    Sha256,
    /// SHA-384: P-384's.
    Sha384,
}

impl SignatureDigest {
    /// The one OpenSSL's provider asks a forwarded key to sign with.
    const fn of(asked: Asked) -> Self {
        match asked {
            Asked::Sha256 => Self::Sha256,
            Asked::Sha384 => Self::Sha384,
        }
    }

    /// The standard's name of it, which a signature takes.
    const fn policy(self) -> crate::policy::Digest {
        match self {
            Self::Sha256 => crate::policy::Digest::Sha256,
            Self::Sha384 => crate::policy::Digest::Sha384,
        }
    }
}

/// The 64 octets of 0x20 a TLS 1.3 `CertificateVerify`'s content begins with
/// (RFC 8446 section 4.4.3).
const SPACES: usize = 64;

/// The side of a TLS connection a key signs for: its `CertificateVerify`'s
/// context string (RFC 8446 section 4.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// The server's: `TLS 1.3, server CertificateVerify`.
    Server,
    /// The client's: `TLS 1.3, client CertificateVerify`.
    Client,
}

impl Role {
    /// Its context string.
    #[must_use]
    pub const fn context(self) -> &'static [u8] {
        match self {
            Self::Server => b"TLS 1.3, server CertificateVerify",
            Self::Client => b"TLS 1.3, client CertificateVerify",
        }
    }
}

/// The transcript hash a TLS 1.3 `CertificateVerify` signs, by the hash of
/// the connection's cipher suite (RFC 8446 section 4.4.1): its length the
/// hash's, by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TranscriptHash {
    /// Under a suite of SHA-256.
    Sha256([u8; 32]),
    /// Under a suite of SHA-384.
    Sha384([u8; 48]),
}

impl TranscriptHash {
    /// The hash's bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Sha256(hash) => hash,
            Self::Sha384(hash) => hash,
        }
    }

    /// The hash of `bytes`, where they are as long as a suite's hash is.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Option<Self> {
        <[u8; 32]>::try_from(bytes)
            .map(Self::Sha256)
            .or_else(|_| <[u8; 48]>::try_from(bytes).map(Self::Sha384))
            .ok()
    }
}

/// What a holder is asked to sign: never bytes, a typed request of the
/// forms a TLS key signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signing {
    /// A TLS 1.3 `CertificateVerify` (RFC 8446 section 4.4.3).
    CertificateVerify {
        /// Whose: the context string the holder writes.
        role: Role,
        /// The transcript hash.
        transcript: TranscriptHash,
    },
    /// TLS 1.2's client `CertificateVerify` (RFC 5246 section 7.4.8), for an
    /// EAP-TLS client key under a declared exception alone.
    ClientCertificateVerify12 {
        /// The server the declared exception names, which the holder holds
        /// its own configuration to.
        server: String,
        /// The digest of the signature scheme.
        digest: SignatureDigest,
        /// The handshake messages from the `ClientHello` to the
        /// `ClientKeyExchange`, as sent and received.
        messages: Vec<u8>,
    },
}

/// What a key is for, and the only form it signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Usage {
    /// A TLS 1.3 `CertificateVerify` of `Role`.
    Tls13(Role),
    /// TLS 1.2's client `CertificateVerify` for an EAP-TLS client key, toward
    /// the authentication server `server` a declared exception names.
    EapTlsClient12 {
        /// The server.
        server: String,
    },
}

atomos_error::error! {
    /// Why a holder gave no signature.
    #[derive(Debug)]
    pub enum Unanswered {
        /// It could not be reached, or its connection failed or closed.
        #[error("could not be reached")]
        Unreached(#[source] std::io::Error),
        /// It refused, saying why.
        #[error("refused: {0}")]
        Refused(String),
        /// What it answered is no answer of its protocol.
        #[error("answered with no answer of its protocol: {0}")]
        Unread(String),
    }
}

/// A holder of a key: where a [`ForwardingKey`]'s signatures are asked.
/// Every holder speaks atomos-signer's one typed request; this trait is
/// its typed form, so that this crate names none of atomos-signer's types.
/// In a server's handshake its calls run on an asynchronous job's stack of
/// [`HOLDER_STACK`] bytes, of which a signature through it is to reach less
/// than half ([`holder_stack_reached`], read between a session's steps).
pub trait Holder: Send + Sync {
    /// Who it is, as an error names it: "the key's holder at
    /// /run/atomos-edge/keys".
    fn name(&self) -> String;

    /// `signing` sent to the holder, on a connection of its own: the
    /// connection, readable once the holder answered or closed it.
    ///
    /// # Errors
    ///
    /// [`Unanswered::Unreached`] where the holder refuses the connection or
    /// it fails at once.
    fn send(&self, signing: &Signing) -> Result<OwnedFd, Unanswered>;

    /// The signature, DER, that the answer on `connection` carries, where
    /// it came: looked for without waiting where `deadline` is `None`,
    /// else waited for no later than `deadline`; `None` where none came.
    ///
    /// # Errors
    ///
    /// [`Unanswered`]: the holder's refusal, a connection that failed or
    /// closed, an answer of no form of the protocol's.
    fn answer(
        &self,
        connection: BorrowedFd<'_>,
        deadline: Option<Instant>,
    ) -> Result<Option<Vec<u8>>, Unanswered>;
}

/// The one forwarding key object: a TLS key that signs through its
/// [`Holder`], holding its public key alone. A server or client made with
/// one (`super::nonblocking::Acceptor::forwarding`,
/// `super::Certified::forwarding`) presents the certificate of its public
/// key.
///
/// ```compile_fail,E0599
/// use atomos_cryptography::tls::forwarding::ForwardingKey;
///
/// // The key object writes no private part: it holds none.
/// fn leaked(key: &ForwardingKey) -> Vec<u8> {
///     key.private_key_to_der()
/// }
/// ```
pub struct ForwardingKey {
    key: ForwardedKey,
    usage: Usage,
}

impl fmt::Debug for ForwardingKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ForwardingKey")
            .field("usage", &self.usage)
            .finish_non_exhaustive()
    }
}

atomos_error::error! {
    /// Why a [`ForwardingKey`] was not made.
    #[derive(Debug)]
    pub enum Unmade {
        /// The public key is no ECDSA key of P-256 or P-384, or OpenSSL would
        /// not make the key object.
        #[error("the forwarding key could not be made")]
        Key(#[source] crate::Refused),
        /// The thread that keeps the holders' deadlines could not be started.
        #[error("the thread of the holders' deadlines could not be started")]
        Deadlines(#[source] std::io::Error),
    }
}

impl ForwardingKey {
    /// The key of `public` -- a `SubjectPublicKeyInfo` in DER, ECDSA on
    /// P-256 or P-384 -- for `usage`, signing through `holder`, with at
    /// most `in_flight` of its signatures asked of the holder at once.
    ///
    /// # Errors
    ///
    /// [`Unmade::Key`] where `public` is no such key; [`Unmade::Deadlines`]
    /// where the process's thread of deadlines could not be started.
    pub fn new(
        public: &[u8],
        usage: Usage,
        holder: Arc<dyn Holder>,
        in_flight: NonZeroUsize,
    ) -> Result<Self, Unmade> {
        let public = PKey::public_key_from_der(public)
            .map_err(crate::Refused::from)
            .map_err(Unmade::Key)?;
        let curve_digest = match public.ec_curve() {
            Some(atomos_openssl::nid::Nid::SECP384R1) => SignatureDigest::Sha384,
            _ => SignatureDigest::Sha256,
        };
        // Started here, outside any asynchronous job, whose stack is small.
        alarms().map_err(Unmade::Deadlines)?;
        let forwarder = Forwarder {
            usage: usage.clone(),
            holder,
            curve_digest,
            in_flight: AtomicUsize::new(0),
            most: in_flight,
        };
        let key = ForwardedKey::new(&public, Arc::new(forwarder))
            .map_err(crate::Refused::from)
            .map_err(Unmade::Key)?;
        Ok(Self { key, usage })
    }

    /// What it is for.
    #[must_use]
    pub fn usage(&self) -> &Usage {
        &self.usage
    }

    /// OpenSSL's key object, for the context that presents it.
    pub(super) fn forwarded(&self) -> &ForwardedKey {
        &self.key
    }
}

/// A TLS key a holder keeps in software -- the edge's key process's, whose
/// keys are made fresh for each certificate and kept in the vault --
/// signing the content its holder built ([`certificate_verify_content`],
/// or TLS 1.2's messages after [`client_handshake_framing`]); its private
/// part never leaves it, and is never written out.
pub struct HeldKey {
    key: PKey<atomos_openssl::pkey::Private>,
    digest: SignatureDigest,
}

impl fmt::Debug for HeldKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeldKey")
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

impl HeldKey {
    /// A fresh key of P-384, the standard's curve, or of P-256 where `small`.
    ///
    /// # Errors
    ///
    /// [`Unmade::Key`] where OpenSSL would not make it.
    pub fn generate(small: bool) -> Result<Self, Unmade> {
        let curve = if small {
            atomos_openssl::nid::Nid::X9_62_PRIME256V1
        } else {
            atomos_openssl::nid::Nid::SECP384R1
        };
        let key = atomos_openssl::ec::EcGroup::from_curve_name(curve)
            .and_then(|group| PKey::generate_ec(&group))
            .map_err(crate::Refused::from)
            .map_err(Unmade::Key)?;
        Self::of(key)
    }

    /// The key `pem` holds, unencrypted: ECDSA on P-256 or P-384.
    ///
    /// # Errors
    ///
    /// [`Unmade::Key`] where `pem` holds no such key.
    pub fn read_pem(pem: &atomos_secret::Bytes) -> Result<Self, Unmade> {
        let key = PKey::private_key_from_pem(pem.expose_secret())
            .map_err(crate::Refused::from)
            .map_err(Unmade::Key)?;
        Self::of(key)
    }

    /// `key`, where it is of P-256 or P-384.
    fn of(key: PKey<atomos_openssl::pkey::Private>) -> Result<Self, Unmade> {
        let digest = match key.ec_curve() {
            Some(atomos_openssl::nid::Nid::SECP384R1) => SignatureDigest::Sha384,
            Some(atomos_openssl::nid::Nid::X9_62_PRIME256V1) => SignatureDigest::Sha256,
            _ => {
                return Err(Unmade::Key(crate::Refused::policy(
                    "a held key of a curve other than P-256 and P-384",
                )));
            }
        };
        Ok(Self { key, digest })
    }

    /// Its public key, a `SubjectPublicKeyInfo` in DER.
    ///
    /// # Errors
    ///
    /// [`Unmade::Key`] where OpenSSL would not write it.
    pub fn public(&self) -> Result<Vec<u8>, Unmade> {
        self.key
            .public_key_to_der()
            .map_err(crate::Refused::from)
            .map_err(Unmade::Key)
    }

    /// The digest TLS 1.3 binds its curve to (RFC 8446 section 4.2.3).
    #[must_use]
    pub fn curve_digest(&self) -> SignatureDigest {
        self.digest
    }

    /// Its ECDSA signature, DER, of `content` under `digest`.
    ///
    /// # Errors
    ///
    /// [`Unmade::Key`] where OpenSSL would not sign.
    pub fn sign(&self, digest: SignatureDigest, content: &[u8]) -> Result<Vec<u8>, Unmade> {
        atomos_openssl::sign::Signer::new(digest.policy().message_digest(), &self.key)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(content))
            .map_err(crate::Refused::from)
            .map_err(Unmade::Key)
    }
}

/// The content a TLS 1.3 `CertificateVerify` of `role` signs over
/// `transcript` (RFC 8446 section 4.4.3): 64 octets of 0x20, the role's
/// context string, a nought, the transcript hash -- what a holder signs,
/// built by the holder itself.
#[must_use]
pub fn certificate_verify_content(role: Role, transcript: &TranscriptHash) -> Vec<u8> {
    let label = role.context();
    let hash = transcript.bytes();
    let mut signed = Vec::with_capacity(SPACES + label.len() + 1 + hash.len());
    signed.resize(SPACES, 0x20);
    signed.extend_from_slice(label);
    signed.push(0);
    signed.extend_from_slice(hash);
    signed
}

atomos_error::error! {
    /// Why OpenSSL's input is no content of the form a key signs.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unformed {
        /// It does not begin with RFC 8446 section 4.4.3's 64 spaces, its
        /// role's context string and a nought.
        #[error(
            "OpenSSL's input is no TLS 1.3 CertificateVerify of a {role}: it does not begin with 64 \
             spaces, its context string and a nought"
        )]
        Prefix {
            /// The role it should be of: `server` or `client`.
            role: &'static str,
        },
        /// Its transcript hash is of no suite's length.
        #[error(
            "OpenSSL's input carries a transcript hash of {0} bytes, no suite's: SHA-256's is 32, \
             SHA-384's 48"
        )]
        Transcript(usize),
        /// A handshake message's framing is not a client's of TLS 1.2.
        #[error("the handshake messages are no TLS 1.2 client's handshake: {0}")]
        Framing(&'static str),
    }
}

/// The transcript hash of `content`, where it is the `CertificateVerify`
/// content of `role` (RFC 8446 section 4.4.3).
///
/// # Errors
///
/// [`Unformed::Prefix`] or [`Unformed::Transcript`].
pub fn read_certificate_verify(role: Role, content: &[u8]) -> Result<TranscriptHash, Unformed> {
    let label = role.context();
    let prefix = SPACES + label.len() + 1;
    let formed = content.len() > prefix
        && content[..SPACES].iter().all(|byte| *byte == 0x20)
        && &content[SPACES..SPACES + label.len()] == label
        && content[prefix - 1] == 0;
    if !formed {
        return Err(Unformed::Prefix {
            role: match role {
                Role::Server => "server",
                Role::Client => "client",
            },
        });
    }
    let hash = &content[prefix..];
    TranscriptHash::of(hash).ok_or(Unformed::Transcript(hash.len()))
}

/// The handshake messages' types (RFC 5246 section 7.4; RFC 6066 section
/// 8's `certificate_status`).
mod message {
    /// `client_hello`.
    pub(super) const CLIENT_HELLO: u8 = 1;
    /// `server_hello`.
    pub(super) const SERVER_HELLO: u8 = 2;
    /// `certificate`.
    pub(super) const CERTIFICATE: u8 = 11;
    /// `server_key_exchange`.
    pub(super) const SERVER_KEY_EXCHANGE: u8 = 12;
    /// `certificate_request`.
    pub(super) const CERTIFICATE_REQUEST: u8 = 13;
    /// `server_hello_done`.
    pub(super) const SERVER_HELLO_DONE: u8 = 14;
    /// `client_key_exchange`.
    pub(super) const CLIENT_KEY_EXCHANGE: u8 = 16;
    /// `certificate_status`.
    pub(super) const CERTIFICATE_STATUS: u8 = 22;
}

/// Where `messages` are a TLS 1.2 client's handshake up to its
/// `CertificateVerify`, as RFC 5246 section 7.3 orders them for a full
/// handshake in which the server asks for the client's certificate: each a
/// type and a 24-bit length and that many bytes, the whole of `messages`,
/// in the order `ClientHello`, `ServerHello`, the server's `Certificate`,
/// its `CertificateStatus` and `ServerKeyExchange` where sent,
/// `CertificateRequest`, `ServerHelloDone`, the client's `Certificate`,
/// `ClientKeyExchange` -- and nothing else: what TLS 1.2's client
/// `CertificateVerify` signs.
///
/// # Errors
///
/// [`Unformed::Framing`], naming what is out of place.
pub fn client_handshake_framing(messages: &[u8]) -> Result<(), Unformed> {
    use message::{
        CERTIFICATE, CERTIFICATE_REQUEST, CERTIFICATE_STATUS, CLIENT_HELLO, CLIENT_KEY_EXCHANGE,
        SERVER_HELLO, SERVER_HELLO_DONE, SERVER_KEY_EXCHANGE,
    };
    // Each step: the type, whether it may be left out, what its absence
    // or another type in its place is said as.
    const ORDER: [(u8, bool, &str); 9] = [
        (CLIENT_HELLO, false, "a ClientHello first"),
        (SERVER_HELLO, false, "a ServerHello after the ClientHello"),
        (CERTIFICATE, true, "the server's Certificate"),
        (CERTIFICATE_STATUS, true, "the server's CertificateStatus"),
        (SERVER_KEY_EXCHANGE, true, "the ServerKeyExchange"),
        (
            CERTIFICATE_REQUEST,
            false,
            "a CertificateRequest: the server asks for the client's certificate",
        ),
        (
            SERVER_HELLO_DONE,
            false,
            "a ServerHelloDone after the CertificateRequest",
        ),
        (
            CERTIFICATE,
            false,
            "the client's Certificate after the ServerHelloDone",
        ),
        (CLIENT_KEY_EXCHANGE, false, "a ClientKeyExchange last"),
    ];
    let mut types = Vec::new();
    let mut rest = messages;
    while let Some((&kind, after)) = rest.split_first() {
        let [a, b, c, ..] = *after else {
            return Err(Unformed::Framing("a message whose length is cut short"));
        };
        let length = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
        let Some(next) = after.get(3 + length..) else {
            return Err(Unformed::Framing("a message longer than what follows it"));
        };
        types.push(kind);
        rest = next;
    }
    let mut at = types.iter().peekable();
    for (kind, optional, said) in ORDER {
        match at.peek() {
            Some(&&found) if found == kind => {
                at.next();
            }
            _ if optional => {}
            _ => return Err(Unformed::Framing(said)),
        }
    }
    if at.next().is_some() {
        return Err(Unformed::Framing("a message after the ClientKeyExchange"));
    }
    Ok(())
}

/// The server's own certificate in `messages`, a TLS 1.2 client's
/// handshake as [`client_handshake_framing`] holds it: the DER of the first
/// certificate of the server's `Certificate` (RFC 5246 section 7.4.2), the
/// one before its `ServerHelloDone`. What the client's `CertificateVerify`
/// signs takes it in, so a signature over these messages answers only a
/// server that sent this certificate: another server reads another
/// transcript. A holder names the server by it, never by the name an asker
/// gives.
///
/// # Errors
///
/// [`Unformed::Framing`] where `messages` are no client's handshake, the
/// server sent no `Certificate`, or its list is empty or framed otherwise
/// than its length says.
pub fn server_certificate(messages: &[u8]) -> Result<&[u8], Unformed> {
    use message::{CERTIFICATE, SERVER_HELLO_DONE};
    client_handshake_framing(messages)?;
    let mut rest = messages;
    while let Some((&kind, after)) = rest.split_first() {
        let (body, next) = lengthed(after)?;
        if kind == SERVER_HELLO_DONE {
            break;
        }
        if kind == CERTIFICATE {
            let (list, trailing) = lengthed(body)?;
            if !trailing.is_empty() {
                return Err(Unformed::Framing(
                    "the server's certificate list is shorter than its Certificate",
                ));
            }
            let (first, _) = lengthed(list)?;
            if first.is_empty() {
                return Err(Unformed::Framing("the server's Certificate names none"));
            }
            return Ok(first);
        }
        rest = next;
    }
    Err(Unformed::Framing(
        "no Certificate of the server's before its ServerHelloDone",
    ))
}

/// `bytes`' first item, its 24-bit length and that many bytes, and what
/// follows it.
fn lengthed(bytes: &[u8]) -> Result<(&[u8], &[u8]), Unformed> {
    let [a, b, c, ..] = *bytes else {
        return Err(Unformed::Framing("a length cut short"));
    };
    let length = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
    let after = bytes.get(3..).unwrap_or_default();
    if after.len() < length {
        return Err(Unformed::Framing("an item longer than what follows it"));
    }
    Ok(after.split_at(length))
}

atomos_error::error! {
    /// Why a forwarded signature was not made, said whole to OpenSSL's error
    /// queue, which the handshake's error then says: the holder named, then
    /// why.
    #[error("{holder}")]
    #[derive(Debug)]
    struct Unforwarded {
        /// The holder's name.
        holder: String,
        /// Why.
        #[source]
        why: Why,
    }
}

atomos_error::error! {
    /// Why a forwarded signature was not made, of its holder's.
    #[derive(Debug)]
    enum Why {
        /// What OpenSSL asked to have signed is no content of the key's use.
        #[error(transparent)]
        Unformed(#[from] Unformed),
        /// As many of the key's signatures as it asks of its holder at once are
        /// in flight already.
        #[error("{0} signatures of this key are in flight, the most it asks of its holder at once")]
        InFlight(usize),
        /// The holder gave no signature.
        #[error(transparent)]
        Unanswered(Unanswered),
        /// The holder did not answer by the deadline.
        #[error("did not answer within {} s", HOLDER_DEADLINE.as_secs())]
        Silent,
        /// The deadline's alarm could not be set.
        #[error("the deadline of its answer could not be set")]
        Unalarmed(#[source] std::io::Error),
        /// The session's job could not be paused for the holder.
        #[error("the wait for its answer failed")]
        Unwaited(#[source] atomos_openssl::error::ErrorStack),
        /// The session gave its wait up before the holder answered.
        #[error("the session gave its wait up before it answered")]
        Abandoned,
    }
}

/// The Rust side of a [`ForwardingKey`] that OpenSSL's provider calls:
/// reads OpenSSL's input into the typed request of the key's usage, asks
/// the holder, and waits for its answer within the deadline.
struct Forwarder {
    usage: Usage,
    holder: Arc<dyn Holder>,
    /// The digest TLS 1.3 binds the key's curve to.
    curve_digest: SignatureDigest,
    /// How many of its signatures are asked of the holder now.
    in_flight: AtomicUsize,
    /// How many may be.
    most: NonZeroUsize,
}

/// One signature counted in flight, until it is let go.
struct Counted<'a>(&'a AtomicUsize);

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        // Ordering: AcqRel -- the count is all it guards, and a read-modify-write reads
        // the latest count whatever its ordering; the release makes what a signature did
        // before it was let go happen before the next signature that counts it.
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Forwarder {
    /// The request `content` is, signed with `digest`, as the key's usage
    /// reads it.
    fn asked(&self, digest: Asked, content: &[u8]) -> Result<Signing, Unformed> {
        match &self.usage {
            Usage::Tls13(role) => Ok(Signing::CertificateVerify {
                role: *role,
                transcript: read_certificate_verify(*role, content)?,
            }),
            Usage::EapTlsClient12 { server } => {
                client_handshake_framing(content)?;
                Ok(Signing::ClientCertificateVerify12 {
                    server: server.clone(),
                    digest: SignatureDigest::of(digest),
                    messages: content.to_vec(),
                })
            }
        }
    }

    /// The holder's signature of `content`, asked and waited for.
    fn signed(&self, digest: Asked, content: &[u8]) -> Result<Vec<u8>, Why> {
        let signing = self.asked(digest, content)?;
        // Ordering: AcqRel -- as `Counted`'s let-go: the acquire pairs with the release
        // of the signatures let go before this one counts.
        let before = self.in_flight.fetch_add(1, Ordering::AcqRel);
        let _counted = Counted(&self.in_flight);
        if before >= self.most.get() {
            return Err(Why::InFlight(before));
        }
        let connection = self.holder.send(&signing).map_err(Why::Unanswered)?;
        self.awaited(&connection)
    }

    /// The holder's answer on `connection`, waited for until the deadline:
    /// in the session's job where one runs, paused on the connection and
    /// the deadline's alarm; else in the holder's read, bounded by the
    /// deadline.
    fn awaited(&self, connection: &OwnedFd) -> Result<Vec<u8>, Why> {
        let deadline = Instant::now() + HOLDER_DEADLINE;
        let answered = |until| {
            self.holder
                .answer(connection.as_fd(), until)
                .map_err(Why::Unanswered)
        };
        let Some(job) = Job::current() else {
            return answered(Some(deadline))?.ok_or(Why::Silent);
        };
        let alarm = Alarm::set(deadline).map_err(Why::Unalarmed)?;
        loop {
            let descriptors = [connection.as_fd(), alarm.socket.as_fd()];
            let paused = job
                .pause_until_readable(&descriptors)
                .map_err(Why::Unwaited)?;
            if paused == Paused::Abandoned {
                return Err(Why::Abandoned);
            }
            if let Some(signature) = answered(None)? {
                return Ok(signature);
            }
            if alarm.rang() {
                return Err(Why::Silent);
            }
        }
    }
}

impl Forward for Forwarder {
    fn signs_with(&self, digest: Asked) -> bool {
        match self.usage {
            Usage::Tls13(_) => SignatureDigest::of(digest) == self.curve_digest,
            Usage::EapTlsClient12 { .. } => true,
        }
    }

    fn sign(&self, digest: Asked, content: &[u8]) -> Result<Vec<u8>, Unsigned> {
        let named = |why| Unforwarded {
            holder: self.holder.name(),
            why,
        };
        self.signed(digest, content).map_err(|why| Unsigned::Said {
            why: atomos_error::said(&named(why)),
        })
    }
}

/// The deadline of one signature: a socket, read without waiting, that
/// becomes readable at the deadline -- its other end closed then by the
/// process's one thread of deadlines ([`alarms`]) -- so that a job paused
/// on it wakes then. Let go before, its other end is let go with it.
struct Alarm {
    /// The socket.
    socket: UnixStream,
    /// Its number, by which its other end is let go.
    number: u64,
}

/// What the thread of deadlines is asked.
enum Deadline {
    /// An alarm's other end held until its deadline, under its number.
    Set(u64, Instant, UnixStream),
    /// An alarm's other end let go, before its deadline.
    Unset(u64),
}

impl Alarm {
    /// An alarm of `deadline`.
    fn set(deadline: Instant) -> Result<Self, std::io::Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let (socket, ringing) = UnixStream::pair()?;
        socket.set_nonblocking(true)?;
        // Ordering: Relaxed -- a number of its own for each alarm: a read-modify-write
        // hands each caller another, and the number orders no other memory.
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        alarms()?
            .send(Deadline::Set(number, deadline, ringing))
            .map_err(std::io::Error::other)?;
        Ok(Self { socket, number })
    }

    /// Whether it rang: its other end is closed, which a read without
    /// waiting says as its end rather than as nothing yet.
    fn rang(&self) -> bool {
        let read = (&self.socket).read(&mut [0]);
        !matches!(read, Err(error) if error.kind() == ErrorKind::WouldBlock)
    }
}

impl Drop for Alarm {
    /// Its other end let go too; the thread of deadlines, whose channel
    /// never closes, is asked to.
    fn drop(&mut self) {
        let unset = alarms().map(|alarms| alarms.send(Deadline::Unset(self.number)));
        drop(unset);
    }
}

/// The way to the process's one thread of deadlines, started by the first
/// forwarding key made: each alarm's other end held there until its
/// deadline or until the alarm is let go, then closed.
fn alarms() -> Result<mpsc::Sender<Deadline>, std::io::Error> {
    static ALARMS: Mutex<Option<mpsc::Sender<Deadline>>> = Mutex::new(None);
    let mut alarms = ALARMS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(sender) = alarms.as_ref() {
        return Ok(sender.clone());
    }
    let (sender, asked) = mpsc::channel();
    std::thread::Builder::new()
        .name("tls-deadlines".to_owned())
        .spawn(move || ringing(&asked))?;
    Ok(alarms.insert(sender).clone())
}

/// The thread of deadlines: each alarm's other end held until its
/// deadline, or until it is unset, then let go, which closes it. Its
/// channel's sender is kept for the process's life, so the channel never
/// closes.
fn ringing(asked: &mpsc::Receiver<Deadline>) {
    let mut held: BTreeMap<u64, (Instant, UnixStream)> = BTreeMap::new();
    loop {
        let now = Instant::now();
        let next = held
            .values()
            .map(|(at, _)| at.saturating_duration_since(now));
        match asked.recv_timeout(next.min().unwrap_or(Duration::MAX)) {
            Ok(Deadline::Set(number, at, ringing)) => {
                held.insert(number, (at, ringing));
            }
            Ok(Deadline::Unset(number)) => {
                held.remove(&number);
            }
            Err(_) => {}
        }
        let now = Instant::now();
        held.retain(|_, (at, _)| *at > now);
    }
}

#[cfg(test)]
mod tests;
