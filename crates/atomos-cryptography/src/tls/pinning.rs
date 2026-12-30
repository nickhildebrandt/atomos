// SPDX-License-Identifier: Apache-2.0

//! A peer taken by its key alone, one way for both clients that take one:
//! a device of the local network by the fingerprint a person confirmed
//! ([`super::Device`], decision 0224), and a machine's receiver by the key
//! its project made for it ([`super::Pinned`], decision 0098). Neither
//! peer is certified by anyone: its own certificate is a wrapper of its
//! key, and the key is all that is judged, as DANE-EE takes a server (RFC
//! 7671 section 5.1).
//!
//! - **No chain.** The peer's own certificate is judged in place of
//!   OpenSSL's verification of a chain (`SSL_CTX_set_cert_verify_callback(3)`;
//!   decision 0261 item 10): no chain is built, and no certificate the peer
//!   sends above its own is verified, whatever they hold (archreview-r91
//!   R91-9; CVE-2026-120664, the quadratic check of RFC 3779's extensions
//!   that a verification walking the chain reaches). Nothing a stranger
//!   sent reaches the chain's parsers, whatever a later edit of the
//!   judgement passes over.
//! - **One refusal.** A key that is not the one expected is refused as a
//!   certificate not accepted: the peer is told `certificate_unknown`
//!   (RFC 9846 section 6.2: "some other (unspecified) issue arose in
//!   processing the certificate, rendering it unacceptable"). The
//!   certificate is sound, only its key is not the one known, which
//!   neither `bad_certificate` says -- corrupt or badly signed -- nor
//!   `unknown_ca` -- an authority not found -- nor `handshake_failure` --
//!   no parameters agreed; and `access_denied` is access control applied
//!   to a peer authenticated, where this peer is not. The verify result is
//!   [`X509VerifyResult::RPK_UNTRUSTED`], what OpenSSL's own verification
//!   answers of a raw public key (RFC 7250) it does not trust -- the same
//!   judgement by a key alone -- which libssl's table of alerts does not
//!   list, and tells by its default, `certificate_unknown` (norms-r17-5;
//!   the tests read the alert at the peer, should a later OpenSSL list
//!   it).
//! - **The register asked.** Where the client checks revocation
//!   (decision 0415 item 6), the key held is asked of the register's
//!   standing in the same judgement, once it is the key expected: a key
//!   the register holds withdrawn is refused as a revoked certificate is,
//!   `X509_V_ERR_CERT_REVOKED`, and the handshake ends. A peer taken by
//!   its key has no chain to ask the list of; its key is all there is to
//!   ask. A device of the local network asks nothing: no register knows it.
//! - **One bound.** The handshake message that carries the peer's
//!   certificates may hold [`CERTIFICATES`] bytes beyond its header; a
//!   longer one is refused by its header, before a certificate in it is
//!   decoded (archreview-r145 R145-6). One certificate is all that is
//!   judged, and the largest a peer signs its handshake with in TLS 1.3
//!   under OpenSSL's schemes -- ML-DSA-87's, a key of 2,592 bytes signed
//!   in 4,627 (FIPS 204, table 2), about 7.5 KB signed by its own kind --
//!   fits twice: its own and an issuer of its kind, which a device of a
//!   company's authority sends beside it. A certificate an issuer signed
//!   with a larger signature -- SLH-DSA's, up to 49,856 bytes (FIPS 205)
//!   -- does not fit, and its peer is refused unread.

use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use atomos_openssl::error::ErrorStack;
use atomos_openssl::ex_data::Index;
use atomos_openssl::ssl::{
    ConnectConfiguration, Ssl, SslConnector, SslContextBuilder, SslVerifyMode,
};
use atomos_openssl::x509::{X509Ref, X509StoreContext, X509StoreContextRef, X509VerifyResult};

use super::revocation::{self, Revocation, Slot};
use super::{Error, Fingerprint, unmade};

/// The most bytes the handshake message that carries a peer's
/// certificates may hold beyond its header: 2^14, as many as one record's
/// plaintext carries (RFC 9846 section 5.1).
pub(super) const CERTIFICATES: u32 = 1 << 14;

/// The key a peer is expected to show, as DANE-EE's selector `1` (the
/// `SubjectPublicKeyInfo`) takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Expected {
    /// None yet: a device no person has confirmed. Every key is refused,
    /// and what it showed handed back for a person to compare.
    Unconfirmed,
    /// The SHA-256 of the `SubjectPublicKeyInfo`, DANE-EE's `3 1 1`: a
    /// device's [`Fingerprint`].
    Digest(Fingerprint),
    /// The `SubjectPublicKeyInfo` itself, DER, byte for byte, DANE-EE's
    /// `3 1 0`: a machine's [`super::Pin`].
    Key(Vec<u8>),
}

impl Expected {
    /// Whether `spki`, a `SubjectPublicKeyInfo` in DER, is the key.
    fn holds(&self, spki: &[u8]) -> bool {
        match self {
            Self::Unconfirmed => false,
            Self::Digest(fingerprint) => Fingerprint::of(spki) == *fingerprint,
            Self::Key(key) => spki == key.as_slice(),
        }
    }
}

/// What a peer refused by its key showed: its own certificate's key and
/// the whole certificate's SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Shown {
    /// The certificate's `SubjectPublicKeyInfo`, DER.
    pub(super) spki: Vec<u8>,
    /// The SHA-256 of the whole certificate, DER.
    pub(super) certificate: [u8; 32],
}

/// One connection's judgement of its peer: the key expected, and what the
/// peer showed where it was refused. Each session keeps its own, which its
/// context's verification finds through the session.
pub(super) struct Judgement {
    /// The key expected.
    expected: Expected,
    /// What the peer showed, where its key was refused.
    refused: Mutex<Option<Shown>>,
    /// What the key held is asked of, where it is asked.
    asked: Option<Arc<dyn Revocation>>,
    /// What asking it found.
    standing: Slot,
}

impl std::fmt::Debug for Judgement {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Judgement")
            .field("expected", &self.expected)
            .field("refused", &self.refused)
            .field("asked", &self.asked.is_some())
            .finish_non_exhaustive()
    }
}

impl Judgement {
    /// The key it expects: what a refusal names as the one known.
    pub(super) fn expected(&self) -> &Expected {
        &self.expected
    }

    /// What asking the register of the key held found: none where
    /// nothing was asked, or no key was held.
    pub(super) fn standing(&self) -> &Slot {
        &self.standing
    }

    /// What the peer showed, where its key was refused, taken.
    pub(super) fn refused(&self) -> Option<Shown> {
        self.refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Whether `certificate`, the peer's own, holds the key expected; what
    /// it showed kept where it does not. A certificate with no key that
    /// reads -- or none -- holds none, and keeps nothing.
    fn judge(&self, certificate: Option<&X509Ref>) -> bool {
        let shown = certificate.and_then(|certificate| {
            let spki = certificate.public_key().ok()?.public_key_to_der().ok()?;
            let whole = certificate.to_der().ok()?;
            Some(Shown {
                spki,
                certificate: crate::digest::content(&whole),
            })
        });
        let held = shown
            .as_ref()
            .is_some_and(|shown| self.expected.holds(&shown.spki));
        if !held {
            *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = shown;
        }
        held
    }

    /// Whether the key of `context`'s certificate, the peer's own and held,
    /// stands in the register the session asks: refused as revoked where
    /// the register holds it withdrawn ([`revocation::keyed`]), and as the
    /// application's where its key does not read; standing where nothing
    /// is asked.
    fn stands(&self, context: &mut X509StoreContextRef) -> Result<(), X509VerifyResult> {
        let Some(source) = &self.asked else {
            return Ok(());
        };
        let spki = context
            .certificate()
            .and_then(|certificate| certificate.public_key().ok())
            .and_then(|key| key.public_key_to_der().ok())
            .ok_or(X509VerifyResult::APPLICATION_VERIFICATION)?;
        let key = revocation::key_of(&spki);
        if revocation::keyed(&**source, key, context, &self.standing) {
            Ok(())
        } else {
            Err(X509VerifyResult::CERT_REVOKED)
        }
    }
}

/// The index of the slot a session keeps its [`Judgement`] in, made once
/// for the program.
static JUDGEMENT: OnceLock<Index<Ssl, Arc<Judgement>>> = OnceLock::new();

/// The index of the slot a session keeps its [`Judgement`] in.
///
/// # Errors
///
/// OpenSSL's, where it cannot make the index (out of memory).
fn judgement_index() -> Result<Index<Ssl, Arc<Judgement>>, ErrorStack> {
    if let Some(index) = JUDGEMENT.get() {
        return Ok(*index);
    }
    // Two threads here at once make two indexes, and one is never used: an
    // unused slot, which costs nothing.
    let made = Ssl::new_ex_index::<Arc<Judgement>>()?;
    Ok(*JUDGEMENT.get_or_init(|| made))
}

/// The verification of a peer taken by its key alone, in place of
/// OpenSSL's: the peer's own certificate judged by the judgement of the
/// session `context` verifies for, and nothing else read; a refusal --
/// [`X509VerifyResult::RPK_UNTRUSTED`], told as `certificate_unknown` --
/// where its key is not the one expected, and where the session keeps no
/// judgement, which has no key to take it by. A key held is then asked of
/// the register where the session asks it ([`Judgement::stands`]).
fn verified(context: &mut X509StoreContextRef) -> Result<(), X509VerifyResult> {
    let judgement = X509StoreContext::ssl_index()
        .ok()
        .and_then(|index| context.ex_data(index))
        .zip(judgement_index().ok())
        .and_then(|(session, index)| session.ex_data(index))
        .cloned();
    match judgement {
        Some(judgement) if judgement.judge(context.certificate()) => judgement.stands(context),
        _ => Err(X509VerifyResult::RPK_UNTRUSTED),
    }
}

/// `builder` set to take its peer by its key alone: its verification of
/// the peer [`verified`]'s in place of OpenSSL's, the peer verified --
/// [`SslVerifyMode::PEER`], under which a refusal ends the handshake --
/// and the peer's certificates bounded by [`CERTIFICATES`]. No authority
/// is trusted -- the context's store is empty, and nothing is put in it.
pub(super) fn by_key(builder: &mut SslContextBuilder) {
    builder.set_verify(SslVerifyMode::PEER);
    builder.set_cert_verify_callback(verified);
    builder.set_max_cert_list(CERTIFICATES);
}

/// A session of `connector` -- one [`by_key`] set up -- that takes its
/// peer by `expected`, and asks the key held of `asked` where it is given:
/// the session, and its judgement, which it keeps for its context's
/// verification to find. The peer's name is neither checked
/// nor sent -- none is given OpenSSL to check, so that a name it could not
/// take as one, a NUL in it, fails no handshake, and no server name
/// indication says in the clear which peer is asked.
///
/// # Errors
///
/// [`Error::Unmade`] where OpenSSL would not configure it.
pub(super) fn session(
    connector: &SslConnector,
    expected: Expected,
    asked: Option<Arc<dyn Revocation>>,
) -> Result<(ConnectConfiguration, Arc<Judgement>), Error> {
    let mut configured = connector.configure().map_err(unmade)?;
    configured.set_verify_hostname(false);
    configured.set_use_server_name_indication(false);
    let judgement = Arc::new(Judgement {
        expected,
        refused: Mutex::new(None),
        asked,
        standing: Slot::default(),
    });
    let index = judgement_index().map_err(unmade)?;
    configured
        .set_ex_data(index, Arc::clone(&judgement))
        .map_err(unmade)?;
    Ok((configured, judgement))
}

#[cfg(test)]
pub(in crate::tls) mod tests {
    use std::io::Read as _;
    use std::net::TcpStream;

    use atomos_openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
    use atomos_openssl::hash::MessageDigest;
    use atomos_openssl::pkey::{KeyType, PKey, Private};
    use atomos_openssl::ssl::{SslConnector, SslMethod, Unshared};
    use atomos_openssl::x509::{X509, X509Extension, X509NameBuilder, X509VerifyResult};
    use atomos_testkit::timeout::Timeout;

    use super::super::device::tests::{AUTHORITY, above, peer};
    use super::super::mutual::tests::credential;
    use super::super::{Device, Error, Exceptions, Fingerprint, Pin, Pinned, Uninterrupted};
    use super::{CERTIFICATES, Expected, by_key, session, verified};
    use crate::policy::Peer;

    /// `certificate_unknown` (RFC 9846 section 6.2), as a peer is told it.
    const CERTIFICATE_UNKNOWN: Unshared = Unshared::Alert(46);

    /// `handshake_failure` (RFC 9846 section 6.2), as a peer is told it.
    const HANDSHAKE_FAILURE: Unshared = Unshared::Alert(40);

    /// `illegal_parameter` (RFC 9846 section 6.2): what OpenSSL tells a
    /// peer whose handshake message is longer than the bound for it.
    const ILLEGAL_PARAMETER: Unshared = Unshared::Alert(47);

    /// The bytes of the handshake message that carries a TLS 1.3 server's
    /// certificates beyond its entries (RFC 9846 section 4.5.1): the
    /// request context's length (1), empty, and the list's (3).
    const LIST: usize = 1 + 3;

    /// The bytes of an entry of that message beyond its certificate's DER:
    /// the certificate's length (3) and its extensions' (2), none.
    const ENTRY: usize = 3 + 2;

    /// The length of the handshake message that carries `certificates`,
    /// beyond its header: what the bound holds.
    pub(in crate::tls) fn message_length(certificates: &[&X509]) -> usize {
        let entries: usize = certificates
            .iter()
            .map(|certificate| certificate.to_der().expect("its DER").len() + ENTRY)
            .sum();
        LIST + entries
    }

    /// A connection to the loopback's `port`.
    fn connected(port: u16) -> Uninterrupted<TcpStream> {
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        Uninterrupted::new(stream, Timeout::Answer.duration())
    }

    /// What `spoken` makes of a connection to the loopback's `port`. Where
    /// it fails, the connection is read to its end before it is closed: a
    /// connection closed with bytes unread is reset (RFC 1122 section
    /// 4.2.2.13), and a peer still writing its flight when the reset comes
    /// -- a list longer than the loopback's buffers hold on a busy machine
    /// -- is told the reset, never reading the alert it was sent first.
    /// Read to its end, the peer writes its whole flight, reads the alert,
    /// and closes the connection itself.
    fn heard<T, E>(
        port: u16,
        spoken: impl for<'stream> FnOnce(Uninterrupted<&'stream TcpStream>) -> Result<T, E>,
    ) -> Result<T, E> {
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        let said = spoken(Uninterrupted::new(&stream, Timeout::Answer.duration()));
        if said.is_err() {
            // Up to the peer's close, or the bound on an answer: what the
            // read ends with is the peer's to say, and it says it.
            let _ = std::io::copy(
                &mut Uninterrupted::new(&stream, Timeout::Answer.duration()),
                &mut std::io::sink(),
            );
        }
        said
    }

    /// A key of P-384, the one curve a machine's pin is of.
    pub(in crate::tls) fn p384() -> PKey<Private> {
        let curve =
            atomos_openssl::ec::EcGroup::from_curve_name(atomos_openssl::nid::Nid::SECP384R1)
                .expect("P-384");
        PKey::generate_ec(&curve).expect("a key")
    }

    /// The DER of `key`'s `SubjectPublicKeyInfo`.
    fn spki(key: &PKey<Private>) -> Vec<u8> {
        key.public_key_to_der().expect("its public half")
    }

    /// A certificate named `name` of `key`, signed by `signer` and naming
    /// `issuer` -- its own name where `signer` is `key` -- valid a day,
    /// carrying `padding` bytes in a non-critical extension of RFC 5612's
    /// example number, to make it as long as a test needs.
    fn certified(
        (name, issuer): (&str, &str),
        key: &PKey<Private>,
        signer: &PKey<Private>,
        padding: usize,
    ) -> X509 {
        let named = |common: &str| {
            let mut name = X509NameBuilder::new().expect("a name");
            name.append_entry_by_nid(atomos_openssl::nid::Nid::COMMONNAME, common)
                .expect("its common name");
            name.build().expect("the name")
        };
        let mut certificate = X509::builder().expect("a certificate");
        certificate.set_version(2).expect("version 3");
        certificate
            .set_subject_name(&named(name))
            .expect("its name");
        certificate
            .set_issuer_name(&named(issuer))
            .expect("its issuer");
        certificate.set_pubkey(key).expect("its key");
        let made = Asn1Time::days_from_now(0).expect("now");
        let ends = Asn1Time::days_from_now(1).expect("tomorrow");
        certificate.set_not_before(&made).expect("from now");
        certificate.set_not_after(&ends).expect("until tomorrow");
        if padding > 0 {
            let padded = X509Extension::new_from_der(
                &Asn1Object::from_str("1.3.6.1.4.1.32473.2").expect("an object identifier"),
                false,
                &Asn1OctetString::new_from_bytes(&vec![0; padding]).expect("its value"),
            );
            certificate
                .append_extension(padded.expect("an extension"))
                .expect("added");
        }
        let digest = if signer.ec_curve().is_some() {
            MessageDigest::sha384()
        } else {
            MessageDigest::null()
        };
        certificate.sign(signer, digest).expect("signed");
        certificate.build()
    }

    /// A certificate of `key`, signed by it, whose DER is `length` bytes
    /// long: padded until it is.
    fn sized(key: &PKey<Private>, length: usize) -> X509 {
        let mut padding = 0;
        (0..64)
            .find_map(|_| {
                let made = certified(("peer", "peer"), key, key, padding);
                let made_length = made.to_der().expect("its DER").len();
                // An ECDSA signature's length moves by a byte or two from
                // one signing to the next, and the padding's own length
                // octets with it: aim again from where this one landed.
                padding = (padding + length)
                    .checked_sub(made_length)
                    .expect("not too long");
                (made_length == length).then_some(made)
            })
            .expect("a certificate of the length in 64 signings")
    }

    /// The two clients that take a peer by its key alone.
    #[derive(Debug, Clone, Copy)]
    enum Form {
        /// A device of the local network's ([`Device`]).
        Device,
        /// A machine's receiver's ([`Pinned`]).
        Pinned,
    }

    /// The forms, for a test of both.
    const FORMS: [Form; 2] = [Form::Device, Form::Pinned];

    /// What a client of `form` taking its peer by `key` is told by the peer
    /// at `port`: what the peer said, or the error.
    fn asked(form: Form, key: &PKey<Private>, port: u16) -> Result<String, Error> {
        heard(port, |connection| {
            let mut stream = match form {
                Form::Device => Device::excepting(&Exceptions::none())?.connect(
                    "peer",
                    connection,
                    Some(Fingerprint::of(&spki(key))),
                )?,
                Form::Pinned => {
                    let pem =
                        String::from_utf8(key.public_key_to_pem().expect("PEM")).expect("text");
                    let pin = Pin::read(&pem)?;
                    Pinned::new(
                        &pin,
                        &credential(1, "update:gw"),
                        crate::tls::revocation::tests::unchecked(),
                    )?
                    .connect("peer", connection)?
                }
            };
            let mut said = String::new();
            stream.read_to_string(&mut said).expect("its word");
            Ok(said)
        })
    }

    /// Whether `error` is a refusal of the peer's key, as `form` says one.
    fn refused_by_key(form: Form, error: &Error) -> bool {
        match form {
            Form::Device => matches!(error, Error::Changed { .. }),
            Form::Pinned => matches!(error, Error::Impostor { .. }),
        }
    }

    /// Verifies: REQ-CRYPTO-283. Technique: partition. Oracle: specification.
    ///
    /// The key expected is held to the key shown: the whole
    /// `SubjectPublicKeyInfo` byte for byte, its SHA-256, and nothing where
    /// no person confirmed one.
    #[test]
    fn the_key_expected_holds_its_own_spki_alone() {
        let (one, other) = (spki(&p384()), spki(&p384()));
        assert!(Expected::Key(one.clone()).holds(&one));
        assert!(!Expected::Key(one.clone()).holds(&other));
        assert!(!Expected::Key(one.clone()).holds(&one[..one.len() - 1]));
        assert!(Expected::Digest(Fingerprint::of(&one)).holds(&one));
        assert!(!Expected::Digest(Fingerprint::of(&one)).holds(&other));
        assert!(!Expected::Unconfirmed.holds(&one));
    }

    /// A judgement expecting `expected`, nothing refused yet.
    fn judging(expected: Expected) -> super::Judgement {
        super::Judgement {
            expected,
            refused: std::sync::Mutex::new(None),
            asked: None,
            standing: super::Slot::default(),
        }
    }

    /// `certificate`'s DER with its key's algorithm, `id-ecPublicKey`
    /// (1.2.840.10045.2.1), made one nobody knows (1.2.840.10045.2.127):
    /// a certificate that reads, whose key does not.
    fn unkeyed(certificate: &X509) -> X509 {
        const EC_PUBLIC_KEY: [u8; 9] = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        let mut der = certificate.to_der().expect("its DER");
        let at = der
            .windows(EC_PUBLIC_KEY.len())
            .position(|bytes| bytes == EC_PUBLIC_KEY)
            .expect("its key's algorithm");
        der[at + EC_PUBLIC_KEY.len() - 1] = 0x7f;
        X509::from_der(&der).expect("read by OpenSSL")
    }

    /// Verifies: REQ-CRYPTO-283. Technique: partition. Oracle: specification.
    ///
    /// A judgement holds the certificate of the key expected and keeps
    /// nothing; refuses another, keeping what it showed -- its key and the
    /// whole certificate's SHA-256 -- for the refusal to name; and refuses,
    /// keeping nothing, where there is no certificate, or one whose key
    /// does not read: there is no key to take the peer by, and none to
    /// name. The brief's peer with no certificate is held here, at the
    /// judgement: no handshake can bring one to it, as a TLS 1.3 server
    /// that has none ends its own handshake before it sends a list, and a
    /// client given an empty list ends the handshake before any
    /// verification (RFC 9846 section 4.5.1.3; OpenSSL's `ssl_cert.c`).
    #[test]
    fn a_judgement_keeps_what_a_refused_peer_showed_and_nothing_else() {
        let key = p384();
        let certificate = certified(("peer", "peer"), &key, &key, 0);
        let held = judging(Expected::Key(spki(&key)));
        assert!(held.judge(Some(&*certificate)));
        assert_eq!(held.refused(), None);
        let other = judging(Expected::Digest(Fingerprint::of(&spki(&p384()))));
        assert!(!other.judge(Some(&*certificate)));
        let whole = certificate.to_der().expect("its DER");
        assert_eq!(
            other.refused(),
            Some(super::Shown {
                spki: spki(&key),
                certificate: crate::digest::content(&whole),
            })
        );
        assert_eq!(other.refused(), None, "taken once");
        let unconfirmed = judging(Expected::Unconfirmed);
        assert!(!unconfirmed.judge(Some(&*certificate)));
        assert!(unconfirmed.refused().is_some());
        for nothing in [None, Some(unkeyed(&certificate))] {
            let judgement = judging(Expected::Key(spki(&key)));
            assert!(!judgement.judge(nothing.as_deref()));
            assert_eq!(judgement.refused(), None);
        }
        assert!(unkeyed(&certificate).public_key().is_err(), "no key reads");
    }

    /// Verifies: REQ-CRYPTO-283. Technique: partition. Oracle: specification.
    ///
    /// A peer that answers with another key is refused by both forms as a
    /// certificate not accepted: the peer is told `certificate_unknown`
    /// (norms-r17-5, RFC 9846 section 6.2), the same alert from both. The
    /// twin, a verification whose refusal is left as OpenSSL says an
    /// application's, tells the same peer `handshake_failure`: the peer's
    /// own word tells the two apart.
    #[test]
    fn a_key_refused_is_told_to_the_peer_as_a_certificate_not_accepted() {
        for form in FORMS {
            let key = p384();
            let leaf = certified(("peer", "peer"), &key, &key, 0);
            let (port, answered) = peer(&leaf, &key, &[]);
            let refused = asked(form, &p384(), port).expect_err("refused");
            assert!(refused_by_key(form, &refused), "{form:?}: {refused:?}");
            assert_eq!(
                answered.join().expect("the peer"),
                Err(Some(CERTIFICATE_UNKNOWN)),
                "{form:?}"
            );
            // The same peer spoken to by the key it shows.
            let (port, answered) = peer(&leaf, &key, &[]);
            assert_eq!(asked(form, &key, port).expect("spoken to"), "ok");
            assert_eq!(answered.join().expect("the peer"), Ok(()));
        }
        // The twin: the refusal left to OpenSSL's word for an
        // application's verification.
        let key = p384();
        let leaf = certified(("peer", "peer"), &key, &key, 0);
        let (port, answered) = peer(&leaf, &key, &[]);
        let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a client");
        super::super::spoken(&mut builder, Peer::Own.tls()).expect("spoken");
        builder.set_cert_verify_callback(|_| Err(X509VerifyResult::APPLICATION_VERIFICATION));
        let (configured, _) =
            session(&builder.build(), Expected::Key(spki(&p384())), None).expect("a session");
        let refused = heard(port, |connection| {
            configured
                .connect("peer", connection)
                .map(drop)
                .map_err(drop)
        });
        assert!(refused.is_err());
        assert_eq!(
            answered.join().expect("the peer"),
            Err(Some(HANDSHAKE_FAILURE))
        );
    }

    /// Verifies: REQ-CRYPTO-284. Technique: boundary. Oracle: specification.
    ///
    /// The handshake message that carries a peer's certificates is bounded
    /// by [`CERTIFICATES`] for both forms: a leaf as long as the bound
    /// admits is taken by its key, one a byte longer refused by the
    /// message's header -- the peer told `illegal_parameter`, never
    /// refused by its key, which is not read (archreview-r145 R145-6).
    #[test]
    fn a_leaf_as_long_as_the_bound_admits_is_taken_and_one_a_byte_longer_is_not_read() {
        let bound = usize::try_from(CERTIFICATES).expect("a length");
        for form in FORMS {
            let key = p384();
            let leaf = sized(&key, bound - LIST - ENTRY);
            let (port, answered) = peer(&leaf, &key, &[]);
            assert_eq!(
                asked(form, &key, port).expect("spoken to"),
                "ok",
                "{form:?}"
            );
            assert_eq!(answered.join().expect("the peer"), Ok(()));
            let leaf = sized(&key, bound - LIST - ENTRY + 1);
            let (port, answered) = peer(&leaf, &key, &[]);
            // Asked by another key: were the certificate read, the key
            // would be refused.
            let refused = asked(form, &p384(), port).expect_err("refused");
            assert!(
                matches!(refused, Error::Unmet { .. }),
                "{form:?}: {refused:?}"
            );
            assert_eq!(
                answered.join().expect("the peer"),
                Err(Some(ILLEGAL_PARAMETER)),
                "{form:?}"
            );
        }
    }

    /// Verifies: REQ-CRYPTO-284. Technique: boundary. Oracle: specification.
    ///
    /// A peer that sends its own certificate and a hundred issuers above it
    /// is refused before any of them is decoded: its key is never judged
    /// (the judgement keeps nothing it showed), and it is told
    /// `illegal_parameter`. The twin -- the same verification without the
    /// bound, OpenSSL's 100 KiB in its place -- reads the list and judges
    /// the key.
    #[test]
    fn a_hundred_issuers_are_refused_before_a_certificate_is_decoded() {
        let key = p384();
        let leaf = certified(("peer", "issuer 0"), &key, &key, 0);
        let chain: Vec<X509> = (0..100).map(|depth| above(depth, AUTHORITY)).collect();
        let length = message_length(&chain.iter().chain([&leaf]).collect::<Vec<_>>());
        assert!(
            length > usize::try_from(CERTIFICATES).expect("a length"),
            "{length}"
        );
        let judged = |bounded: bool| {
            let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a client");
            super::super::spoken(&mut builder, Peer::Own.tls()).expect("spoken");
            if bounded {
                by_key(&mut builder);
            } else {
                builder.set_cert_verify_callback(verified);
            }
            let (port, answered) = peer(&leaf, &key, &chain);
            let (configured, judgement) =
                session(&builder.build(), Expected::Key(spki(&p384())), None).expect("a session");
            let refused = heard(port, |connection| {
                configured
                    .connect("peer", connection)
                    .map(drop)
                    .map_err(drop)
            });
            assert!(refused.is_err());
            (
                judgement.refused().is_some(),
                answered.join().expect("the peer"),
            )
        };
        assert_eq!(judged(true), (false, Err(Some(ILLEGAL_PARAMETER))));
        assert_eq!(judged(false), (true, Err(Some(CERTIFICATE_UNKNOWN))));
    }

    /// Verifies: REQ-CRYPTO-284. Technique: boundary. Oracle: specification.
    ///
    /// The bound holds the largest certificate TLS 1.3 carries twice: a
    /// device's own of ML-DSA-87 (FIPS 204) and the issuer of its kind it
    /// sends beside it are taken.
    #[test]
    fn a_device_of_ml_dsa_87_and_its_issuer_fit_the_bound() {
        let issuer_key = PKey::private_key_from_seed(KeyType::ML_DSA_87, &[1; 32]).expect("a key");
        let key = PKey::private_key_from_seed(KeyType::ML_DSA_87, &[2; 32]).expect("a key");
        let issuer = certified(("issuer", "issuer"), &issuer_key, &issuer_key, 0);
        let leaf = certified(("peer", "issuer"), &key, &issuer_key, 0);
        let length = message_length(&[&leaf, &issuer]);
        let bound = usize::try_from(CERTIFICATES).expect("a length");
        assert!(bound / 2 < length && length <= bound, "{length}");
        let (port, answered) = peer(&leaf, &key, &[issuer]);
        let said = Device::excepting(&Exceptions::none())
            .and_then(|device| {
                device.connect("peer", connected(port), Some(Fingerprint::of(&spki(&key))))
            })
            .map(|mut stream| {
                let mut said = String::new();
                stream.read_to_string(&mut said).map(|_| said)
            });
        assert_eq!(said.expect("spoken to").expect("its word"), "ok");
        assert_eq!(answered.join().expect("the peer"), Ok(()));
    }
}
