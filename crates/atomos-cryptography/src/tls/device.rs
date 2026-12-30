// SPDX-License-Identifier: Apache-2.0

//! A device of the local network that certifies itself -- a scanner's
//! self-signed certificate -- taken by the key a person confirmed it by
//! (decision 0224; desktop-quality DQ-14, SC-14).
//!
//! A scanner is no server of the world's: no authority certifies it, its
//! name is an address the network handed it, and its certificate is one it
//! made itself. A chain and a host name prove nothing there, so neither is
//! checked, and no server name is sent. What is checked is the key: the
//! SHA-256 of the certificate's `SubjectPublicKeyInfo`, as DANE-EE's
//! `3 1 1` takes a server (RFC 7671 section 5.1) -- a [`Fingerprint`].
//!
//! The device's own certificate is judged as every peer taken by its key
//! alone is ([`super::pinning`]): in place of OpenSSL's verification of a
//! chain, none built and no certificate above its own verified, whatever
//! they hold (archreview-r91 R91-9; CVE-2026-120664); a key refused told
//! as `certificate_unknown`; and its certificates bounded to one record's
//! plaintext, a longer list refused before any of it is read.
//!
//! - **A device not yet confirmed** is never spoken to: the handshake is
//!   ended at the certificate, and what it showed is handed back
//!   ([`Error::Unconfirmed`]), for a person to compare with what the
//!   device's own panel or page says before it is pinned -- in each form a
//!   person meets: the fingerprint as this client writes it, the key's
//!   SHA-256 in colon-separated hex (what Chrome shows as a certificate's
//!   public key), and the whole certificate's SHA-256 in colon-separated
//!   hex (what Firefox and a device's own web page show). The key is what
//!   is pinned, so that a certificate the device renews for the same key
//!   is still the device; the certificate's hash is shown because it is
//!   what a device most often shows. Trust on first
//!   use without a person would take whoever answers first.
//! - **A device confirmed** is taken by that fingerprint alone, and one that
//!   answers with another key is refused before a byte is sent to it
//!   ([`Error::Changed`]): another device in its place, or the same device
//!   reset -- which a person confirms again.
//!
//! A device is a server that is not atomos's: it is asked as every such
//! server is ([`crate::policy::Peer::Foreign`], decision 0066 as amended on
//! 2026-12-27) -- TLS 1.3 alone, the highest post-quantum exchange listed
//! and the middle one's share sent, nothing older. Many scanners speak TLS
//! 1.2 at the most, and few have a post-quantum exchange: DQ-14 makes TLS
//! 1.2 to a scanner, as plain HTTP, an exception the configuration declares
//! for a named peer (roadmap M22.97), never this client's default -- the
//! declared exception's one form (Q-412), which that row carries to the
//! devices.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::str::FromStr;
use std::sync::Arc;

use atomos_openssl::ssl::{ConnectConfiguration, SslConnector};

use super::pinning::{self, Expected, Judgement, Shown};
use super::{Error, Exceptions, Stream, builder, unmade};
use crate::policy::{Allowance, Peer};

/// The fingerprint of a device's key: the SHA-256 of its certificate's
/// `SubjectPublicKeyInfo`, DER-encoded. Written as OpenSSH writes a key's,
/// `SHA256:` and the digest in base64 without padding -- what a person
/// compares, and what the scan service keeps.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// The fingerprint of `spki`, a `SubjectPublicKeyInfo` in DER.
    #[must_use]
    pub fn of(spki: &[u8]) -> Self {
        Self(crate::digest::standard(
            crate::digest::Standard::SpkiPin,
            spki,
        ))
    }

    /// The digest in colon-separated hex, `AB:CD:...`: how a browser
    /// writes a certificate's public key's SHA-256.
    #[must_use]
    pub fn hex(&self) -> String {
        atomos_hexadecimal::encode_upper_separated(self.0, ':')
    }
}

/// What a device presented in its handshake, in each form a person meets
/// it: its key, and the SHA-256 of its whole certificate (DER).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Presented {
    /// Its key's fingerprint: `SHA256:` and base64 as written, the
    /// colon-separated hex of a browser's "public key SHA-256" by
    /// [`Fingerprint::hex`].
    pub key: Fingerprint,
    /// The SHA-256 of the whole certificate.
    pub certificate: [u8; 32],
}

impl Presented {
    /// What a device refused by its key showed, in each form a person
    /// meets it.
    fn of(shown: &Shown) -> Self {
        Self {
            key: Fingerprint::of(&shown.spki),
            certificate: shown.certificate,
        }
    }

    /// The certificate's SHA-256 in colon-separated hex, as Firefox and a
    /// device's own web page write a certificate's fingerprint.
    #[must_use]
    pub fn certificate_hex(&self) -> String {
        atomos_hexadecimal::encode_upper_separated(self.certificate, ':')
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SHA256:{}",
            crate::base64::encode_unpadded(&self.0)
        )
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Fingerprint({self})")
    }
}

/// A text that is no fingerprint: not `SHA256:` and 43 characters of
/// base64 that hold 32 bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is no fingerprint of a key: SHA256: and 43 characters of base64 are")]
pub struct Unfingerprinted(pub String);

impl FromStr for Fingerprint {
    type Err = Unfingerprinted;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let refused = || Unfingerprinted(text.to_owned());
        let digits = text.strip_prefix("SHA256:").ok_or_else(refused)?;
        // The canonical unpadded base64 of 32 bytes alone: of the four
        // writings of the last character, the reader takes the one this type
        // writes.
        let bytes = crate::base64::decode_unpadded(digits).map_err(|_| refused())?;
        let digest: [u8; 32] = bytes.try_into().map_err(|_| refused())?;
        Ok(Self(digest))
    }
}

/// A client of the devices of the local network: the policy's client
/// profile, no authority trusted, each device taken by the fingerprint a
/// person confirmed -- a device a declared exception names asked as it
/// allows.
pub struct Device {
    connector: SslConnector,
    /// The application protocols it offers by ALPN, as the list writes
    /// them: none where it offers none.
    offered: Option<Vec<u8>>,
    /// The exceptions it applies, and for each allowance one of them gives
    /// the connection a device it names is asked by.
    excepted: (Exceptions, BTreeMap<Allowance, SslConnector>),
}

impl fmt::Debug for Device {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Device").finish_non_exhaustive()
    }
}

impl Device {
    /// The client, asking each device the machine's declared exceptions
    /// name ([`Exceptions::machine`]) as its exception allows.
    ///
    /// # Errors
    ///
    /// [`Error::Unexcepted`] where the machine's declared exceptions cannot
    /// be read; [`Error::Unmade`] where OpenSSL would not make it.
    pub fn new() -> Result<Self, Error> {
        Self::excepting(&Exceptions::machine()?)
    }

    /// [`Device::new`], asking each device `exceptions` names as its
    /// declared exception allows, and no other.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not make it.
    pub fn excepting(exceptions: &Exceptions) -> Result<Self, Error> {
        // As every server that is not atomos's is asked: TLS 1.2 to a
        // scanner is an exception the project declares for it by name
        // (D-20261227-2253-12), never a client's default.
        let made = |peer: Peer| -> Result<SslConnector, Error> {
            let mut builder = builder(peer.tls(), None)?;
            // No authority is trusted, and no chain is built or verified: a
            // device is taken by its own certificate's key alone.
            pinning::by_key(&mut builder);
            Ok(builder.build())
        };
        let mut excepted = BTreeMap::new();
        for allowance in exceptions.allowances() {
            excepted.insert(allowance, made(Peer::Foreign(Some(allowance)))?);
        }
        Ok(Self {
            connector: made(Peer::Foreign(None))?,
            excepted: (exceptions.clone(), excepted),
            offered: None,
        })
    }

    /// The same, offering `protocols` by ALPN (RFC 7301) in every
    /// handshake, as [`super::Client::offering`] does.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where a protocol's name is empty or longer than
    /// 255 bytes.
    pub fn offering(self, protocols: &[&[u8]]) -> Result<Self, Error> {
        let list = super::alpn_list(protocols).map_err(|why| Error::Unmade { why })?;
        Ok(Self {
            offered: Some(list),
            ..self
        })
    }

    /// A handshake with the device `name` over `stream`, taking it by
    /// `confirmed`: the connection, or why there is none. `name` is what an
    /// error calls the device, and nothing else -- it is neither checked nor
    /// sent. How long each step may take is the stream's to say.
    ///
    /// # Errors
    ///
    /// [`Error::Unconfirmed`] where nothing is confirmed for the device,
    /// with the fingerprint it showed; [`Error::Changed`] where it showed
    /// another than the one confirmed; [`Error::Transport`] where the stream
    /// failed inside the handshake; [`Error::Unmet`] where the handshake
    /// failed otherwise; [`Error::Unmade`] where OpenSSL would not configure
    /// it.
    pub fn connect<S: Read + Write>(
        &self,
        name: &str,
        stream: S,
        confirmed: Option<Fingerprint>,
    ) -> Result<Stream<S>, Error> {
        let (configured, judgement, asked) = self.configured(name, confirmed)?;
        handshaken(name, configured, &judgement, asked, stream)
    }

    /// A session of the client for the device `name`, set up to take it by
    /// `confirmed`: the session, its judgement, which it keeps for its
    /// context's verification to find, and the declared exception it is
    /// asked by, if one names it.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not configure it.
    fn configured(
        &self,
        name: &str,
        confirmed: Option<Fingerprint>,
    ) -> Result<(ConnectConfiguration, Arc<Judgement>, Option<Allowance>), Error> {
        let (connector, asked) = super::asked_by(&self.excepted, &self.connector, name);
        let expected = confirmed.map_or(Expected::Unconfirmed, Expected::Digest);
        let (mut configured, judgement) = pinning::session(connector, expected)?;
        if let Some(list) = &self.offered {
            configured.set_alpn_protos(list).map_err(unmade)?;
        }
        Ok((configured, judgement, asked))
    }
}

/// The handshake of `configured` with the device `name` over `stream`,
/// taken by `judgement` -- by the key it expects, which a refusal names --
/// and asked as the declared exception `asked` allows: the connection, or
/// why there is none, as [`Device::connect`] answers.
///
/// # Errors
///
/// As [`Device::connect`]'s, but for [`Error::Unmade`].
fn handshaken<S: Read + Write>(
    name: &str,
    configured: ConnectConfiguration,
    judgement: &Judgement,
    asked: Option<Allowance>,
    stream: S,
) -> Result<Stream<S>, Error> {
    let handshake = configured.connect(name, stream);
    // A device's judgement expects the digest a person confirmed, or
    // nothing yet: never a whole key, which is a machine's pin.
    let refused = |presented: Presented| match judgement.expected() {
        Expected::Digest(confirmed) => Error::Changed {
            host: name.to_owned(),
            presented: Box::new(presented),
            confirmed: confirmed.to_string(),
        },
        Expected::Unconfirmed | Expected::Key(_) => Error::Unconfirmed {
            host: name.to_owned(),
            presented: Box::new(presented),
        },
    };
    match (handshake, judgement.refused()) {
        // Only a device certificate judged and held completes a handshake:
        // the judgement is the whole of the verification.
        (Ok(stream), _) => Ok(Stream(stream)),
        (Err(_), Some(shown)) => Err(refused(Presented::of(&shown))),
        (Err(error), None) => Err(super::refused(name, error, super::Asked::Excepting(asked))),
    }
}

#[cfg(test)]
pub(in crate::tls) mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::str::FromStr as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::thread::JoinHandle;

    use atomos_openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
    use atomos_openssl::pkey::{PKey, Private};
    use atomos_openssl::ssl::{SslVerifyMode, Unshared};
    use atomos_openssl::x509::extension::BasicConstraints;
    use atomos_openssl::x509::{X509, X509Extension};
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::super::{Error, Server, Uninterrupted};
    use super::{
        Allowance, Device, Exceptions, Expected, Fingerprint, Presented, Unfingerprinted,
        handshaken,
    };
    use crate::policy::Peer;

    /// What a peer answered: spoken to, or the alert it was told where its
    /// handshake was refused with one.
    pub(in crate::tls) type Answered = Result<(), Option<Unshared>>;

    /// A peer presenting `leaf`, of `key`, and `chain` above it, as a
    /// server of atomos's own speaks, answering one connection on a port of
    /// its own: the port, and what it answered.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    pub(in crate::tls) fn peer(
        leaf: &X509,
        key: &PKey<Private>,
        chain: &[X509],
    ) -> (u16, JoinHandle<Answered>) {
        let mut acceptor = super::super::server::acceptor(leaf, key, Peer::Own).expect("a server");
        for issuer in chain {
            acceptor
                .add_extra_chain_cert(issuer.clone())
                .expect("one above it");
        }
        let acceptor = acceptor.build();
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let (socket, _) = TcpListener::accept(&listener).expect("a connection");
            let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
            match atomos_openssl::ssl::SslAcceptor::accept(&acceptor, socket) {
                Ok(mut stream) => {
                    let _ = stream.write_all(b"ok");
                    let _ = stream.shutdown();
                    Ok(())
                }
                Err(unfinished) => Err(unfinished
                    .midway()
                    .and_then(|midway| midway.error().unshared())),
            }
        });
        (port, thread)
    }

    /// Base64's alphabet, in the order of the values its characters write.
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    /// A device's server: `server` answering one connection on a port of
    /// its own, saying `ok` to whoever completes a handshake. The port, and
    /// the thread that ends with the connection.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn device(server: Server) -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let (socket, _) = TcpListener::accept(&listener).expect("a connection");
            let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
            if let Ok(mut stream) = Server::accept(&server, socket) {
                let _ = stream.write_all(b"ok");
                stream.close();
            }
        });
        (port, thread)
    }

    /// The fingerprint of the key `server` answers with, as a person reads
    /// it off the certificate.
    fn fingerprint_of(server: &Server) -> Fingerprint {
        let certificate = X509::from_pem(server.certificate().as_bytes()).expect("its certificate");
        let spki = certificate
            .public_key()
            .and_then(|key| key.public_key_to_der())
            .expect("its key");
        let read = Fingerprint::of(&spki);
        assert_eq!(
            server.fingerprint(),
            read,
            "the server's own word on its key"
        );
        read
    }

    /// A connection to the device on `port`, judged by `confirmed`: what
    /// it said, or why it was not spoken to.
    fn asked(port: u16, confirmed: Option<Fingerprint>) -> Result<String, Error> {
        asked_excepting(port, confirmed, &Exceptions::none())
    }

    /// [`asked`], by a client applying `exceptions`. OpenSSL's own
    /// verification is watched through the session's own callback, which
    /// every certificate it verifies passes through, and has verified none.
    fn asked_excepting(
        port: u16,
        confirmed: Option<Fingerprint>,
        exceptions: &Exceptions,
    ) -> Result<String, Error> {
        let socket = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
        let device = Device::excepting(exceptions).expect("a client");
        let (mut configured, judgement, excepted) =
            device.configured("scanner", confirmed).expect("a session");
        let verified = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&verified);
        configured.set_verify_callback(SslVerifyMode::PEER, move |_, _| {
            seen.fetch_add(1, Ordering::SeqCst);
            true
        });
        let handshake = handshaken("scanner", configured, &judgement, excepted, socket);
        assert_eq!(
            verified.load(Ordering::SeqCst),
            0,
            "certificates OpenSSL verified"
        );
        let mut said = String::new();
        handshake?.read_to_string(&mut said).expect("its word");
        Ok(said)
    }

    #[test]
    fn a_confirmed_device_is_spoken_to() {
        let server = Server::self_certified("scanner").expect("a device");
        let confirmed = fingerprint_of(&server);
        let (port, thread) = device(server);
        assert_eq!(asked(port, Some(confirmed)).expect("a connection"), "ok");
        thread.join().expect("the device ended");
    }

    /// How a browser writes the SHA-256 of `server`'s whole certificate,
    /// from OpenSSL's own digest of it: colon-separated upper-case hex.
    fn certificate_hash_of(server: &Server) -> String {
        let certificate = X509::from_pem(server.certificate().as_bytes()).expect("its certificate");
        let digest = certificate
            .digest(crate::policy::Digest::Sha256.message_digest())
            .expect("its digest");
        // Byte by byte, apart from the separated writing under test.
        let digits: Vec<String> = digest
            .iter()
            .map(|byte| atomos_hexadecimal::encode_upper([*byte]))
            .collect();
        digits.join(":")
    }

    #[test]
    fn a_device_not_yet_confirmed_says_its_key_in_every_form_and_nothing_more() {
        let server = Server::self_certified("scanner").expect("a device");
        let fingerprint = fingerprint_of(&server);
        let shown = fingerprint.to_string();
        let whole = certificate_hash_of(&server);
        let (port, thread) = device(server);
        match asked(port, None) {
            Err(Error::Unconfirmed { host, presented }) => {
                assert_eq!(host, "scanner");
                assert_eq!(presented.key.to_string(), shown);
                assert_eq!(presented.key.hex(), fingerprint.hex());
                assert_eq!(presented.certificate_hex(), whole);
                assert_ne!(presented.key.hex(), whole, "the key is not the certificate");
                // The error says the key as it is written and confirmed.
                let said = Error::Unconfirmed { host, presented }.to_string();
                assert!(said.contains(&shown), "{said}");
            }
            other => panic!("not refused as unconfirmed: {other:?}"),
        }
        thread.join().expect("the device ended");
    }

    #[test]
    fn a_device_answering_with_another_key_is_refused_as_changed() {
        let first = Server::self_certified("scanner").expect("a device");
        let confirmed = fingerprint_of(&first);
        let other = Server::self_certified("scanner").expect("another device");
        let shown = fingerprint_of(&other);
        let whole = certificate_hash_of(&other);
        let (port, thread) = device(other);
        match asked(port, Some(confirmed)) {
            Err(Error::Changed {
                presented,
                confirmed: was,
                ..
            }) => {
                assert_eq!(presented.key, shown);
                assert_eq!(presented.certificate_hex(), whole);
                assert_eq!(was, confirmed.to_string());
            }
            other => panic!("not refused as changed: {other:?}"),
        }
        thread.join().expect("the device ended");
    }

    /// Verifies: REQ-PRINT-121. Technique: partition. Oracle: specification.
    ///
    /// A refusal names the key the session's judgement expected, and no
    /// other: a session set up to expect a digest -- not through
    /// `configured`, so that nothing but the judgement carries it -- is
    /// refused as changed from that digest, one set up to expect nothing
    /// as unconfirmed.
    #[test]
    fn a_refusal_names_the_key_its_judgement_expected() {
        use super::pinning::session;
        let other = Fingerprint::of(b"a key no device has");
        for (expected, changed) in [
            (Expected::Digest(other), true),
            (Expected::Unconfirmed, false),
        ] {
            let server = Server::self_certified("scanner").expect("a device");
            let shown = fingerprint_of(&server);
            let (port, thread) = device(server);
            let socket = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
            let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
            let client = Device::new().expect("a client");
            let (configured, judgement) = session(&client.connector, expected).expect("a session");
            let refused = handshaken("scanner", configured, &judgement, None, socket)
                .map(|_| ())
                .expect_err("refused");
            if changed {
                assert!(
                    matches!(&refused, Error::Changed { presented, confirmed, .. }
                        if presented.key == shown && *confirmed == other.to_string()),
                    "{refused:?}"
                );
            } else {
                assert!(
                    matches!(&refused, Error::Unconfirmed { presented, .. } if presented.key == shown),
                    "{refused:?}"
                );
            }
            thread.join().expect("the device ended");
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_peer_that_speaks_no_tls_fails_the_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let (mut socket, _) = TcpListener::accept(&listener).expect("a connection");
            let _ = socket.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        });
        match asked(port, None) {
            Err(Error::Unmet { host, .. }) => assert_eq!(host, "scanner"),
            other => panic!("not a failed handshake: {other:?}"),
        }
        thread.join().expect("the peer ended");
    }

    /// Verifies: REQ-PRINT-121. Technique: partition. Oracle: specification.
    ///
    /// A session of the client's that keeps no judgement -- none was set up
    /// for it -- refuses even the device whose key it would hold: the
    /// verification has nothing to take a device by, and OpenSSL's own is
    /// never asked in its place.
    #[test]
    fn a_session_that_keeps_no_judgement_refuses_every_device() {
        let server = Server::self_certified("scanner").expect("a device");
        let (port, thread) = device(server);
        let socket = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
        let device = Device::new().expect("a client");
        let mut configured = device.connector.configure().expect("a session");
        configured.set_verify_hostname(false);
        let refused = configured.connect("scanner", socket).expect_err("refused");
        match refused {
            atomos_openssl::ssl::Unfinished::Failure(midway) => assert_eq!(
                midway.ssl().verify_result(),
                atomos_openssl::x509::X509VerifyResult::RPK_UNTRUSTED
            ),
            other => panic!("not refused by the verification: {other}"),
        }
        thread.join().expect("the device ended");
    }

    /// A key of P-256.
    pub(in crate::tls) fn key() -> atomos_openssl::pkey::PKey<atomos_openssl::pkey::Private> {
        atomos_openssl::pkey::PKey::generate_ec(
            &atomos_openssl::ec::EcGroup::from_curve_name(
                atomos_openssl::nid::Nid::X9_62_PRIME256V1,
            )
            .expect("P-256"),
        )
        .expect("a key")
    }

    /// A certificate of `key` named `name`, signed by `issuer`'s key and
    /// naming its certificate -- its own where none.
    pub(in crate::tls) fn certificate(
        name: &str,
        key: &atomos_openssl::pkey::PKey<atomos_openssl::pkey::Private>,
        issuer: Option<(
            &X509,
            &atomos_openssl::pkey::PKey<atomos_openssl::pkey::Private>,
        )>,
    ) -> X509 {
        let mut subject = atomos_openssl::x509::X509Name::builder().expect("a name");
        subject
            .append_entry_by_nid(atomos_openssl::nid::Nid::COMMONNAME, name)
            .expect("its common name");
        let subject = subject.build().expect("the name");
        let mut certificate = X509::builder().expect("a certificate");
        certificate.set_version(2).expect("version 3");
        certificate.set_subject_name(&subject).expect("its name");
        certificate
            .set_issuer_name(&subject)
            .expect("its own, unless signed");
        certificate.set_pubkey(key).expect("its key");
        let made = atomos_openssl::asn1::Asn1Time::days_from_now(0).expect("now");
        let ends = atomos_openssl::asn1::Asn1Time::days_from_now(1).expect("tomorrow");
        certificate.set_not_before(&made).expect("from now");
        certificate.set_not_after(&ends).expect("until tomorrow");
        let (named, signer) = issuer.map_or((None, key), |(by, signer)| (Some(by), signer));
        if let Some(by) = named {
            certificate
                .set_issuer_name(by.subject_name())
                .expect("its issuer");
        }
        certificate
            .sign(signer, crate::policy::Digest::Sha256.message_digest())
            .expect("signed");
        certificate.build()
    }

    /// The fingerprint of `certificate`'s key.
    fn fingerprint_of_certificate(certificate: &X509) -> Fingerprint {
        let spki = certificate
            .public_key()
            .and_then(|key| key.public_key_to_der());
        Fingerprint::of(&spki.expect("its key"))
    }

    /// A device answering one connection with `acceptor`, saying `ok` to a
    /// client that completes a handshake: its port, and whether it did.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn accepting(acceptor: atomos_openssl::ssl::SslAcceptor) -> (u16, JoinHandle<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let (socket, _) = TcpListener::accept(&listener).expect("a connection");
            let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
            atomos_openssl::ssl::SslAcceptor::accept(&acceptor, socket).is_ok_and(|mut stream| {
                let _ = stream.write_all(b"ok");
                let _ = stream.shutdown();
                true
            })
        });
        (port, thread)
    }

    #[test]
    fn a_device_that_speaks_tls_1_2_at_most_is_spoken_to_by_its_own_exception_alone() {
        use atomos_openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
        // A device of TLS 1.2 at most, its certificate its own, its key
        // agreed by ECDHE alone.
        let key = key();
        let certificate = certificate("scanner", &key, None);
        let confirmed = fingerprint_of_certificate(&certificate);
        let device = || {
            let mut acceptor =
                SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).expect("an acceptor");
            acceptor.set_private_key(&key).expect("its key");
            acceptor
                .set_certificate(&certificate)
                .expect("its certificate");
            acceptor
                .set_min_proto_version(Some(SslVersion::TLS1_2))
                .expect("TLS 1.2 at least");
            acceptor
                .set_max_proto_version(Some(SslVersion::TLS1_2))
                .expect("TLS 1.2 at most");
            acceptor
                .set_cipher_list(crate::policy::TLS12_SUITES)
                .expect("ECDHE alone");
            accepting(acceptor.build())
        };
        // Confirmed or not, the handshake fails before any key is judged,
        // and the refusal says why: the device speaks no TLS 1.3, which
        // only a declared exception for it lets in -- one for another
        // device does not.
        let excepted = |name: &str| {
            Exceptions::of(&[crate::policy::DeclaredException {
                named: crate::policy::Named::Server(name.to_owned()),
                allows: Allowance::Tls12,
            }])
        };
        for exceptions in [Exceptions::none(), excepted("printer")] {
            let (port, thread) = device();
            match asked_excepting(port, Some(confirmed), &exceptions) {
                Err(Error::Unoffered {
                    named: crate::policy::Named::Server(host),
                    offered: super::super::Offered::OlderVersion,
                }) => assert_eq!(host, "scanner"),
                other => panic!("not a refused older version: {other:?}"),
            }
            assert!(!thread.join().expect("the device ended"), "no handshake");
        }
        // Its own exception lets it in, its key still the one confirmed.
        let (port, thread) = device();
        assert_eq!(
            asked_excepting(port, Some(confirmed), &excepted("scanner")).expect("a connection"),
            "ok"
        );
        assert!(thread.join().expect("the device ended"));
    }

    #[test]
    fn a_device_that_names_an_authority_is_taken_by_its_own_key_alone() {
        use atomos_openssl::ssl::{SslAcceptor, SslMethod};
        // An authority nobody trusts, and the device's certificate by it.
        let authority_key = key();
        let authority = certificate("authority", &authority_key, None);
        let key = key();
        let certificate = certificate("scanner", &key, Some((&authority, &authority_key)));
        let confirmed = fingerprint_of_certificate(&certificate);
        let device = || {
            let mut acceptor =
                SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).expect("an acceptor");
            acceptor.set_private_key(&key).expect("its key");
            acceptor
                .set_certificate(&certificate)
                .expect("its certificate");
            acceptor
                .add_extra_chain_cert(authority.clone())
                .expect("its authority");
            accepting(acceptor.build())
        };
        let (port, thread) = device();
        assert_eq!(asked(port, Some(confirmed)).expect("a connection"), "ok");
        assert!(thread.join().expect("the device ended"));
        // The authority's key confirmed proves nothing.
        let (port, thread) = device();
        match asked(port, Some(fingerprint_of_certificate(&authority))) {
            Err(Error::Changed { presented, .. }) => assert_eq!(presented.key, confirmed),
            other => panic!("not refused as changed: {other:?}"),
        }
        assert!(!thread.join().expect("the device ended"));
        assert_eq!(
            format!("{:?}", Device::new().expect("a client")),
            "Device { .. }"
        );
    }

    #[test]
    fn a_fingerprint_is_written_in_hex_as_a_browser_writes_a_key_s_digest() {
        let fingerprint = Fingerprint::of(b"a key");
        let hex = fingerprint.hex();
        assert_eq!(hex.len(), 32 * 3 - 1, "{hex}");
        assert!(
            hex.split(':').all(|pair| pair.len() == 2
                && pair
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())),
            "{hex}"
        );
        let digits = atomos_hexadecimal::encode_upper(crate::digest::standard(
            crate::digest::Standard::SpkiPin,
            b"a key",
        ));
        assert_eq!(hex.replace(':', ""), digits);
    }

    #[test]
    fn a_fingerprint_is_written_and_read_as_openssh_writes_one() {
        let fingerprint = Fingerprint::of(b"a key");
        let text = fingerprint.to_string();
        assert!(text.starts_with("SHA256:"), "{text}");
        assert_eq!(text.len(), 50, "{text}");
        assert_eq!(Fingerprint::from_str(&text), Ok(fingerprint));
        assert_eq!(format!("{fingerprint:?}"), format!("Fingerprint({text})"));
    }

    #[test]
    fn a_text_that_is_no_fingerprint_is_refused() {
        let good = Fingerprint::of(b"a key").to_string();
        // The same 32 bytes, its last character written another way: the
        // last of 43 characters carries two bits no byte holds, which a
        // writer leaves zero and a reader may pass over.
        let mut other_last = good.clone();
        let last = other_last.pop().expect("a last character");
        let value = ALPHABET.find(last).expect("a base64 character");
        other_last.push(char::from(ALPHABET.as_bytes()[value + 1]));
        for text in [
            "",
            "SHA256:",
            "MD5:abc",
            &good[..good.len() - 1],
            &format!("{good}A"),
            "SHA256:!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
            &other_last,
        ] {
            assert_eq!(
                Fingerprint::from_str(text),
                Err(Unfingerprinted(text.to_owned())),
                "{text}"
            );
        }
    }

    // Requirement: item 3 of the brief httpsclient -- a device's client
    // offers by ALPN as the machine's does, and a device that speaks none
    // of it agrees none and is spoken to. Oracle: RFC 7301 section 3.2,
    // the stream's own word.
    #[test]
    fn a_device_client_offers_its_protocols_and_speaks_to_a_device_agreeing_none() {
        let server = Server::self_certified("scanner").expect("a device");
        let confirmed = fingerprint_of(&server);
        let (port, thread) = device(server);
        let socket = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
        let mut stream = Device::new()
            .and_then(|device| device.offering(&[b"http/1.1"]))
            .expect("a client")
            .connect("scanner", socket, Some(confirmed))
            .expect("spoken to");
        assert_eq!(stream.protocol(), None);
        let mut said = String::new();
        stream.read_to_string(&mut said).expect("its word");
        assert_eq!(said, "ok");
        thread.join().expect("the device ended");
        let refused = Device::new()
            .and_then(|device| device.offering(&[b""]))
            .map(|_| ());
        assert!(matches!(refused, Err(Error::Unmade { .. })), "{refused:?}");
    }

    /// RFC 3779's IP address blocks (`id-pe-ipAddrBlocks`): IPv4's
    /// `10.0.0.0/8`, in DER.
    const ADDRESS_BLOCKS: [u8; 14] = [
        0x30, 0x0c, 0x30, 0x0a, 0x04, 0x02, 0x00, 0x01, 0x30, 0x04, 0x03, 0x02, 0x00, 0x0a,
    ];

    /// A value under `id-pe-ipAddrBlocks` that is no `IPAddrBlocks`: well
    /// formed DER, a SEQUENCE, but holding an OCTET STRING where RFC 3779
    /// section 2.2.3 has an `IPAddressFamily` (a SEQUENCE) -- what the
    /// extension's parser, the one CVE-2026-120664 lies in, meets.
    pub(in crate::tls) const MALFORMED_BLOCKS: [u8; 5] = [0x30, 0x03, 0x04, 0x01, 0xff];

    /// What a certificate above a device's own holds, of what a
    /// verification of a chain reads: a set of the marks below.
    pub(in crate::tls) type Marks = u8;

    /// Valid in 1970 alone, long ended.
    const ENDED: Marks = 1;

    /// An authority's, by a critical basic constraint.
    pub(in crate::tls) const AUTHORITY: Marks = 1 << 1;

    /// RFC 3779's address blocks, critical.
    const ADDRESSES: Marks = 1 << 2;

    /// A critical extension nobody knows.
    const UNKNOWN: Marks = 1 << 3;

    /// Signed by a key of no certificate of the chain, rather than by the
    /// key of the one above it.
    const UNRELATED: Marks = 1 << 4;

    /// RFC 3779's address blocks, critical, their value malformed
    /// ([`MALFORMED_BLOCKS`]), in place of well-formed ones.
    pub(in crate::tls) const MALFORMED: Marks = 1 << 5;

    /// The keys certificates above a device's own are made of and signed
    /// by, made once: three a chain's certificates hold in turn, each
    /// signed by the next one's, and a fourth that is no certificate's.
    fn keys() -> &'static [PKey<Private>; 4] {
        static KEYS: OnceLock<[PKey<Private>; 4]> = OnceLock::new();
        KEYS.get_or_init(|| [key(), key(), key(), key()])
    }

    /// The certificate `depth` places above a device's own, holding what
    /// `marks` says, naming the one above it as its issuer.
    pub(in crate::tls) fn above(depth: usize, marks: Marks) -> X509 {
        let keys = keys();
        let named = |at: usize| {
            let mut name = atomos_openssl::x509::X509Name::builder().expect("a name");
            name.append_entry_by_nid(
                atomos_openssl::nid::Nid::COMMONNAME,
                &format!("issuer {at}"),
            )
            .expect("its common name");
            name.build().expect("the name")
        };
        let signer = if marks & UNRELATED != 0 {
            &keys[3]
        } else {
            &keys[(depth + 1) % 3]
        };
        let mut certificate = X509::builder().expect("a certificate");
        certificate.set_version(2).expect("version 3");
        certificate
            .set_subject_name(&named(depth))
            .expect("its name");
        certificate
            .set_issuer_name(&named(depth + 1))
            .expect("its issuer");
        certificate.set_pubkey(&keys[depth % 3]).expect("its key");
        let (made, ends) = if marks & ENDED != 0 {
            (Asn1Time::from_unix(0), Asn1Time::from_unix(86_400))
        } else {
            (Asn1Time::days_from_now(0), Asn1Time::days_from_now(1))
        };
        certificate
            .set_not_before(&made.expect("its start"))
            .expect("from then");
        certificate
            .set_not_after(&ends.expect("its end"))
            .expect("until then");
        let extension = |oid: &str, value: &[u8]| {
            X509Extension::new_from_der(
                &Asn1Object::from_str(oid).expect("an object identifier"),
                true,
                &Asn1OctetString::new_from_bytes(value).expect("its value"),
            )
            .expect("an extension")
        };
        if marks & AUTHORITY != 0 {
            let constraint = BasicConstraints::new().critical().ca().build();
            certificate
                .append_extension(constraint.expect("an authority's"))
                .expect("added");
        }
        if marks & (ADDRESSES | MALFORMED) != 0 {
            let blocks: &[u8] = if marks & MALFORMED != 0 {
                &MALFORMED_BLOCKS
            } else {
                &ADDRESS_BLOCKS
            };
            certificate
                .append_extension(extension("1.3.6.1.5.5.7.1.7", blocks))
                .expect("added");
        }
        if marks & UNKNOWN != 0 {
            // Under the private enterprise number RFC 5612 keeps for
            // examples, the value DER's NULL.
            certificate
                .append_extension(extension("1.3.6.1.4.1.32473.1", &[0x05, 0x00]))
                .expect("added");
        }
        certificate
            .sign(signer, crate::policy::Digest::Sha256.message_digest())
            .expect("signed");
        certificate.build()
    }

    /// The device every chain is put above: its own certificate, which
    /// names `issuer 0` as its issuer and signs itself, and its key, made
    /// once.
    fn own() -> &'static (X509, PKey<Private>) {
        static OWN: OnceLock<(X509, PKey<Private>)> = OnceLock::new();
        OWN.get_or_init(|| {
            let key = key();
            let issuer = above(0, 0);
            (certificate("scanner", &key, Some((&issuer, &key))), key)
        })
    }

    /// What a device is told: what it said where spoken to, else what it
    /// showed and whether it was refused as unconfirmed (`true`) or as
    /// changed.
    type Told = Result<String, (Presented, bool)>;

    /// What the device [`own`] is told, presenting `chain` above its own
    /// certificate, by a client that takes it by `confirmed`; and whether
    /// its handshake was made.
    fn told(chain: &[X509], confirmed: Option<Fingerprint>) -> (Told, bool) {
        let (answered, made) = answered(chain, confirmed);
        let told = match answered {
            Ok(said) => Ok(said),
            Err(Error::Unconfirmed { presented, .. }) => Err((*presented, true)),
            Err(Error::Changed { presented, .. }) => Err((*presented, false)),
            Err(other) => panic!("neither spoken to nor refused by its key: {other:?}"),
        };
        (told, made)
    }

    /// What the device [`own`] answers, presenting `chain` above its own
    /// certificate, a client that takes it by `confirmed`: what it said,
    /// or why it was not spoken to; and whether its handshake was made.
    fn answered(chain: &[X509], confirmed: Option<Fingerprint>) -> (Result<String, Error>, bool) {
        use atomos_openssl::ssl::{SslAcceptor, SslMethod};
        let (certificate, key) = own();
        let mut acceptor =
            SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).expect("an acceptor");
        acceptor.set_private_key(key).expect("its key");
        acceptor
            .set_certificate(certificate)
            .expect("its certificate");
        for issuer in chain {
            acceptor
                .add_extra_chain_cert(issuer.clone())
                .expect("one above it");
        }
        let (port, thread) = accepting(acceptor.build());
        let answered = asked(port, confirmed);
        (answered, thread.join().expect("the device ended"))
    }

    /// The certificates [`above`] the device [`own`] with `marks` that fit
    /// the bound on its certificates beside its own: as many as the
    /// handshake message that carries them holds.
    fn filling(marks: Marks) -> Vec<X509> {
        use super::super::pinning::tests::message_length;
        let bound = usize::try_from(super::super::pinning::CERTIFICATES).expect("a length");
        let mut chain = Vec::new();
        for depth in 0.. {
            let issuer = above(depth, marks);
            let held: Vec<&X509> = std::iter::once(&own().0)
                .chain(&chain)
                .chain([&issuer])
                .collect();
            if message_length(&held) > bound {
                break;
            }
            chain.push(issuer);
        }
        chain
    }

    /// Verifies: REQ-PRINT-121, REQ-CRYPTO-284. Technique: partition, boundary. Oracle: specification.
    ///
    /// A device is spoken to, refused as changed, or refused as
    /// unconfirmed by its own certificate alone, whatever it sends above
    /// it within the bound on its certificates -- an issuer no chain could
    /// hold (ended, signed by no certificate's key, carrying a critical
    /// extension nobody knows), issuers whose RFC 3779 address blocks are
    /// malformed, issuers carrying well-formed ones, as many issuers as the
    /// bound holds -- and OpenSSL verifies none of them (archreview-r91
    /// R91-9, CVE-2026-120664). A hundred issuers (OpenSSL's default
    /// depth) and a hundred and one (beyond it) are more than the bound
    /// holds: the device is refused before any of them is read, its key
    /// never judged (archreview-r145 R145-6).
    #[test]
    fn a_device_is_taken_by_its_own_key_whatever_it_presents_above_it() {
        let chains: [Vec<X509>; 4] = [
            vec![above(0, ENDED | UNKNOWN | UNRELATED)],
            (0..3)
                .map(|depth| above(depth, AUTHORITY | MALFORMED))
                .collect(),
            (0..3)
                .map(|depth| above(depth, AUTHORITY | ADDRESSES))
                .collect(),
            filling(AUTHORITY | MALFORMED),
        ];
        assert!(chains[3].len() > 3, "{} fit the bound", chains[3].len());
        // The malformed issuers carry their blocks as written, and OpenSSL
        // reads each of them back whole, as libssl takes them off the wire:
        // the handshakes below meet them, not a certificate refused at its
        // decoding.
        for issuer in &chains[1] {
            let der = issuer.to_der().expect("its DER");
            let written = der
                .windows(MALFORMED_BLOCKS.len())
                .any(|bytes| bytes == MALFORMED_BLOCKS);
            assert!(written, "the malformed blocks in the certificate");
            assert!(X509::from_der(&der).is_ok(), "read back by OpenSSL");
        }
        let (certificate, _) = own();
        let confirmed = fingerprint_of_certificate(certificate);
        let other = fingerprint_of_certificate(&above(1, AUTHORITY));
        for chain in &chains {
            let (spoken, made) = told(chain, Some(confirmed));
            assert_eq!(spoken, Ok("ok".to_owned()), "{} above", chain.len());
            assert!(made, "the device's handshake made");
            let (changed, made) = told(chain, Some(other));
            assert!(
                matches!(&changed, Err((presented, false)) if presented.key == confirmed),
                "{changed:?}"
            );
            assert!(!made);
            let (unconfirmed, made) = told(chain, None);
            assert!(
                matches!(&unconfirmed, Err((presented, true)) if presented.key == confirmed),
                "{unconfirmed:?}"
            );
            assert!(!made);
        }
        for issuers in [100, 101] {
            let chain: Vec<X509> = (0..issuers).map(|depth| above(depth, AUTHORITY)).collect();
            for confirming in [Some(confirmed), Some(other), None] {
                let (refused, made) = answered(&chain, confirming);
                assert!(
                    matches!(refused, Err(Error::Unmet { .. })),
                    "{issuers} above: {refused:?}"
                );
                assert!(!made);
            }
        }
    }

    proptest! {
        // Each case stands a device up and makes a handshake with it over
        // the loopback: fewer cases than the tier's, as by construction no
        // certificate above the device's own is read -- OpenSSL's
        // verification is never called, which `asked` asserts -- and the
        // test above holds the chains a verification would choke on.
        #![proptest_config(atomos_testkit::properties::with_cases(32))]

        /// Verifies: REQ-PRINT-121. Technique: property, metamorphic. Oracle: relation.
        ///
        /// Whatever certificates a device sends above its own, it is told
        /// what it is told with none above it.
        #[test]
        fn a_device_is_told_what_its_own_certificate_alone_earns(
            chain in proptest::collection::vec(0..64_u8, 0..6),
            confirming in 0..3_u8,
        ) {
            let chain: Vec<X509> = chain
                .iter()
                .enumerate()
                .map(|(depth, marks)| above(depth, *marks))
                .collect();
            let confirmed = match confirming {
                0 => Some(fingerprint_of_certificate(&own().0)),
                1 => Some(fingerprint_of_certificate(&above(2, 0))),
                _ => None,
            };
            let alone = told(&[], confirmed);
            prop_assert_eq!(told(&chain, confirmed), alone);
        }
    }
}
