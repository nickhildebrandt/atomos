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
use std::sync::{Arc, Mutex, PoisonError};

use atomos_openssl::ssl::{SslConnector, SslVerifyMode};
use atomos_openssl::x509::X509StoreContextRef;
use atomos_openssl::x509::store::X509StoreBuilder;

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
        colon_hex(&self.0)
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
    /// The certificate's SHA-256 in colon-separated hex, as Firefox and a
    /// device's own web page write a certificate's fingerprint.
    #[must_use]
    pub fn certificate_hex(&self) -> String {
        colon_hex(&self.certificate)
    }
}

/// `bytes` in upper-case hex, a colon between each two digits: how
/// browsers and devices write a digest of a certificate.
fn colon_hex(bytes: &[u8]) -> String {
    let digits: Vec<String> = bytes
        .iter()
        .map(|byte| hex::encode_upper([*byte]))
        .collect();
    digits.join(":")
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SHA256:{}",
            crate::base64::encode(&self.0).trim_end_matches('=')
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
        if digits.len() != 43 {
            return Err(refused());
        }
        let bytes = crate::base64::decode(&format!("{digits}=")).map_err(|_| refused())?;
        let digest: [u8; 32] = bytes.try_into().map_err(|_| refused())?;
        // Base64 has four writings of the last character for the same 32
        // bytes; only the one this type writes is its fingerprint.
        let fingerprint = Self(digest);
        if fingerprint.to_string() == text {
            Ok(fingerprint)
        } else {
            Err(refused())
        }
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

/// What a connection's verification found of the device's own
/// certificate: its key's fingerprint, the whole certificate's SHA-256 in
/// colon-separated hex, and whether the key was the one confirmed.
type Found = Arc<Mutex<Option<(Presented, bool)>>>;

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
            // No authority is trusted: a device is taken by its key alone.
            builder.set_cert_store(X509StoreBuilder::new().map_err(unmade)?.build());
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
        let found: Found = Arc::default();
        let (connector, asked) = super::asked_by(&self.excepted, &self.connector, name);
        let mut configured = connector.configure().map_err(unmade)?;
        configured.set_verify_hostname(false);
        configured.set_use_server_name_indication(false);
        if let Some(list) = &self.offered {
            configured.set_alpn_protos(list).map_err(unmade)?;
        }
        let shown = Arc::clone(&found);
        configured.set_verify_callback(
            SslVerifyMode::PEER,
            move |_, context: &mut X509StoreContextRef| {
                // A certificate above the device's own -- an authority a
                // device names -- proves nothing here, and is passed over:
                // the device's own is judged, at depth 0.
                if context.error_depth() != 0 {
                    return true;
                }
                let certificate = context.current_cert();
                let answered = certificate
                    .and_then(|certificate| certificate.public_key().ok())
                    .and_then(|key| key.public_key_to_der().ok())
                    .map(|spki| Fingerprint::of(&spki));
                let whole = certificate
                    .and_then(|certificate| certificate.to_der().ok())
                    .map(|der| crate::digest::content(&der));
                let held = answered.is_some() && answered == confirmed;
                // None where the certificate holds no key that reads: the
                // handshake fails, unmet.
                *shown.lock().unwrap_or_else(PoisonError::into_inner) = answered
                    .zip(whole)
                    .map(|(key, certificate)| (Presented { key, certificate }, held));
                held
            },
        );
        let handshake = configured.connect(name, stream);
        let shown = found.lock().unwrap_or_else(PoisonError::into_inner).take();
        let refused = |presented: Presented| match confirmed {
            None => Error::Unconfirmed {
                host: name.to_owned(),
                presented: Box::new(presented),
            },
            Some(confirmed) => Error::Changed {
                host: name.to_owned(),
                presented: Box::new(presented),
                confirmed: confirmed.to_string(),
            },
        };
        match (handshake, shown) {
            // Only a device certificate judged and held completes a
            // handshake: the judgement refuses every other, and with no
            // authority trusted OpenSSL's own verification would too.
            (Ok(stream), _) => Ok(Stream(stream)),
            (Err(_), Some((presented, false))) => Err(refused(presented)),
            (Err(error), _) => Err(super::refused(name, error, super::Asked::Excepting(asked))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::str::FromStr as _;
    use std::thread::JoinHandle;

    use atomos_openssl::x509::X509;
    use atomos_testkit::timeout::Timeout;

    use super::super::{Error, Server, Uninterrupted};
    use super::{Allowance, Device, Exceptions, Fingerprint, Unfingerprinted};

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
            let (socket, _) = listener.accept().expect("a connection");
            let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
            if let Ok(mut stream) = server.accept(socket) {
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

    /// A connection to the device on `port`, judged by `confirmed`.
    fn asked(port: u16, confirmed: Option<Fingerprint>) -> Result<String, Error> {
        asked_excepting(port, confirmed, &Exceptions::none())
    }

    /// [`asked`], by a client applying `exceptions`.
    fn asked_excepting(
        port: u16,
        confirmed: Option<Fingerprint>,
        exceptions: &Exceptions,
    ) -> Result<String, Error> {
        let socket = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
        let mut stream = Device::excepting(exceptions)
            .expect("a client")
            .connect("scanner", socket, confirmed)?;
        let mut said = String::new();
        stream.read_to_string(&mut said).expect("its word");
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
        let digits: Vec<String> = digest
            .iter()
            .map(|byte| hex::encode_upper([*byte]))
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

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_peer_that_speaks_no_tls_fails_the_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("a connection");
            let _ = socket.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        });
        match asked(port, None) {
            Err(Error::Unmet { host, .. }) => assert_eq!(host, "scanner"),
            other => panic!("not a failed handshake: {other:?}"),
        }
        thread.join().expect("the peer ended");
    }

    /// A key of P-256.
    fn key() -> atomos_openssl::pkey::PKey<atomos_openssl::pkey::Private> {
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
    fn certificate(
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
            let (socket, _) = listener.accept().expect("a connection");
            let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
            acceptor.accept(socket).is_ok_and(|mut stream| {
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
        let digits = ::hex::encode_upper(crate::digest::standard(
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
}
